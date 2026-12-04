"""Select and provision the installation target in the verified initrd."""

import argparse
import getpass
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

from lanrith.contracts.boot import pcr
from lanrith.contracts.release.release import (
    ReleaseError,
    ReleasePolicy,
    read,
    require,
    verify,
)
from lanrith.runtime.boot import measured_boot
from lanrith.runtime.boot.device import secure_boot, verified_root
from lanrith.runtime.factory.deadline import (
    BOOT_SECONDS,
    OPERATOR_SECONDS,
    extend_startup,
    input_deadline,
)
from lanrith.runtime.factory.factory_console import Consoles, require_physical_input
from lanrith.runtime.recovery.recovery_key import matches
from lanrith.runtime.update.update import (
    command,
    geometry,
)

LOGICAL_SECTOR_BYTES = 512


MIN_STATE_PASSPHRASE_LENGTH = 24


SYSROOT = Path('/sysroot')
VAR_GUID = '4d21b016-b534-45c2-a9fb-5c16e091fd2d'


IO_BYTES_PER_SECOND = 1024 * 1024


PARTITION_SECONDS = 600


def io_seconds(size: int) -> int:
    """Estimate the time needed to copy the selected number of bytes."""
    return 120 + (size + IO_BYTES_PER_SECOND - 1) // IO_BYTES_PER_SECOND


def minimum_size(installed: dict) -> int:
    """Compute the minimum installation disk size for the configured slot and state sizes."""
    storage = installed['storage']
    return (
        (
            storage['esp_mib']
            + 2 * storage['root_mib']
            + 2 * max(64, storage['root_mib'] // 16)
            + storage['state_mib']
            + 32
        )
        * 1024
        * 1024
    )


def eligible(value: dict, boot_disk: str, minimum: int) -> bool:
    """Reject mounted, in-use, read-only, non-disk and incompatible devices."""
    if (
        value.get('type') != 'disk'
        or value.get('name') == boot_disk
        or value.get('ro') is not False
    ):
        return False
    if (
        value.get('log-sec') != LOGICAL_SECTOR_BYTES
        or type(value.get('size')) is not int
        or value['size'] < minimum
    ):
        return False
    pending = [value]
    while pending:
        device = pending.pop()
        if any(device.get('mountpoints') or []) or device.get('type') not in ('disk', 'part'):
            return False
        name = Path(device['name']).name
        holders = Path('/sys/class/block') / name / 'holders'
        if holders.is_dir() and any(holders.iterdir()):
            return False
        pending.extend(device.get('children', []))
    return True


def profile_allows(installed: dict, device: dict) -> bool:
    """Check whether the storage profile admits the target device and its transport."""
    pinned = installed['storage'].get('target')
    if pinned:
        return str(Path(pinned).resolve()) == device['name']
    # lsblk reports null for disks without transport metadata (e.g. virtio).
    return 'tran' in device and device['tran'] != 'usb'


CONFIRMATION_ATTEMPTS = 3


def target(installed: dict, boot_disk: str, console: Consoles) -> str:
    """Select an eligible installation disk and confirm its stable identity on the console."""
    devices = json.loads(
        command(
            [
                'lsblk',
                '--json',
                '--bytes',
                '--paths',
                '--output',
                'NAME,TYPE,SIZE,RO,LOG-SEC,MOUNTPOINTS,MODEL,SERIAL,TRAN',
            ]
        )
    )['blockdevices']
    allowed = {
        device['name']: device
        for device in devices
        if profile_allows(installed, device)
        and eligible(device, boot_disk, minimum_size(installed))
    }
    identities = {}
    for path in sorted(Path('/dev/disk/by-id').glob('*')):
        resolved = str(path.resolve())
        if path.is_symlink() and resolved in allowed and '-part' not in path.name:
            identities[str(path)] = resolved
    selected = installed['storage'].get('target')
    if not selected:
        require(identities, 'No eligible stable disk identity is available.')
        console.write(
            'Eligible disk identities (all contents on the selected disk will be erased):\n'
        )
        for identity in identities:
            device = allowed[identities[identity]]
            console.write(f'{identity} {device.get("model") or ""} {device["size"]} bytes\n')
        selected = console.input('Enter the complete /dev/disk/by-id identity: ')
    require(selected in identities, 'The selected disk is not eligible for factory installation.')
    device = identities[selected]
    confirmation = 'ERASE-AND-INSTALL ' + selected
    console.write('Selected disk: ' + selected + '. All its contents will be erased.\n')
    console.write(
        'Enter the full line exactly as shown, including the disk path. Type CANCEL to stop.\n'
    )
    for attempt in range(1, CONFIRMATION_ATTEMPTS + 1):
        answer = console.input('Type ' + confirmation + ' to continue: ')
        if answer == confirmation:
            break
        require(answer != 'CANCEL', 'Installation cancelled; nothing was written.')
        if attempt < CONFIRMATION_ATTEMPTS:
            console.write(
                'Confirmation did not match. Nothing was written. Try again or type CANCEL.\n'
            )
    else:
        msg = 'Destructive installation was not explicitly confirmed.'
        raise ReleaseError(msg)
    # Resolve and inspect again after operator input; never trust a stale selection.
    require(str(Path(selected).resolve()) == device, 'Selected disk identity changed.')
    current = json.loads(
        command(
            [
                'lsblk',
                '--json',
                '--bytes',
                '--paths',
                '--output',
                'NAME,TYPE,SIZE,RO,LOG-SEC,MOUNTPOINTS,TRAN',
                device,
            ]
        )
    )['blockdevices']
    require(
        len(current) == 1
        and current[0]['name'] == device
        and profile_allows(installed, current[0])
        and eligible(current[0], boot_disk, minimum_size(installed)),
        'Selected disk became ineligible before writing.',
    )
    return device


def provision_state(installed: dict, disk: str) -> None:
    """Prepare the confirmed disk and verify its independent offline recovery key."""
    require_physical_input(installed)
    tpm = installed['boot'].get('tpm', 'required') == 'required'
    with tempfile.TemporaryDirectory(prefix='lanrith-install-key.', dir='/run') as tmp:
        keyfile = Path(tmp) / 'unlock'
        if tpm:
            secret = os.urandom(64)
        else:
            password = getpass.getpass('State encryption passphrase (at least 24 characters): ')
            require(
                len(password) >= MIN_STATE_PASSPHRASE_LENGTH
                and password == getpass.getpass('Repeat state encryption passphrase: '),
                'State encryption passphrases differ or are too short.',
            )
            secret = password.encode()
        with keyfile.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(secret)
        command(
            [
                'systemd-repart',
                '--definitions=/usr/lib/lanrith/provisioning/repart.d',
                '--empty=refuse',
                '--dry-run=no',
                '--offline=no',
                '--seed=' + installed['machine_id'],
                '--key-file=' + str(keyfile),
                disk,
            ],
            timeout=PARTITION_SECONDS,
        )
        command(['udevadm', 'settle', '--timeout=30'])
        states = [row for row in geometry(disk) if row['type'].lower() == VAR_GUID]
        require(
            len(states) == 1
            and states[0]['label'] == 'var'
            and states[0]['uuid'] == installed['state_partuuid'],
            'Provisioned state identity differs.',
        )
        device = states[0]['device']
        enroll = ['systemd-cryptenroll', '--unlock-key-file=' + str(keyfile)]
        if tpm:
            command(
                [
                    *enroll,
                    '--tpm2-device=/dev/tpmrm0',
                    '--tpm2-pcrs=7:sha256+15:sha256=' + '0' * 64,
                    '--tpm2-public-key=/sysroot/usr/lib/systemd/tpm2-pcr-public-key.pem',
                    '--tpm2-public-key-pcrs=11',
                    device,
                ]
            )
        # systemd prints the new recovery key exclusively on the selected private tty.
        command([*enroll, '--recovery-key', device], terminal=True, timeout=OPERATOR_SECONDS)
        metadata = json.loads(command(['cryptsetup', 'luksDump', '--dump-json-metadata', device]))
        slots = [
            slot
            for token in metadata['tokens'].values()
            if token['type'] == 'systemd-recovery'
            for slot in token['keyslots']
        ]
        require(len(slots) == 1, 'Provisioned recovery keyslot is ambiguous.')
        offline = getpass.getpass('Enter the recorded offline recovery key: ').encode()
        require(
            matches(device, slots[0], bytearray(offline)),
            'The offline recovery copy did not unlock its slot.',
        )
        finish_state(installed, device, keyfile, tpm=tpm)


def finish_state(installed: dict, device: str, keyfile: Path, *, tpm: bool) -> None:
    """Seed writable zones and record completed external provisioning on the new volume."""
    command(['cryptsetup', 'open', '--key-file=' + str(keyfile), device, 'provision-var'])
    try:
        command(['mount', '-o', 'nodev,nosuid,noexec', '/dev/mapper/provision-var', '/sysroot/var'])
        try:
            dns_seeds = '/usr/share/lanrith/provisioning/dns-zones.conf'
            if Path('/sysroot' + dns_seeds).is_file():
                command(['systemd-tmpfiles', '--root=/sysroot', '--create', dns_seeds])
            if (SYSROOT / 'etc/router-policy-agent/runtime/runtime.json').is_file():
                command(
                    [
                        '/usr/bin/python3',
                        '-I',
                        '/usr/lib/lanrith/lanrith/runtime/factory/policy_store.py',
                        '--root',
                        '/sysroot',
                        '--var',
                        '/sysroot/var',
                    ]
                )
            if tpm:
                command(['systemd-cryptenroll', '--wipe-slot=password', device])
            directory = SYSROOT / Path(installed['state_directory']).relative_to('/')
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            (directory / 'provisioned-v3').touch(mode=0o444, exist_ok=False)
        finally:
            command(['umount', '/sysroot/var'])
    finally:
        command(['cryptsetup', 'close', 'provision-var'])


def provision() -> None:
    """Authenticate the external installer disk before opening its physical console."""
    require(os.geteuid() == 0, 'Installation requires root in the verified initrd.')
    installed = json.loads(read(Path('/sysroot/usr/share/lanrith/installed.json'), 65536))
    secure_boot(required=installed['boot'].get('secure_boot', True))
    disk, _ = verified_root('/sysroot')
    command(['udevadm', 'settle', '--timeout=30'])
    table = json.loads(
        command(['lsblk', '--json', '--paths', '--output', 'NAME,TYPE,PKNAME,PARTLABEL,TRAN', disk])
    )
    devices = table['blockdevices']
    require(
        len(devices) == 1 and devices[0].get('name') == disk and devices[0].get('type') == 'disk',
        'Cannot identify partitions on the verified boot disk.',
    )
    media = [
        item
        for item in devices[0].get('children', [])
        if item.get('type') == 'part' and item.get('partlabel') == 'lanrith-factory-media'
    ]
    require(
        len(media) == 1 and media[0].get('pkname') == disk,
        'Factory payload must be on the single verified boot disk.',
    )
    with Consoles(installed) as console:
        install_media(installed, disk, media, console)


def check_tpm_capability(policy: dict) -> None:
    """Verify the TPM can read the PCRs selected by the measurement policy."""
    pcr.validate(policy)
    pcrs = sorted(set(policy['direct_pcrs'] + policy['signed_pcrs']))
    selection = policy['bank'] + ':' + ','.join(str(pcr) for pcr in pcrs)
    with tempfile.TemporaryDirectory(prefix='lanrith-pcr.') as temporary:
        values = Path(temporary) / 'pcrs'
        # Force the kernel resource-manager device, with no software TPM fallback.
        command(['tpm2_pcrread', '-T', 'device:/dev/tpmrm0', '-o', str(values), selection])
        size = len(pcrs) * hashlib.new(policy['bank']).digest_size
        require(
            len(read(values, size)) == size,
            'TPM lacks the PCRs required by the signed state policy.',
        )


def install_media(installed: dict, disk: str, media: Sequence[dict], console: Consoles) -> None:
    """Authenticate the factory payload and install it on the confirmed target disk."""
    require(
        len(media) == 1 and media[0].get('pkname') == disk,
        'Factory payload must be on the single verified boot disk.',
    )
    console.write(
        'Lanrith factory installer. Verifying the signed USB payload; no target disk has been '
        'changed.\n'
    )
    with tempfile.TemporaryDirectory(prefix='lanrith-media.', dir='/run') as temporary:
        mount = Path(temporary)
        command(['mount', '-o', 'ro,noload,nodev,nosuid,noexec', media[0]['name'], str(mount)])
        try:
            payload = mount / 'release'
            manifest = verify(
                payload,
                Path('/sysroot' + installed['certificate']),
                policy=ReleasePolicy(
                    purpose='factory',
                    image_id=installed['image_id'],
                    expected_configuration=installed['configuration_sha256'],
                ),
                before_hashing=lambda size: extend_startup(io_seconds(size)),
            )
            require(
                manifest['deployment_sequence'] == installed['deployment_sequence']
                and manifest['platform_version'] == installed['platform_version'],
                'Media does not match the booted root.',
            )
            if 'image_contract' in installed:
                require(
                    manifest.get('image_contract') == installed['image_contract'],
                    'Factory image operation contract differs from its verified root.',
                )
            if 'tpm_policy' in installed:
                uki = next(item for item in manifest['artifacts'] if item['role'] == 'uki')
                extend_startup(io_seconds(2 * uki['size']) + 120)
                measured_boot.verify(payload / uki['name'], installed['tpm_policy'])
            if 'tpm_policy' in installed:
                check_tpm_capability(installed['tpm_policy'])
            artifact = next(item for item in manifest['artifacts'] if item['role'] == 'disk')
            raw = payload / artifact['name']
            budget = io_seconds(2 * artifact['size'])
            extend_startup(OPERATOR_SECONDS)
            console.write(
                'You have 15 minutes to select and confirm. Reboot from the factory medium to '
                'retry.\n'
            )
            with input_deadline():
                chosen = target(installed, disk, console)
            extend_startup(budget)
            console.write('Writing the verified image to ' + chosen + '. Do not remove power.\n')
            command(
                ['dd', 'if=' + str(raw), 'of=' + chosen, 'bs=4M', 'conv=fsync', 'status=progress'],
                timeout=budget,
            )
            console.write('Image written. Reading back the target disk...\n')
            extend_startup(budget)
            command(['cmp', '--bytes=' + str(artifact['size']), str(raw), chosen], timeout=budget)
            extend_startup(BOOT_SECONDS)
            command(['sfdisk', '--relocate', 'gpt-bak-std', chosen])
            extend_startup(OPERATOR_SECONDS + PARTITION_SECONDS)
            with input_deadline():
                console.private(lambda: provision_state(installed, chosen))
        finally:
            command(['umount', str(mount)])
    command(['sync'])
    console.write('Installation read-back passed. Remove the factory medium after power-off.\n')
    # The installer holds initrd-switch-root while awaiting confirmation. Ask
    # the manager to terminate processes and unmount filesystems directly,
    # without waiting for that unfinished initrd boot transaction to complete.
    # All target writes are synced and the read-only payload is unmounted first.
    command(['systemctl', '--force', 'poweroff'])
    # Never return into initrd-switch-root on the removable installation medium.
    while True:
        time.sleep(60)


def main(arguments: Sequence[str] | None = None) -> int:
    """Run the physically authorized installation from independent media."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('provision',))
    parser.parse_args(arguments)
    try:
        provision()
    except (ReleaseError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, ReleaseError) else type(error).__name__
        sys.stderr.write('Factory installation failed: ' + detail + '\n')
    return 1
