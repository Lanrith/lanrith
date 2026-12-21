"""Select and provision the installation target in the verified initrd."""

import argparse
import contextlib
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

from lanrith.contracts.boot import pcr
from lanrith.contracts.release.partitions import GUIDS
from lanrith.contracts.release.release import (
    ReleaseError,
    ReleasePolicy,
    file_record,
    read,
    require,
    verify,
)
from lanrith.runtime.boot import measured_boot
from lanrith.runtime.boot.device import secure_boot, verified_root
from lanrith.runtime.factory import boot_default, payload
from lanrith.runtime.factory.deadline import (
    BOOT_SECONDS,
    OPERATOR_SECONDS,
    extend_startup,
    input_deadline,
)
from lanrith.runtime.factory.factory_console import Consoles, require_physical_input
from lanrith.runtime.factory.wizard import Wizard, label, network_checks, transfer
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


def provision_state(
    installed: dict, disk: str, state_secret: bytes | None = None, definitions: Path | None = None
) -> None:
    """Prepare the confirmed disk and verify its independent offline recovery key."""
    require_physical_input(installed)
    tpm = installed['boot'].get('tpm', 'required') == 'required'
    with tempfile.TemporaryDirectory(prefix='lanrith-install-key.', dir='/run') as tmp:
        keyfile = Path(tmp) / 'unlock'
        if tpm or (definitions is not None and state_secret is None):
            secret = os.urandom(64)
        elif state_secret is not None:
            secret = state_secret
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
                '--definitions=' + str(definitions or '/usr/lib/lanrith/provisioning/repart.d'),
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
        with contextlib.ExitStack() as mounts:
            if definitions is not None:
                roots = [
                    p
                    for p in geometry(disk)
                    if p['type'] == GUIDS['root']
                    and p['label'] == installed['active_labels']['root']
                ]
                require(len(roots) == 1, 'Written owner root partition is ambiguous.')
                command(
                    [
                        'mount',
                        '-t',
                        'erofs',
                        '-o',
                        'ro,nodev,nosuid,noexec',
                        roots[0]['device'],
                        '/sysroot',
                    ]
                )
                mounts.callback(command, ['umount', '/sysroot'])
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
            if definitions is None:
                command(
                    [*enroll, '--recovery-key', device], terminal=True, timeout=OPERATOR_SECONDS
                )
            else:
                offline_key = command([*enroll, '--recovery-key', device]).strip()
                require(
                    re.fullmatch(
                        r'(?:[cbdefghijklnrtuv]{8}-){7}[cbdefghijklnrtuv]{8}', offline_key
                    ),
                    'Could not read the generated offline recovery key.',
                )
            metadata = json.loads(
                command(['cryptsetup', 'luksDump', '--dump-json-metadata', device])
            )
            slots = [
                slot
                for token in metadata['tokens'].values()
                if token['type'] == 'systemd-recovery'
                for slot in token['keyslots']
            ]
            require(len(slots) == 1, 'Provisioned recovery keyslot is ambiguous.')
            if definitions is None:
                offline_key = getpass.getpass('Enter the recorded offline recovery key: ')
            require(
                matches(device, slots[0], bytearray(offline_key, 'ascii')),
                'The offline recovery copy did not unlock its slot.',
            )
            if definitions is not None:
                with os.fdopen(os.dup(0), 'r+b', buffering=0) as terminal:
                    Wizard({terminal.fileno(): terminal}).recovery_key(
                        offline_key, boot_key=not tpm and state_secret is None
                    )
            finish_state(
                installed,
                device,
                keyfile,
                retire_password=tpm or (definitions is not None and state_secret is None),
            )


def finish_state(installed: dict, device: str, keyfile: Path, *, retire_password: bool) -> None:
    """Seed writable zones and record completed external provisioning on the new volume."""
    command(['cryptsetup', 'open', '--key-file=' + str(keyfile), device, 'provision-var'])
    try:
        command(['mount', '-o', 'nodev,nosuid,noexec', '/dev/mapper/provision-var', '/sysroot/var'])
        try:
            dns_seeds = SYSROOT / 'usr/share/lanrith/provisioning/dns-zones.conf'
            if dns_seeds.is_file():
                command(['systemd-tmpfiles', f'--root={SYSROOT}', '--create', dns_seeds])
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
            if retire_password:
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
        if 'factory_payload' in installed:
            guided_install(installed, disk, media[0]['name'], console)
        else:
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


def _confirm_default(reset: boot_default.Reinstall, manifest: dict, console: Consoles) -> str:
    uki = next(item for item in manifest['artifacts'] if item['role'] == 'uki')
    require(uki['name'] == reset.replacement, 'Unexpected factory boot entry.')

    console.write(reset.message() + '\n')
    require(
        console.input('Type CLEAR-OLD-DEFAULT to continue: ') == 'CLEAR-OLD-DEFAULT',
        'Installation cancelled before writing.',
    )
    return uki['sha256']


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
                reset = boot_default.review(disk, chosen, installed)
                if reset:
                    digest = _confirm_default(reset, manifest, console)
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
            if reset:
                extend_startup(BOOT_SECONDS)
                boot_default.reconcile(reset, digest)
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


def disk_choices(installed: dict, boot: str, minimum: int) -> dict:
    """Return one stable identity per eligible whole disk."""
    rows = json.loads(
        command(
            [
                'lsblk',
                '--json',
                '--bytes',
                '--paths',
                '--output',
                'NAME,TYPE,SIZE,RO,LOG-SEC,MOUNTPOINTS,MODEL,SERIAL,TRAN,MAJ:MIN',
            ]
        )
    )['blockdevices']
    allowed = {
        r['name']: r for r in rows if profile_allows(installed, r) and eligible(r, boot, minimum)
    }
    selected = {}
    pinned = installed['storage'].get('target')
    for path in sorted(Path('/dev/disk/by-id').glob('*')):
        name = str(path.resolve())
        if (
            name in allowed
            and path.is_symlink()
            and '-part' not in path.name
            and (not pinned or str(path) == pinned)
        ):
            row = allowed[name]
            row['diskseq'] = (
                (Path('/sys/dev/block') / row['maj:min'] / 'diskseq').read_text().strip()
            )
            selected.setdefault(name, (str(path), row))
    return dict(selected.values())


def choose_disk(
    ui: Wizard, installed: dict, boot: str, size: int
) -> tuple[str, dict, bytes | None]:
    """Repeat the selection after Back or a change in the target inventory."""
    secret = None
    manual = installed.get('boot', {}).get('tpm', 'required') != 'required'
    while True:
        disks = disk_choices(installed, boot, size)
        if not disks:
            ui.rescan(
                'No eligible disk. Check the configured target, capacity, mounts '
                'and write protection.\nRequired: ' + str(size // (1024**2)) + ' MiB.'
            )
            continue
        options = []
        for identity, row in disks.items():
            summary = (
                f'{label(row.get("model"))}  {label(row.get("serial"))}  '
                f'{row["size"] // 1024**2} MiB  {row["name"]}'
            )
            options.extend((identity, summary))
        if manual:
            options.extend(
                (
                    'Boot passphrase',
                    'Change passphrase' if secret else 'Set a passphrase (optional)',
                )
            )
        selected = ui.dialog(
            'Select disk',
            '--menu',
            'Select the disk to erase:',
            '18',
            '76',
            '9',
            *options,
        )
        if manual and selected == 'Boot passphrase':
            secret = state_password(ui, secret)
            continue
        require(selected in disks, 'Installation cancelled before writing.')
        row = disks[selected]
        message = (
            f'All data on this disk will be erased.\n\n{label(row.get("model"))}  '
            f'{label(row.get("serial"))}\n{row["size"] // 1024**2} MiB\n{selected}'
        )
        if manual:
            message += (
                '\n\nUse your passphrase at boot.'
                if secret
                else '\n\nUse the generated recovery key at boot.'
            )
        if (
            ui.dialog(
                'Review installation',
                '--defaultno',
                '--yes-button',
                'Erase and install',
                '--no-button',
                'Back',
                '--yesno',
                message,
                '16',
                '74',
            )
            is None
        ):
            continue
        require(
            disk_choices(installed, boot, size).get(selected) == row,
            'Selected disk changed before writing.',
        )
        return selected, row, secret


def unlock_profile(ui: Wizard, media: Path, *, protected: bool) -> tuple[dict, str | None]:
    """Unlock verified media on the owning console, allowing password corrections."""
    while True:
        password = (
            ui.password('Enter the release passphrase to unlock this installer.')
            if protected
            else None
        )
        try:
            with payload.contents(media / 'profile', password) as source:
                raw = source.read(2**20 + 1)
                require(0 < len(raw) <= 2**20, 'Invalid factory profile length.')
            return json.loads(raw), password
        except (ReleaseError, EOFError):
            if not protected:
                raise
            require(
                ui.dialog(
                    'Unlock',
                    '--yes-button',
                    'Retry',
                    '--no-button',
                    'Cancel',
                    '--yesno',
                    'Could not unlock this installer. Try the release passphrase again.',
                    '10',
                    '70',
                )
                is not None,
                'Installation cancelled before writing.',
            )


def state_password(ui: Wizard, previous: bytes | None) -> bytes | None:
    """Allow edits before erasure and preserve the current choice on Back."""
    while True:
        password = ui.dialog(
            'Boot passphrase',
            '--cancel-button',
            'Back',
            '--passwordbox',
            'Choose a boot passphrase (at least 24 characters). '
            'Leave empty to use the generated recovery key.',
            '12',
            '70',
        )
        if password is None:
            return previous
        if not password:
            return None
        if len(password) >= MIN_STATE_PASSPHRASE_LENGTH:
            repeat = ui.dialog(
                'Confirm boot passphrase',
                '--cancel-button',
                'Back',
                '--passwordbox',
                'Repeat the boot passphrase.',
                '10',
                '68',
            )
            if repeat is None:
                continue
            if repeat == password:
                return password.encode()
        ui.dialog(
            'Boot passphrase',
            '--msgbox',
            'Passphrases must match and be at least 24 characters.',
            '10',
            '70',
        )


def check_install_profile(
    profile: dict, media: Path, password: str | None, ui: Wizard, private: Path
) -> None:
    """Verify the installed UKI, signed disk bytes and offline NIC selectors."""
    installed = profile['installed']
    if 'tpm_policy' in installed:
        with (
            payload.contents(media / 'uki', password) as source,
            (private / 'installed.efi').open('xb') as uki,
        ):
            shutil.copyfileobj(source, uki)
        measured_boot.verify(private / 'installed.efi', installed['tpm_policy'])
        check_tpm_capability(installed['tpm_policy'])
    artifact = profile['disk']
    extend_startup(io_seconds(artifact['size']))
    with (
        payload.contents(media / 'disk', password) as source,
        ui.progress('Checking installation image') as progress,
    ):
        require(
            transfer(source, artifact['size'], progress) == artifact['sha256']
            and not source.read(1),
            'Installation image failed verification.',
        )
    while issues := network_checks(profile['interfaces']):
        ui.rescan('\n'.join(issues))
    require(
        ui.dialog(
            'Hardware checks',
            '--ok-button',
            'Continue',
            '--msgbox',
            'Verified installation media\nFirmware boot policy passed\n'
            + (
                'Required TPM measurements passed\n'
                if 'tpm_policy' in installed
                else 'State unlock at boot: generated recovery key or optional passphrase\n'
            )
            + 'All configured network ports matched.',
            '13',
            '68',
        )
        is not None,
        'Installation cancelled before writing.',
    )


def copy_install(
    ui: Wizard, storage: dict, source_path: Path, password: str | None, row: dict
) -> None:
    """Write through the checked disk descriptor and hash its bytes back."""
    budget = io_seconds(storage['size'])
    descriptor = os.open(row['name'], os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'r+b', buffering=0) as target:
        info = os.fstat(target.fileno())
        require(
            f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}' == row['maj:min'],
            'Target disk device changed.',
        )
        require(
            (Path('/sys/dev/block') / row['maj:min'] / 'diskseq').read_text().strip()
            == str(row['diskseq']),
            'Target disk generation changed.',
        )
        extend_startup(budget)
        with (
            payload.contents(source_path, password) as source,
            ui.progress('Writing installation image') as progress,
        ):
            require(
                transfer(source, storage['size'], progress, target) == storage['sha256']
                and not source.read(1),
                'Source changed while writing the target.',
            )
        os.fsync(target.fileno())
        target.seek(0)
        extend_startup(budget)
        with ui.progress('Reading back the installed disk') as progress:
            require(
                transfer(target, storage['size'], progress) == storage['sha256'],
                'Target read-back failed.',
            )


def verify_factory_files(binding: dict, media: Path, ui: Wizard) -> None:
    """Check the payload against records from the signed boot filesystem before unlock."""
    records = binding['files']
    total = sum(records[name]['size'] for name in ('profile', 'uki', 'disk'))
    extend_startup(io_seconds(total))
    with ui.progress('Checking signed installation media') as progress:
        completed = previous = 0

        def advance(size: int) -> None:
            nonlocal previous
            require(size <= record['size'], 'Payload exceeds its signed size.')
            percent = (completed + size) * 100 // total
            if percent != previous:
                progress(percent)
                previous = percent

        for name in ('profile', 'uki', 'disk'):
            record = records[name]
            require(
                file_record(media / name, progress=advance) == record,
                'Payload differs from the signed installer.',
            )
            completed += record['size']


def review_default(
    ui: Wizard, boot: str, row: dict, installed: dict
) -> boot_default.Reinstall | None:
    """Require separate physical consent to clear an obsolete boot preference."""
    reset = boot_default.review(boot, row['name'], installed)
    if reset:
        require(
            reset.generation == (row['maj:min'], int(row['diskseq'])), 'Installation disk changed.'
        )
        require(
            ui.dialog(
                'Previous boot default',
                '--defaultno',
                '--yes-button',
                'Clear after install',
                '--no-button',
                'Cancel',
                '--yesno',
                reset.message(),
                '14',
                '74',
            )
            is not None,
            'Installation cancelled before writing.',
        )
    return reset


def _installation_digest(installed: dict, media: Path, password: str | None) -> str:
    # TPM installations already extracted this authenticated UKI.
    uki = media.parent / 'installed.efi'
    if 'tpm_policy' not in installed:
        with payload.contents(media / 'uki', password) as source, uki.open('xb') as target:
            shutil.copyfileobj(source, target)
    return file_record(uki)['sha256']


def guided_install(bootstrap: dict, boot: str, partition: str, console: Consoles) -> None:
    """Run the guided factory flow with the payload bound to the verified root."""
    with tempfile.TemporaryDirectory(dir='/run') as temporary, console.screens() as terminals:
        ui = Wizard(terminals)
        directory = Path(temporary)
        media = directory / 'media'
        media.mkdir()
        command(
            ['mount', '-t', 'ext4', '-o', 'ro,noload,nodev,nosuid,noexec', partition, str(media)]
        )
        try:
            binding = bootstrap['factory_payload']
            verify_factory_files(binding, media, ui)
            extend_startup(OPERATOR_SECONDS)
            profile, password = unlock_profile(ui, media, protected=binding['protected'])
            installed = profile['installed']
            check_install_profile(profile, media, password, ui, directory)
            extend_startup(OPERATOR_SECONDS)
            definitions = directory / 'repart.d'
            definitions.mkdir()
            for name, value in profile['definitions'].items():
                require(
                    re.fullmatch(r'[a-zA-Z0-9_-]+\.conf', name), 'Invalid partition definition.'
                )
                (definitions / name).write_text(value)
            _, row, secret = choose_disk(
                ui, installed, boot, max(minimum_size(installed), profile['disk']['size'])
            )
            reset = review_default(ui, boot, row, installed)
            if reset:
                digest = _installation_digest(installed, media, password)
            (console.owner,) = ui.terminals
            stage = 'writing and verifying the selected disk'
            try:
                copy_install(ui, profile['disk'], media / 'disk', password, row)
                stage = 'updating the partition table'
                command(['sfdisk', '--relocate', 'gpt-bak-std', row['name']])
                command(['udevadm', 'settle', '--timeout=30'])
                stage = 'enrolling encrypted state'
                console.write('Preparing encrypted state and the offline recovery key.\n')
                extend_startup(OPERATOR_SECONDS + PARTITION_SECONDS)
                with input_deadline():
                    console.private(
                        lambda: provision_state(installed, row['name'], secret, definitions)
                    )
                if reset:
                    stage = 'checking the installed EFI entry and clearing the old boot default'
                    extend_startup(BOOT_SECONDS)
                    boot_default.reconcile(reset, digest)
            except (OSError, ValueError, subprocess.SubprocessError):
                console.write(
                    f'Installation interrupted while {stage}. '
                    'The disk may contain a partial install. Boot this medium to reinstall.\n'
                )
                raise
        finally:
            command(['umount', str(media)])
    command(['sync'])
    console.write('Installation read-back passed. Remove the factory medium after power-off.\n')
    command(['systemctl', '--force', 'poweroff'])
    while True:
        time.sleep(60)


def explain_stop() -> None:
    """Show the operator a safe diagnostic after emergency isolation stops the boot jobs."""
    try:
        secure_boot()
    except (OSError, ReleaseError):
        message = (
            'Lanrith installer stopped because UEFI Secure Boot could not be verified.\n'
            'Enable Secure Boot in User Mode and restart from the USB. Keep the firmware keys.'
        )
    else:
        message = 'Lanrith installer stopped. Check the boot errors and verify the installer USB.'
    sys.stdout.write('\n' + message + '\n')


def main(arguments: Sequence[str] | None = None) -> int:
    """Run the physically authorized installation from independent media."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('provision', 'explain-stop'))
    if parser.parse_args(arguments).command == 'explain-stop':
        explain_stop()
        return 0
    try:
        provision()
    except (ReleaseError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, ReleaseError) else type(error).__name__
        sys.stderr.write('Factory installation failed: ' + detail + '\n')
    return 1
