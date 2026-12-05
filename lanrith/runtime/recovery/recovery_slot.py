"""Repair one signed OS slot offline while preserving GPT and encrypted state."""

import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import struct
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from lanrith.contracts.release import image_contract, release
from lanrith.runtime.boot import device as boot_device
from lanrith.runtime.boot import measured_boot
from lanrith.runtime.recovery import (
    recovery_authority,
    recovery_inputs,
    recovery_state,
    token_inspection,
)
from lanrith.runtime.update import update

RECOVERY_DEVICE_COUNT = 5


def plan(manifest: dict, rows: Sequence[dict], disk: str, esp_uuid: str) -> tuple:
    """Select partitions by signed UUID, never by a free-form device or slot name."""
    release.require(
        manifest['purpose'] == 'update'
        and manifest['architecture'] == 'x86-64'
        and 'image_contract' in manifest,
        'Slot repair requires a steady-state signed update.',
    )
    artifacts = {item['role']: item for item in manifest['artifacts']}
    sequence, image = manifest['deployment_sequence'], manifest['image_id']
    release.require(
        set(artifacts) == set(update.GUIDS) | {'uki'}
        and artifacts['uki']['name'] == f'{image}_{sequence}.efi',
        'Invalid repair payload.',
    )
    selected = {}
    uuids = {esp_uuid}
    for role, guid in update.GUIDS.items():
        artifact = artifacts[role]
        match = re.fullmatch(
            re.escape(f'{image}_{sequence}_')
            + r'('
            + update.UUID
            + r')\.'
            + re.escape(role)
            + r'\.raw',
            artifact['name'],
        )
        release.require(
            match is not None
            and match[1] not in uuids
            and sum(row.get('uuid') == match[1] for row in rows) == 1,
            'Invalid or ambiguous repair partition identity.',
        )
        uuids.add(match[1])
        matches = [
            row
            for row in rows
            if row.get('disk') == disk
            and row.get('type') == guid
            and row.get('uuid') == match[1]
            and row.get('label') == f'l_{sequence}_{role.replace("-", "_")}'
            and not row.get('mounted')
            and type(row.get('size')) is int
            and row['size'] >= artifact['size']
        ]
        release.require(
            len(matches) == 1
            and sum(
                row.get('type') == guid and row.get('label') == matches[0]['label'] for row in rows
            )
            == 1,
            'Bound repair partition is absent, busy or undersized.',
        )
        selected[role] = matches[0]['device']
    esp = recovery_inputs.partition(rows, disk, esp_uuid, recovery_inputs.ESP_GUID)
    state = [
        row
        for row in rows
        if row.get('disk') == disk
        and row.get('type') == boot_device.VAR_GUID
        and row.get('label') == 'var'
        and not row.get('mounted')
    ]
    release.require(
        len(state) == 1
        and len(set(selected.values()) | {esp, state[0]['device']}) == RECOVERY_DEVICE_COUNT,
        'Repair and encrypted state partitions overlap or are ambiguous.',
    )
    return selected, esp, state[0]['device']


def require_target(descriptor: int, target: str, size: int) -> None:
    """Verify the target slot before a recovery repair."""
    identity = os.fstat(descriptor)
    release.require(
        stat.S_ISBLK(identity.st_mode)
        and identity.st_rdev == Path(target).stat().st_rdev
        and struct.unpack('Q', fcntl.ioctl(descriptor, 0x80081272, bytes(8)))[0] >= size,
        'Repair target changed or lacks capacity.',
    )


def copy_partition(source: Path, target: str, record: dict, *, check: Callable[[], None]) -> None:
    """Bound every read and write and verify a pinned exclusive block target."""
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(source_fd)
        release.require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == record['size'],
            'Repair source is unsafe or changed.',
        )
        target_fd = os.open(target, os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            require_target(target_fd, target, record['size'])
            digest, offset = hashlib.sha256(), 0
            while offset < record['size']:
                if offset % (64 * 1024 * 1024) == 0:
                    check()
                chunk = os.read(source_fd, min(4 * 1024 * 1024, record['size'] - offset))
                release.require(chunk, 'Repair source is truncated.')
                digest.update(chunk)
                written = 0
                while written < len(chunk):
                    count = os.pwrite(target_fd, chunk[written:], offset + written)
                    release.require(count > 0, 'Repair target write failed.')
                    written += count
                offset += len(chunk)
            release.require(
                not os.read(source_fd, 1) and digest.hexdigest() == record['sha256'],
                'Repair source changed while writing.',
            )
            os.fsync(target_fd)
            observed, offset = hashlib.sha256(), 0
            while offset < record['size']:
                chunk = os.pread(target_fd, min(4 * 1024 * 1024, record['size'] - offset), offset)
                release.require(chunk, 'Repair read-back is truncated.')
                observed.update(chunk)
                offset += len(chunk)
            release.require(
                observed.hexdigest() == record['sha256'],
                'Repair read-back differs from the signed payload.',
            )
            check()
        finally:
            os.close(target_fd)
    finally:
        os.close(source_fd)


@contextmanager
def writable(disk: str, rows: Sequence[dict], selected: set[int]) -> Iterator[None]:
    """Keep every other partition read-only, including state and the other slot."""
    for row in rows:
        update.command(['blockdev', '--setro', row['device']])
    try:
        update.command(['blockdev', '--setrw', disk])
        for device in selected:
            update.command(['blockdev', '--setrw', device])
        yield
    finally:
        try:
            for device in selected:
                update.command(['blockdev', '--setro', device])
        finally:
            update.command(['blockdev', '--setro', disk])


def _verified_luks_header(state: str, installed: dict) -> dict:
    luks = json.loads(update.command(['cryptsetup', 'luksDump', '--dump-json-metadata', state]))
    token_inspection.enrollment_tokens(
        luks,
        tpm_required=installed['boot'].get('tpm', 'required') == 'required',
        policy=installed.get('tpm_policy'),
    )
    if installed.get('tpm_policy'):
        token_inspection.in_initrd()
        release.require(
            all(
                token_inspection.token_test(state, identifier)
                for identifier, token in luks['tokens'].items()
                if token.get('type') == 'systemd-tpm2'
            ),
            'Repaired image TPM policy cannot unlock this state on the current firmware.',
        )

    return luks


def _uki_targets(mount: Path, artifact: dict) -> tuple[Path, str, list[Path]]:
    folder = mount / 'EFI/Linux'
    release.require(
        folder.is_dir() and not folder.is_symlink(),
        'Repair EFI directory is unavailable.',
    )
    name = artifact['name']
    release.require(
        artifact['size'] <= 512 * 1024 * 1024,
        'Repair UKI exceeds its memory bound.',
    )
    matches = [
        p
        for p in folder.iterdir()
        if re.fullmatch(re.escape(name[:-4]) + r'(?:\+[0-9]+(?:-[0-9]+)?)?\.efi', p.name)
    ]
    release.require(
        len(matches) <= 1 and all(p.is_file() and not p.is_symlink() for p in matches),
        'Repair UKI identity is ambiguous.',
    )
    return folder, name, matches


def _replace_uki(mount: Path, source: Path, artifact: dict, check: Callable[[], None]) -> None:
    folder, name, matches = _uki_targets(mount, artifact)
    temporary = mount / 'EFI' / ('lanrith-repair-' + secrets.token_hex(16) + '.tmp')
    data = release.read(source / name, artifact['size'])
    release.require(
        len(data) == artifact['size'] and hashlib.sha256(data).hexdigest() == artifact['sha256'],
        'Repair UKI changed.',
    )
    with update.writable_esp({'esp': str(mount)}, esp=mount):
        try:
            with temporary.open('xb') as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            check()
            temporary.replace(folder / name)
            update.command(['sync', '-f', str(mount)])
            for old in matches:
                if old.name != name:
                    old.unlink()
            update.command(['sync', '-f', str(mount)])
            release.require(
                release.file_record(folder / name)['sha256'] == artifact['sha256'],
                'Repair UKI read-back differs.',
            )
        finally:
            temporary.unlink(missing_ok=True)


def _repair_disks(value: dict) -> tuple[str, str, tuple, tuple, str]:
    disk = recovery_inputs.canonical_disk(value['disk_by_id'])
    source_disk = recovery_inputs.canonical_disk(value['offline_inputs']['release_disk_by_id'])
    recovery_disk, _ = boot_device.verified_root('/sysroot')
    release.require(
        disk not in (source_disk, recovery_disk),
        'Repair target overlaps its recovery or source disk.',
    )
    before = recovery_inputs.disk_snapshot(disk)
    rows = before[1]
    release.require(
        all(not row.get('mounted') for row in rows), 'Repair target is mounted or held.'
    )
    source_before = recovery_inputs.disk_snapshot(source_disk)
    source_device = recovery_inputs.partition(
        source_before[1],
        source_disk,
        value['offline_inputs']['release_partition_uuid'],
        recovery_inputs.LINUX_GUID,
        label='lanrith-recovery-input',
    )
    for row in rows:
        update.command(['blockdev', '--setro', row['device']])
    update.command(['blockdev', '--setro', disk])
    update.command(['blockdev', '--setro', source_disk])
    update.command(['blockdev', '--setro', source_device])
    return disk, source_disk, before, source_before, source_device


def repair_slot(
    value: dict, secret: bytearray, *, confirm: Callable[[int, str], str | None]
) -> dict:
    """Repair the selected slot under the authenticated recovery policy."""
    release.require(
        recovery_authority.permits('repair', value) and callable(confirm),
        'OS slot repair is not admitted by this recovery image.',
    )
    disk, source_disk, before, source_before, source_device = _repair_disks(value)
    rows = before[1]
    installed = json.loads(
        release.read(Path('/sysroot/usr/share/lanrith/installed.json'), 65536),
        object_pairs_hook=release.unique,
    )
    with recovery_inputs.mounted(source_device, 'ext4') as point:
        source = point / 'release'
        certificate = Path('/sysroot/usr/share/lanrith/owner.crt')
        manifest = release.verify(
            source,
            certificate,
            policy=release.ReleasePolicy(purpose='update', image_id=value['image_id']),
        )
        image_contract.compatible(installed['image_contract'], manifest['image_contract'])
        selected, esp, state = plan(
            manifest, rows, disk, value['offline_inputs']['target_esp_uuid']
        )
        artifacts = {item['role']: item for item in manifest['artifacts']}
        if installed.get('tpm_policy'):
            measured_boot.verify(source / artifacts['uki']['name'], installed['tpm_policy'])
        luks = _verified_luks_header(state, installed)
        with recovery_state.open_readonly(disk, value['state_uuid'], secret) as state_mount:
            retained = recovery_state.retained_contract(state_mount)
            release.require(
                retained['machine_id'] == manifest['image_contract']['machine_id'],
                'Repair state belongs to another machine.',
            )
            image_contract.check_ssh_reader(retained, manifest['image_contract'])
            for name in retained['state'].keys() & manifest['image_contract']['state'].keys():
                release.require(
                    retained['state'][name]['writes']
                    in manifest['image_contract']['state'][name]['reads'],
                    'Repair image cannot read retained state.',
                )
        digest = hashlib.sha256(release.canonical(manifest)).hexdigest()
        release.require(
            confirm(manifest['deployment_sequence'], digest)
            == str(manifest['deployment_sequence']),
            'OS slot repair was not confirmed.',
        )
        esp_mounted = False
        non_targets = {row['device'] for row in rows} - set(selected.values()) - {esp}

        def check() -> None:
            boot_device.secure_boot()
            release.require(
                recovery_inputs.canonical_disk(value['disk_by_id']) == disk
                and recovery_inputs.canonical_disk(value['offline_inputs']['release_disk_by_id'])
                == source_disk
                and all(
                    update.command(['blockdev', '--getro', device]).strip() == '1'
                    for device in non_targets
                ),
                'Repair disk identity or state protection changed.',
            )
            recovery_inputs.stable_snapshot(disk, before, esp if esp_mounted else None)
            recovery_inputs.stable_snapshot(source_disk, source_before, source_device)
            recovery_inputs.verify_mount(point, source_device, 'ext4')

        check()
        with writable(disk, rows, set(selected.values()) | {esp}):
            for role in ('root', 'verity', 'verity-sig'):
                copy_partition(
                    source / artifacts[role]['name'], selected[role], artifacts[role], check=check
                )
            mount = Path(tempfile.mkdtemp(prefix='lanrith-repair-esp.', dir='/run'))
            try:
                update.command(
                    [
                        'mount',
                        '-t',
                        'vfat',
                        '-o',
                        'ro,nodev,nosuid,noexec,umask=0077',
                        '--',
                        esp,
                        str(mount),
                    ]
                )
                esp_mounted = True
                release.require(
                    mount.is_mount() and update.boot_esp({'esp': str(mount)}, disk=disk) == mount,
                    'Repair ESP did not mount on the bound disk.',
                )
                _replace_uki(mount, source, artifacts['uki'], check)
                recovery_inputs.verify_mount(mount, esp, 'vfat')
            finally:
                if mount.is_mount():
                    update.command(['umount', '--', str(mount)])
                    release.require(not mount.is_mount(), 'Repair ESP remains mounted.')
                    esp_mounted = False
                mount.rmdir()
            check()
        check()
        release.require(
            json.loads(update.command(['cryptsetup', 'luksDump', '--dump-json-metadata', state]))
            == luks,
            'Encrypted state metadata changed during OS repair.',
        )
    return {
        'schema': 1,
        'scope': 'offline-slot-repair',
        'deployment_sequence': manifest['deployment_sequence'],
        'state_preserved': True,
        'authorized_to_boot': False,
    }
