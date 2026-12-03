"""Admit signed updates against the running slot and stage the verified inactive image."""

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import time
from collections.abc import Collection
from pathlib import Path
from typing import NamedTuple

from lanrith.contracts.release import release
from lanrith.contracts.release.release import (
    ReleasePolicy,
    authenticated_manifest,
    read,
    require,
    verify,
)
from lanrith.runtime.boot import early_failure, measured_boot, tpm_migration
from lanrith.runtime.update import state_contract, update


class _RunningSlot(NamedTuple):
    """Disk and EFI identity used to bind recovery admission to the running deployment."""

    disk: str
    active: Collection[int]
    esp: Path
    accepted: Path


def recovery_admission(
    installed: dict,
    manifest: dict,
    running: _RunningSlot,
) -> None:
    """Reject an update whose authenticated recovery target is not this running slot."""
    if 'image_contract' not in installed:
        return
    contract = manifest.get('image_contract', {})
    recovery = contract.get('recovery')
    require(
        isinstance(recovery, dict)
        and recovery.get('image_id') == installed['image_id']
        and recovery.get('sequence') == manifest['deployment_sequence'],
        'Update lacks a bound recovery path to the accepted image.',
    )
    binding = recovery['binding']
    early_failure.validate_fallback_binding(
        binding, image=installed['image_id'], current_sequence=manifest['deployment_sequence']
    )
    require(
        str(Path(binding['disk_by_id']).resolve(strict=True)) == running.disk,
        'Update recovery binding selects another disk.',
    )
    bound = binding['release']
    require(
        bound['sequence'] == installed['deployment_sequence']
        and bound['uki_name'] == installed['uki_name']
        and release.file_record(running.accepted)['sha256'] == bound['uki_sha256'],
        'Update recovery image is not the accepted running image.',
    )
    if installed.get('tpm_policy'):
        measured_boot.check_measurement_budget(running.accepted)
    before = update.geometry(running.disk)
    esps = [
        row
        for row in before
        if row.get('uuid') == binding['esp_uuid']
        and row.get('disk') == running.disk
        and row.get('type') == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
    ]
    require(
        len(esps) == 1 and update.boot_esp(installed, disk=running.disk) == running.esp,
        'Update recovery ESP differs.',
    )
    for role, item in bound['partitions'].items():
        rows = [
            row
            for row in before
            if row.get('disk') == running.disk
            and row.get('type') == update.GUIDS[role]
            and row.get('uuid') == item['uuid']
            and row.get('label') == installed['active_labels'][role]
            and row.get('label') == item['label']
            and row.get('size', 0) >= item['size']
        ]
        require(
            len(rows) == 1 and (role == 'verity-sig' or rows[0].get('number') in running.active),
            'Update recovery partition is not in the running slot.',
        )
        require(
            tpm_migration.partition_digest(rows[0]['device'], item['size']) == item['sha256'],
            'Update recovery partition differs from its signed payload.',
        )
    require(
        before == update.geometry(running.disk)
        and release.file_record(running.accepted)['sha256'] == bound['uki_sha256'],
        'Update recovery target changed during admission.',
    )


def stage_locked(directory: Path, installed_path: Path) -> dict:
    """Stage an admitted root-owned inbox through the ordinary A/B mechanism."""
    require(os.geteuid() == 0, 'Update staging requires the root-owned admission helper.')
    installed = json.loads(read(installed_path, 65536))
    require(
        installed_path.stat().st_uid == 0 and not installed_path.stat().st_mode & 0o022,
        'Installed update policy must be root-owned and immutable to users.',
    )
    inbox = Path(installed['state_directory']) / 'update-inbox'
    require(
        directory.resolve() == directory.absolute()
        and directory.parent == inbox
        and directory.stat().st_uid == 0
        and not directory.stat().st_mode & 0o077,
        'Update must be an exclusive root-owned inbox directory.',
    )
    esp = update.boot_esp(installed)
    current = Path(update.command(['bootctl', '--print-stub-path']).strip())
    accepted = update.accepted_boot(current, installed['uki_name'], esp)
    lock_path = Path(installed.get('lock_path', update.IMAGE_LOCK_DIR / 'lanrith-update.lock'))
    # Older installed policies could name a lock under /run/lock. Preserve the
    # name inside the protected directory shared by all entry points.
    require(
        lock_path.parent in (update.IMAGE_LOCK_DIR, Path('/run/lock'))
        and re.fullmatch(r'[A-Za-z0-9_-]+\.lock', lock_path.name)
        and lock_path.name != update.OPERATION_LOCK_NAME,
        'Unsafe update lock path.',
    )
    with update.image_lock(lock_path.name):
        # A completed target can outlive a required listener or route. This oneshot
        # has no RemainAfterExit, so PID 1 runs fresh probes outside the socket
        # executor's network sandbox and returns the result of this boot's job.
        update.command(['systemctl', 'start', 'lanrith-health.service'], timeout=70)
        update.require_default(accepted)
        manifest = verify(
            directory,
            Path(installed['certificate']),
            policy=ReleasePolicy(
                purpose='update',
                image_id=installed['update_image_id'],
                minimum_sequence=installed['deployment_sequence'],
            ),
        )
        state_contract.admit_update(installed, manifest)
        require(esp.is_mount(), 'EFI filesystem must be mounted.')
        disk, active_partitions = update.root_disk()
        recovery_admission(
            installed, manifest, _RunningSlot(disk, active_partitions, esp, accepted)
        )
        admitted_rows = update.geometry(disk)
        value = update.plan(
            manifest,
            installed,
            admitted_rows,
            target=update.DeploymentTarget(
                disk=disk,
                active_partitions=active_partitions,
                esp_available=shutil.disk_usage(esp).free,
            ),
        )
        if 'tpm_policy' in installed:
            candidate = next(item for item in manifest['artifacts'] if item['role'] == 'uki')
            measured_boot.verify(directory / candidate['name'], installed['tpm_policy'])
        require(
            update.root_disk() == (disk, active_partitions)
            and update.boot_esp(installed, disk=disk) == esp
            and update.geometry(disk) == admitted_rows,
            'Slot geometry or use changed before staging.',
        )
        with (
            update.writable_esp(installed, esp=esp),
            tempfile.TemporaryDirectory(prefix='lanrith-update.', dir='/run') as temporary,
        ):
            definitions = Path(temporary)
            for name, contents in update.transfers(value, directory, esp).items():
                (definitions / name).write_text(contents)
            # Relabel only the already-selected inactive slots. Active data is never a target.
            for target in value['partitions'].values():
                update.command(['sfdisk', '--part-label', disk, str(target['number']), '_empty'])
            sysupdate = shutil.which('systemd-sysupdate') or '/usr/lib/systemd/systemd-sysupdate'
            update.command(
                [
                    sysupdate,
                    '--definitions=' + str(definitions),
                    '--verify=no',
                    'update',
                    str(value['sequence']),
                ],
                timeout=900,
            )
        deadline = time.monotonic() + 15
        while True:
            observed = update.geometry(disk)
            complete = all(
                any(
                    partition['number'] == target['number']
                    and partition['label'] == target['label']
                    and partition['uuid'] == target['uuid']
                    for partition in observed
                )
                for target in value['partitions'].values()
            )
            if complete or time.monotonic() >= deadline:
                break
            time.sleep(0.25)
        require(complete, 'Staged partition identity differs from the admitted plan.')
        candidates = list(
            (esp / 'EFI/Linux').glob(f'{value["image_id"]}_{value["sequence"]}+*.efi')
        )
        require(
            len(candidates) == 1 and candidates[0].is_file() and not candidates[0].is_symlink(),
            'Staging did not produce exactly one pending UKI.',
        )
        expected = next(item for item in manifest['artifacts'] if item['role'] == 'uki')

        observed_uki = release.file_record(candidates[0])
        require(
            observed_uki['sha256'] == expected['sha256']
            and observed_uki['size'] == expected['size'],
            'Staged UKI differs from the admitted bytes.',
        )
        update.require_default(accepted)
        # Boot selection changes only the root-only EFI variable. The ESP has
        # already returned to read-only before its bytes are authenticated.
        update.select_boot_once(candidates[0])
        return value


def promote_locked(
    source: Path, installed_path: Path, *, expected_digest: str | None = None
) -> Path:
    """Pin the untrusted directory before inspecting or copying any of its members."""
    installed = json.loads(read(installed_path, 65536))
    upload = update.upload_directory(installed)
    require(
        source.is_absolute()
        and source.parent == upload
        and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', source.name),
        'Unsafe upload identifier.',
    )
    parent = os.open(upload, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        descriptor = os.open(
            source.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent
        )
        try:
            return _promote(source, descriptor, installed_path, expected_digest=expected_digest)
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


def _upload_members(directory_fd: int) -> set[str]:
    with os.scandir(directory_fd) as entries:
        return {entry.name for entry in entries}


def _promote(
    source: Path, source_fd: int, installed_path: Path, *, expected_digest: str | None
) -> Path:
    require(os.geteuid() == 0, 'Update promotion requires root.')
    installed = json.loads(read(installed_path, 65536))
    require(
        installed_path.stat().st_uid == 0 and not installed_path.stat().st_mode & 0o022,
        'Installed update policy is not protected.',
    )
    upload = update.upload_directory(installed)
    require(
        source.is_absolute()
        and source.resolve() == source
        and source.parent == upload
        and source.is_dir()
        and not source.is_symlink(),
        'Upload is outside the declared staging directory.',
    )
    inbox = Path(installed['state_directory']) / 'update-inbox'
    inbox.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(
        inbox.resolve() == inbox
        and inbox.stat().st_uid == 0
        and stat.S_IMODE(inbox.stat().st_mode) == stat.S_IRWXU,
        'Unsafe root update inbox.',
    )
    certificate = Path(installed['certificate'])
    policy = ReleasePolicy(
        purpose='update',
        image_id=installed['update_image_id'],
        minimum_sequence=installed['deployment_sequence'],
    )
    with tempfile.TemporaryDirectory(prefix='.upload-', dir=inbox) as temporary:
        root = Path(temporary)
        metadata = {'release.json': 65536, 'release.json.sig': 16384}
        for name, limit in metadata.items():
            update.copy_member(source_fd, root, name, limit)
        data = read(root / 'release.json', 65536)
        signature = read(root / 'release.json.sig', 16384)
        if expected_digest is not None:
            require(
                isinstance(expected_digest, str)
                and hashlib.sha256(data).hexdigest() == expected_digest,
                'Uploaded manifest identity differs.',
            )
        manifest = authenticated_manifest(data, signature, certificate, policy=policy)
        state_contract.admit_update(installed, manifest)
        members = {artifact['name']: artifact['size'] for artifact in manifest['artifacts']}
        names = set(metadata) | set(members)
        require(_upload_members(source_fd) == names, 'Upload has unexpected members.')
        esp = update.boot_esp(installed)
        require(esp.is_mount(), 'EFI filesystem must be mounted before upload admission.')
        disk, active = update.root_disk()
        update.upload_limits(
            manifest,
            installed,
            update.geometry(disk),
            target=update.DeploymentTarget(
                disk=disk, active_partitions=active, esp_available=shutil.disk_usage(esp).free
            ),
        )
        require(
            shutil.disk_usage(inbox).free >= sum(members.values()) + 64 * 1024 * 1024,
            'Persistent state lacks space for authenticated promotion and reserves.',
        )
        for name, limit in members.items():
            update.copy_member(source_fd, root, name, limit)
        require(
            verify(root, certificate, policy=policy) == manifest
            and _upload_members(source_fd) == names
            and read('release.json', 65536, dir_fd=source_fd) == data
            and read('release.json.sig', 16384, dir_fd=source_fd) == signature,
            'Upload changed during promotion.',
        )
        destination = inbox / str(manifest['deployment_sequence'])
        if destination.exists():
            require(
                not destination.is_symlink() and read(destination / 'release.json', 65536) == data,
                'Inbox already contains a different deployment.',
            )
            require(
                verify(destination, certificate, policy=policy) == manifest,
                'Existing inbox release differs.',
            )
        else:
            update.sync_directory(root)
            root.rename(destination)
            root.mkdir(mode=0o700)  # Preserve TemporaryDirectory's cleanup ownership.
    update.sync_directory(inbox)
    return destination
