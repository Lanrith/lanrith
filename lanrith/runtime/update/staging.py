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

from lanrith.contracts.release import image_contract, release
from lanrith.contracts.release.fallback import validate_fallback_binding
from lanrith.contracts.release.partitions import UPDATE_DISK
from lanrith.contracts.release.release import (
    ReleasePolicy,
    authenticated_manifest,
    read,
    require,
    verify,
)
from lanrith.runtime.update import slot_evidence, slot_state, state_contract, update


class _RunningSlot(NamedTuple):
    """Disk and EFI identity used to bind recovery admission to the running deployment."""

    disk: str
    active: Collection[int]
    esp: Path
    accepted: Path


def _local_fallback(installed: dict, running: _RunningSlot, digest: str, candidate: dict) -> None:
    """Verify the source slot before any writes and preserve its exact identity for rollback."""
    rows = update.geometry(running.disk)
    disk = slot_evidence.disk_identity(rows, installed)
    prior = slot_evidence.inspect(running.esp, rows, installed, installed['deployment_sequence'])
    require(
        prior.identity() == image_contract.installed_identity(installed)
        and prior.manifest['image_contract'] == installed['image_contract']
        and prior.slot['uki_name'] == running.accepted.name,
        'Local release does not match the accepted installation.',
    )
    image_contract.check_policy_predecessor(candidate, prior.digest)
    slot_evidence.check_partitions(prior, rows, running=set(running.active))
    require(
        update.geometry(running.disk) == rows
        and release.file_record(running.accepted)['sha256'] == prior.slot['uki_sha256'],
        'Accepted slot changed during verification.',
    )
    update.require_default(running.accepted)
    directory = Path(installed['state_directory'])
    slot_state.protect(directory)
    slot_state.save(
        directory / 'slot-fallback.json',
        {'schema': 1, **disk, 'candidate_sha256': digest, 'fallback_sha256': prior.digest},
    )


def recovery_admission(
    installed: dict,
    manifest: dict,
    running: _RunningSlot,
) -> None:
    """Reject an update whose authenticated recovery target is not this running slot."""
    require('image_contract' in installed, 'Installed v3 state contract is missing.')
    contract = manifest.get('image_contract', {})
    recovery = contract.get('recovery')
    require(
        isinstance(recovery, dict)
        and recovery.get('image_id') == installed['image_id']
        and recovery.get('sequence') == manifest['deployment_sequence'],
        'Update lacks a bound recovery path to the accepted image.',
    )
    binding = recovery['binding']
    validate_fallback_binding(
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
            update.partition_digest(rows[0]['device'], item['size']) == item['sha256'],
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
        # Requisite= checks current unit state again for each transaction.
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
        running = _RunningSlot(disk, active_partitions, esp, accepted)
        local = image_contract.local_recovery(manifest['image_contract'])
        if local:
            raw = read(directory / 'release.json', release.MAX_MANIFEST_BYTES)
            require(release.document(raw) == manifest, 'Admitted manifest changed.')
            digest = hashlib.sha256(raw).hexdigest()
            _local_fallback(installed, running, digest, manifest['image_contract'])
        else:
            recovery_admission(installed, manifest, running)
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
        require(
            update.root_disk() == (disk, active_partitions)
            and update.boot_esp(installed, disk=disk) == esp
            and update.geometry(disk) == admitted_rows,
            'Slot geometry or use changed before staging.',
        )
        _transfer(directory, value, running, installed, local=local)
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
        if local:
            stored = slot_evidence.read_slot(esp, value['partitions']['root']['number'], installed)
            require(stored.digest == digest, 'Staged slot evidence changed.')
            slot_evidence.check_partitions(stored, observed)
        update.require_default(accepted)
        # Boot selection changes only the root-only EFI variable. The ESP has
        # already returned to read-only before its bytes are authenticated.
        update.select_boot_once(candidates[0])
        return value


def _transfer(
    directory: Path, value: dict, running: _RunningSlot, installed: dict, *, local: bool
) -> None:
    disk, esp = running.disk, running.esp
    # The root-only link records the admitted physical disk for this transaction.
    # A stopped worker can leave its link behind. The image lock excludes other writers.
    if UPDATE_DISK.is_symlink():
        UPDATE_DISK.unlink()
    UPDATE_DISK.symlink_to(disk)
    try:
        with update.writable_esp(installed, esp=esp):
            # Relabel only the already-selected inactive slots. Active data is never a target.
            for target in value['partitions'].values():
                update.command(['sfdisk', '--part-label', disk, str(target['number']), '_empty'])
            sysupdate = shutil.which('systemd-sysupdate') or '/usr/lib/systemd/systemd-sysupdate'
            update.command(
                [
                    sysupdate,
                    '--definitions=' + str(update.TRANSFER_DIRECTORY),
                    '--transfer-source=' + str(directory),
                    '--verify=no',
                    'update',
                    str(value['sequence']),
                ],
                timeout=900,
                esp=esp,
            )
            if local:
                slot_evidence.store(esp, directory, value['partitions']['root']['number'])
    finally:
        UPDATE_DISK.unlink()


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
        update.plan(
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
