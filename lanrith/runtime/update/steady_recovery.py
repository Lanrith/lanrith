"""Authenticate rollback compatibility for fresh steady-state installations."""

from collections.abc import Callable
from pathlib import Path

from lanrith.contracts.release import image_contract, release
from lanrith.contracts.release.fallback import validate_fallback_binding
from lanrith.runtime.update import image_operation, slot_evidence, state_contract, update


def runtime_fallback(
    installed: dict, *, restore_promoted: bool = False, restored: Callable[[], object] | None = None
) -> None:
    """Recheck the accepted slot and retained state before a userspace fallback."""
    if image_contract.local_recovery(installed['image_contract']):
        uki, selected = _local_target(installed, restore_promoted=restore_promoted)
    else:
        uki, selected = _legacy_target(installed, restore_promoted=restore_promoted)

    release.require(
        update.default_entry() == selected,
        'Persistent selector changed during fallback verification.',
    )
    if selected != uki.name:
        update.command(['bootctl', 'set-default', uki.name])
    update.require_default(uki)
    if restored is not None:
        restored()
    update.command(['systemctl', '--force', 'reboot'])


def _local_target(installed: dict, *, restore_promoted: bool) -> tuple[Path, str]:
    record = image_operation.load(installed)
    release.require(record is not None, 'Missing update transaction.')
    disk, active = update.root_disk()
    esp = update.boot_esp(installed, disk=disk)
    rows = update.geometry(disk)
    selected = update.default_entry()
    prior = slot_evidence.inspect(esp, rows, installed, record['fallback']['deployment_sequence'])
    slot_evidence.receipt(installed, record, rows, prior)
    state_contract.check_retained(
        state_contract.retained(installed), prior.manifest['image_contract']
    )

    uki = esp / 'EFI/Linux' / prior.slot['uki_name']
    release.require(
        selected == uki.name or (restore_promoted and selected == installed['uki_name']),
        'Persistent selector differs from the local fallback.',
    )
    slot_evidence.check_partitions(prior, rows)
    release.require(
        update.root_disk() == (disk, active)
        and update.geometry(disk) == rows
        and update.boot_esp(installed, disk=disk) == esp
        and release.file_record(uki)['sha256'] == prior.slot['uki_sha256'],
        'Local fallback changed during inspection.',
    )
    return uki, selected


def _legacy_target(installed: dict, *, restore_promoted: bool) -> tuple[Path, str]:
    value = installed['image_contract']['recovery']
    release.require(
        isinstance(value, dict)
        and value['sequence'] == installed['deployment_sequence']
        and value['image_id'] == installed['image_id'],
        'Running image has no bound fallback.',
    )
    validate_fallback_binding(
        value['binding'],
        image=installed['image_id'],
        current_sequence=installed['deployment_sequence'],
    )
    previous = installed['recovery_state']['fallback_contract']
    image_contract.compatible(installed['image_contract'], previous)
    state_contract.check_retained(state_contract.retained(installed), previous)
    disk, active = update.root_disk()
    release.require(
        str(Path(value['binding']['disk_by_id']).resolve(strict=True)) == disk,
        'Runtime fallback disk differs.',
    )
    esp = update.boot_esp(installed, disk=disk)
    bound = value['binding']['release']
    uki = esp / 'EFI/Linux' / bound['uki_name']
    selected = update.default_entry()
    release.require(
        selected == uki.name or (restore_promoted and selected == installed['uki_name']),
        'Persistent selector differs from the bound fallback or authorized promotion.',
    )
    release.require(
        release.file_record(uki)['sha256'] == bound['uki_sha256'], 'Runtime fallback UKI differs.'
    )
    rows = update.geometry(disk)
    for role, item in bound['partitions'].items():
        matches = [
            row
            for row in rows
            if row.get('disk') == disk
            and row.get('type') == update.GUIDS[role]
            and row.get('uuid') == item['uuid']
            and row.get('label') == item['label']
            and row.get('size', 0) >= item['size']
            and row.get('number') not in active
            and not row.get('mounted')
        ]
        release.require(len(matches) == 1, 'Runtime fallback slot is absent or busy.')
        release.require(
            update.partition_digest(matches[0]['device'], item['size']) == item['sha256'],
            'Runtime fallback partition differs.',
        )
    release.require(
        update.root_disk() == (disk, active)
        and update.geometry(disk) == rows
        and release.file_record(uki)['sha256'] == bound['uki_sha256'],
        'Runtime fallback state changed during inspection.',
    )
    return uki, selected


def main() -> int:
    """Run the image command with the predecessor handler selected at build time."""
    return image_operation.main(fallback=runtime_fallback)
