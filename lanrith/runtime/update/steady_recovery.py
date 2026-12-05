"""Authenticate rollback compatibility for fresh steady-state installations."""

from collections.abc import Callable
from pathlib import Path

from lanrith.contracts.release import image_contract, release
from lanrith.contracts.release.fallback import validate_fallback_binding
from lanrith.runtime.update import image_operation, state_contract, update


def runtime_fallback(
    installed: dict, *, restore_promoted: bool = False, restored: Callable[[], object] | None = None
) -> None:
    """Recheck the accepted slot and retained state before a userspace fallback."""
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


def main() -> int:
    """Run the image command with the predecessor handler selected at build time."""
    return image_operation.main(fallback=runtime_fallback)
