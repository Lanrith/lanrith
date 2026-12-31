"""Check and record the installed image state contract."""

import json
import stat
from pathlib import Path

from lanrith.contracts.release.image_contract import (
    POLICY_HISTORY,
    SSH_V2,
    check_policy_reader,
    check_ssh_reader,
    compatible,
    validate,
)
from lanrith.contracts.release.release import canonical, read, require, unique
from lanrith.runtime.update.slot_state import locked_directory, publish_changed

PRIVATE_FILE_MODE = 0o600
MAX_RETAINED_CONTRACT_BYTES = 32_768


def retained(installed: dict) -> dict | None:
    """Load the previously retained state contract from the installed state directory."""
    path = Path(installed['state_directory']) / 'state-contract.json'
    if not path.exists():
        require(not path.is_symlink(), 'Retained state inventory is unsafe.')
        return None
    info = path.stat()
    require(
        info.st_uid == 0 and stat.S_IMODE(info.st_mode) == PRIVATE_FILE_MODE,
        'Retained state inventory is not protected.',
    )
    return validate(json.loads(read(path, 32768), object_pairs_hook=unique))


def check_retained(previous: dict, candidate: dict) -> None:
    """Check the candidate's persistent state requirements against the retained contract."""
    if previous is None:
        return
    require(previous['machine_id'] == candidate['machine_id'], 'Retained state target differs.')
    check_ssh_reader(previous, candidate)
    check_policy_reader(previous, candidate)
    for name in previous['state'].keys() & candidate['state'].keys():
        require(
            previous['state'][name]['writes'] in candidate['state'][name]['reads'],
            'Image cannot read retained component state.',
        )


def admission(installed: dict, candidate: dict) -> None:
    """Admit the candidate against both the installed and retained image contracts."""
    compatible(installed['image_contract'], candidate)
    check_retained(retained(installed), candidate)


def remember(installed: dict) -> None:
    """Record the current image contract for subsequent state compatibility checks."""
    current = installed['image_contract']
    directory = Path(installed['state_directory'])
    with locked_directory(directory):
        previous = retained(installed)
        check_retained(previous, current)
        value = {
            **current,
            'state': {**(previous['state'] if previous else {}), **current['state']},
        }
        if previous and previous['state'].get('ssh_identity', {}).get('writes', '').startswith(
            SSH_V2
        ):
            # A retain slot can read a rotated identity, but booting it does
            # not revert the receipt format already committed to shared /var.
            value['state']['ssh_identity'] = {
                **value['state']['ssh_identity'],
                'writes': previous['state']['ssh_identity']['writes'],
            }
        # A shadow or disabled boot leaves the shared history untouched.
        # Carry forward the original compatibility requirement on later boots.
        if (
            previous
            and previous['state'].get('router_policy', {}).get('writes') == POLICY_HISTORY
            and current['state'].get('router_policy', {}).get('writes') != POLICY_HISTORY
        ):
            value['state']['router_policy'] = previous['state']['router_policy']
        validate(value)
        require(
            len(canonical(value)) <= MAX_RETAINED_CONTRACT_BYTES,
            'Merged state inventory exceeds its read limit.',
        )
        publish_changed(directory / 'state-contract.json', value, previous)


def admit_update(installed: dict, manifest: dict) -> None:
    """Never accept a new state contract without a compatible installed one."""
    require(
        'image_contract' in installed and 'image_contract' in manifest,
        'Update and installed image must both carry a v3 state contract.',
    )
    admission(installed, manifest['image_contract'])
