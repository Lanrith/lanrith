"""Authenticate rollback compatibility for fresh steady-state installations."""

from collections.abc import Collection

from lanrith.contracts.release import image_contract, release
from tests.support.legacy import early_unlock, factory, tpm_migration


def validate(value: dict) -> dict:
    """Validate the steady-state image and fallback recovery contracts."""
    release.require(
        isinstance(value, dict)
        and set(value) == {'image_contract', 'fallback_contract', 'tpm_policy', 'state_directory'}
        and value['state_directory'] == '/var/lib/lanrith',
        'Invalid steady rollback contract.',
    )
    image_contract.compatible(value['image_contract'], value['fallback_contract'])
    if value['tpm_policy'] is not None:
        early_unlock.validate(value['tpm_policy'])
    expected = value['image_contract']['trust']['authorities']['pcr_policy']
    release.require(
        expected == (value['tpm_policy']['public_key_sha256'] if value['tpm_policy'] else None),
        'Steady rollback PCR authority differs from its state contract.',
    )
    return value


def compare(installed: dict, previous: dict, luks: dict) -> dict:
    """Compare only metadata read through the authenticated fallback verity root."""
    steady = validate(installed['steady_state'])
    binding = installed['fallback_binding']['release']
    release.require(
        isinstance(previous, dict)
        and previous.get('layout') == 'ab-verity-v3'
        and previous.get('image_id') == installed['image_id']
        and previous.get('deployment_sequence') == binding['sequence']
        and previous.get('uki_name') == binding['uki_name']
        and image_contract.core(previous.get('image_contract')) == steady['fallback_contract']
        and previous.get('machine_id') == steady['image_contract']['machine_id']
        and previous.get('state_directory') == steady['state_directory']
        and previous.get('tpm_policy') == steady['tpm_policy']
        and 'tpm_transition' not in previous,
        'Fallback runtime or state policy differs from its signed contract.',
    )
    policy = steady['tpm_policy']
    release.require(
        previous.get('boot', {}).get('tpm', 'required') == ('required' if policy else 'disabled'),
        'Fallback TPM mode differs.',
    )
    tokens = factory.enrollment_tokens(luks, tpm_required=policy is not None, policy=policy)
    release.require('systemd-recovery' in tokens, 'Fallback state lacks its recovery method.')
    if policy is None:
        release.require(
            'systemd-tpm2' not in tokens, 'Unexpected TPM method on a manual-unlock image.'
        )
    return {'schema': 1, 'scope': 'steady-fallback-state-observation', 'authorized_to_boot': False}


def observe(installed: dict, disk: str, active: Collection[int], device: str) -> None:
    """Observe the configured fallback against the active disk and state volume."""
    validate(installed['steady_state'])

    tpm_migration.fallback(installed, disk, active, device)
