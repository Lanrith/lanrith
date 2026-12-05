"""Describe the signed and direct TPM measurements required for unlock."""

import hashlib
import re

from lanrith.contracts.release.release import require


def policy(public: bytes) -> dict:
    """Bind the public signing key to the PCR banks used for early unlock."""
    return {
        'bank': 'sha256',
        'direct_pcrs': [7, 15],
        'signed_pcrs': [11],
        'public_key_sha256': hashlib.sha256(public).hexdigest(),
        'early_boot_only': True,
    }


def validate(value: dict) -> dict:
    """Check the fields and limits of the early unlock policy."""
    require(
        isinstance(value, dict)
        and set(value)
        == {'bank', 'direct_pcrs', 'signed_pcrs', 'public_key_sha256', 'early_boot_only'}
        and value['bank'] == 'sha256'
        and value['direct_pcrs'] == [7, 15]
        and value['signed_pcrs'] == [11]
        and value['early_boot_only'] is True
        and isinstance(value['public_key_sha256'], str)
        and re.fullmatch(r'[0-9a-f]{64}', value['public_key_sha256']),
        'Invalid early measured-unlock contract.',
    )
    return value
