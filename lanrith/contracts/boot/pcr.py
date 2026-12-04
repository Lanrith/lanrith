"""Describe the signed and direct TPM measurements required for unlock."""

import hashlib


def policy(public: bytes) -> dict:
    """Bind the public signing key to the PCR banks used for early unlock."""
    return {
        'bank': 'sha256',
        'direct_pcrs': [7, 15],
        'signed_pcrs': [11],
        'public_key_sha256': hashlib.sha256(public).hexdigest(),
        'early_boot_only': True,
    }
