"""Bind an offline predecessor release to the image during assembly."""

import re
from pathlib import Path

from lanrith.contracts.release import release
from lanrith.contracts.release.partitions import PARTITION_ROLES, UUID


def signed_fallback_binding(root: Path, certificate: Path, *, image_id: str) -> dict:
    """Derive payload identities from an independently authenticated release.

    This does not establish that the release is installed, is boot-compatible,
    is unrevoked or is authorized for rollback. Its caller must independently
    bind the physical disk and validate retained state and TPM policy.
    """
    release.require(
        isinstance(root, Path)
        and isinstance(certificate, Path)
        and certificate.is_absolute()
        and certificate.resolve() == certificate
        and certificate.parent != root
        and root not in certificate.parents,
        'Recovery authority must be independent of the release.',
    )
    manifest = release.verify(
        root, certificate, policy=release.ReleasePolicy(purpose='update', image_id=image_id)
    )
    release.require(manifest['architecture'] == 'x86-64', 'Unsupported recovery architecture.')
    sequence = manifest['deployment_sequence']
    prefix = f'{image_id}_{sequence}'
    artifacts = {item['role']: item for item in manifest['artifacts']}
    uki = artifacts['uki']
    release.require(uki['name'] == prefix + '.efi', 'Recovery UKI identity differs.')
    partitions = {}
    uuids = set()
    for role in PARTITION_ROLES:
        item = artifacts[role]
        match = re.fullmatch(
            re.escape(prefix) + r'_(' + UUID + r')\.' + re.escape(role) + r'\.raw',
            item['name'],
        )
        release.require(
            match is not None and match[1] not in uuids, 'Recovery artifact identity differs.'
        )
        uuids.add(match[1])
        partitions[role] = {
            'label': f'l_{sequence}_{role.replace("-", "_")}',
            'uuid': match[1],
            'size': item['size'],
            'sha256': item['sha256'],
        }
    return {
        'schema': 1,
        'scope': 'signed-release-binding',
        'image_id': image_id,
        'fallback': {
            'sequence': sequence,
            'uki_name': uki['name'],
            'uki_sha256': uki['sha256'],
            'partitions': partitions,
        },
        'authorized_to_boot': False,
    }
