"""Bind an offline predecessor release to the image during assembly."""

from pathlib import Path

from lanrith.contracts.release import release
from lanrith.contracts.release.fallback import slot_identity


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
    return {
        'schema': 1,
        'scope': 'signed-release-binding',
        'image_id': image_id,
        'fallback': slot_identity(manifest),
        'authorized_to_boot': False,
    }
