"""Create regular-file backups for qualification."""

import os
import secrets
from pathlib import Path

from lanrith.contracts.release import release
from lanrith.runtime.recovery.recovery_backup_files import (
    PublicationChecks,
    fingerprint,
    publish_bound_source,
    regular,
)


def create(
    directory: Path, source: Path, secret: bytearray, *, image_id: str, volume_uuid: str
) -> str:
    """Publish one synthetic regular-file backup and return its generated name."""
    release.require(
        isinstance(source, Path) and source.is_absolute() and source.resolve() == source,
        'Backup source is not canonical.',
    )
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = regular(source_fd)
        value = {
            'schema': 1,
            'image_id': image_id,
            'volume_uuid': volume_uuid,
            'size': before.st_size,
            'salt': secrets.token_hex(32),
        }

        def revalidate() -> None:
            release.require(
                fingerprint(regular(source_fd)) == fingerprint(before)
                and source.resolve() == source
                and fingerprint(source.stat()) == fingerprint(before),
                'Backup source changed during copy.',
            )

        return publish_bound_source(
            directory, source_fd, secret, value, PublicationChecks(revalidate=revalidate)
        )
    finally:
        os.close(source_fd)
