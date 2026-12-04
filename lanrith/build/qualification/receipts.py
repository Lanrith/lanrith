"""Publish native qualification receipts after the isolated fixture is removed."""

import os
import tempfile
from pathlib import Path

from lanrith.contracts.release.release import ReleaseError, canonical


def publish(result: Path, report: dict, *, service: str, conflict: str) -> None:
    """Publish a complete report without replacing an existing result."""
    descriptor, temporary = tempfile.mkstemp(prefix=f'.{service}-report-', dir=result.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(canonical(report))
            stream.flush()
            os.fsync(stream.fileno())

        try:
            result.hardlink_to(temporary)
        except FileExistsError:
            raise ReleaseError(conflict) from None
    finally:
        Path(temporary).unlink(missing_ok=True)
