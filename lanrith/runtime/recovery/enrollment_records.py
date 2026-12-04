"""Read and durably publish protected recovery and slot records on the state partition."""

import json
import os
import stat
import tempfile
from pathlib import Path

from lanrith.contracts.release.release import canonical, read, require, unique


def protect(directory: Path) -> None:
    """Verify the enrollment state directory and its ownership and permissions."""
    info = directory.lstat()
    require(
        directory.resolve() == directory
        and stat.S_ISDIR(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o077,
        'Unsafe recovery enrollment directory.',
    )


def load(path: Path) -> dict | None:
    """Load a bounded enrollment state record or return None if it is absent."""
    protect(path.parent)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o077
        and info.st_nlink == 1,
        'Unsafe recovery enrollment record.',
    )
    return json.loads(read(path, 16384), object_pairs_hook=unique)


def sync_directory(directory: Path) -> None:
    """Synchronize the directory containing the enrollment records."""
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path: Path, value: dict) -> None:
    """Write and synchronize an enrollment state record."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.recovery-')
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(canonical(value))
            stream.flush()
            os.fsync(stream.fileno())
        Path(temp).replace(path)
        sync_directory(path.parent)
    finally:
        Path(temp).unlink(missing_ok=True)
