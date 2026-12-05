"""Publish durable state changes and serialize them across update operations."""

import fcntl
import os
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from lanrith.contracts.release.release import canonical, require
from lanrith.runtime.update.update import sync_directory

PRIVATE_FILE_MODE = 0o600
BOOT_ID = Path('/proc/sys/kernel/random/boot_id')


def protect(directory: Path) -> None:
    """Verify the private state directory and its ownership and permissions."""
    info = directory.lstat()
    require(
        directory.resolve() == directory
        and stat.S_ISDIR(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o077,
        'Unsafe private state directory.',
    )


def save(path: Path, value: dict, *, public: bool = False) -> None:
    """Publish a complete record and sync the rename. Private records keep mode 0600."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.slot-')
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(canonical(value))
            stream.flush()
            if public:
                os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
        Path(temp).replace(path)
        sync_directory(path.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


@contextmanager
def locked_directory(directory: Path, *, private: bool = True) -> Iterator[None]:
    """Lock the opened state directory after checking its permissions."""
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(
            directory.resolve() == directory
            and info.st_uid == 0
            and not info.st_mode & 0o022
            and (not private or stat.S_IMODE(info.st_mode) == stat.S_IRWXU),
            'State administration directory is unsafe.',
        )
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def publish_changed(path: Path, value: dict, previous: dict | None) -> None:
    """Caller holds the directory lock. Keep intent until the rename is durable."""
    intent = path.with_name('.' + path.name + '.pending')
    try:
        info = intent.lstat()
    except FileNotFoundError:
        if previous == value:
            return
        os.close(os.open(intent, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
    else:
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and stat.S_IMODE(info.st_mode) == PRIVATE_FILE_MODE
            and info.st_nlink == 1
            and info.st_size == 0,
            'Unsafe state publication intent.',
        )
    # Also covers retry after interruption during the first directory flush.
    sync_directory(path.parent)
    if previous != value:
        save(path, value)
    intent.unlink()
    sync_directory(path.parent)


def check_health_directory(directory: Path) -> None:
    """Check the slot health directory's ownership, mode and canonical location."""
    info = directory.lstat()
    require(
        directory.resolve() == directory
        and stat.S_ISDIR(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o022,
        'Slot health directory is unsafe.',
    )
