"""Read legacy enrollment records in compatibility qualification."""

import json
import stat
from pathlib import Path

from lanrith.contracts.release.release import read, require, unique
from lanrith.runtime.update.slot_state import protect, save, sync_directory

__all__ = ['load', 'protect', 'save', 'sync_directory']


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
