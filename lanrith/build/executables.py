"""Locate host executables used during image assembly and admission."""

import shutil
from pathlib import Path

from lanrith.contracts.release.release import require


def build_tool(name: str) -> str:
    """Resolve a named build tool in an absolute executable search directory."""
    path = shutil.which(name)
    if path is None:
        message = f'The image builder is missing {name}.'
        raise FileNotFoundError(message)
    require(Path(path).is_absolute(), 'The image builder requires an absolute tool directory.')
    return path
