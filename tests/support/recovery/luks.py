"""Run cryptsetup against disposable regular files in recovery tests."""

import shutil
import subprocess
import unittest
from pathlib import Path

CRYPTSETUP = shutil.which('cryptsetup')


def cryptsetup(
    *arguments: str | Path,
    data: bytes | bytearray | None = None,
    check: bool = True,
    timeout: int = 30,
) -> subprocess.CompletedProcess[bytes]:
    """Capture a fixture operation and supply its synthetic key or token on stdin."""
    if CRYPTSETUP is None:
        msg = 'cryptsetup is unavailable'
        raise unittest.SkipTest(msg)

    return subprocess.run(
        [Path(CRYPTSETUP).absolute(), *arguments],
        check=check,
        capture_output=True,
        input=data,
        timeout=timeout,
    )
