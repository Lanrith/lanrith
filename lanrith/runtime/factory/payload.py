"""Open the compressed objects bound to the verified factory boot environment."""

import gzip
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from lanrith.contracts.release.release import require


@contextmanager
def contents(path: Path, password: str | None) -> Iterator[BinaryIO]:
    """Stream one payload, checking the decryptor's authenticated final chunk."""
    if password is None:
        with gzip.open(path, 'rb') as source:
            yield source
        return
    with subprocess.Popen(
        ['/usr/bin/lanrith-age', 'open', str(path), '-'],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as child:
        try:
            child.stdin.write(password.encode())
            child.stdin.close()
            with gzip.GzipFile(fileobj=child.stdout) as source:
                yield source
            require(child.wait(timeout=30) == 0, 'Could not authenticate encrypted payload.')
        finally:
            if child.poll() is None:
                child.kill()
