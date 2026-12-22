"""Stream compressed factory and update payloads with authenticated decryption."""

import gzip
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from lanrith.contracts.release.release import require

AGE = '/usr/bin/lanrith-age'


@contextmanager
def contents(path: Path, password: str | None) -> Iterator[BinaryIO]:
    """Stream one payload, checking the decryptor's authenticated final chunk."""
    if password is None:
        with gzip.open(path, 'rb') as source:
            yield source
        return
    with (
        path.open('rb') as encrypted,
        decrypted(encrypted, password) as compressed,
        gzip.GzipFile(fileobj=compressed) as source,
    ):
        yield source


@contextmanager
def decrypted(source: BinaryIO, password: str) -> Iterator[BinaryIO]:
    """Keep the input descriptor pinned and the passphrase off the command line."""
    descriptor = source.fileno()
    with subprocess.Popen(
        [AGE, 'open', f'/proc/self/fd/{descriptor}', '-'],
        pass_fds=(descriptor,),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as child:
        try:
            child.stdin.write(password.encode())
            child.stdin.close()
            yield child.stdout
            require(child.wait(timeout=30) == 0, 'Could not authenticate encrypted payload.')
        finally:
            if child.poll() is None:
                child.kill()
