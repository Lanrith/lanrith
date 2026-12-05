"""Sign a verified release with the build host's private key."""

import os
import stat
import subprocess
from pathlib import Path

from lanrith.contracts.release.release import document, read, require

# The builder mounts this tmpfs for the lifetime of private signing material.
SIGNING_TMPFS = Path('/dev/shm')
PRIVATE_KEY_MODE = 0o600


def sign(root: Path, private_key: Path) -> None:
    """Sign a validated manifest with the owner-provided boot release authority."""
    data = read(root / 'release.json', 65536)
    document(data)
    signature = sign_bytes(data, private_key)
    descriptor = os.open(
        root / 'release.json.sig', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644
    )
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(signature)


def sign_bytes(data: bytes, private_key: Path) -> bytes:
    """Sign distribution metadata with the same owner authority as the inner release."""
    require(
        private_key.is_file()
        and not private_key.is_symlink()
        and stat.S_IMODE(private_key.stat().st_mode) == PRIVATE_KEY_MODE,
        'Signing key must be a private regular file.',
    )
    result = subprocess.run(
        ['/usr/bin/openssl', 'dgst', '-sha256', '-sign', str(private_key)],
        check=False,
        input=data,
        capture_output=True,
        timeout=15,
    )
    require(result.returncode == 0 and result.stdout, 'Release signing failed.')
    return result.stdout
