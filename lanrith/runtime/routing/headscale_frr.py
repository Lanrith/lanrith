"""Materialize the signed FRR configuration with its encrypted-state secret."""

import grp
import os
import re
import stat
import tempfile
from pathlib import Path

PRIVATE_FILE_MODE = 0o600
MAX_SECRET_BYTES = 128


SOURCE = Path('/etc/frr/frr.conf')
SECRET = Path('/var/lib/lanrith/frr/headscale-password')
TARGET = Path('/run/lanrith-frr/frr.conf')
MARKER = '@HEADSCALE_BGP_PASSWORD@'


def read_secret() -> str:
    """Read the protected routing credential from its file descriptor."""
    descriptor = os.open(SECRET, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor) as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != PRIVATE_FILE_MODE
            or info.st_size > MAX_SECRET_BYTES
        ):
            msg = 'Invalid Headscale BGP secret metadata'
            raise ValueError(msg)
        secret = stream.read().strip()
    if not re.fullmatch('[a-f0-9]{64}', secret):
        msg = 'Invalid Headscale BGP secret format'
        raise ValueError(msg)
    return secret


def main() -> None:
    """Prepare FRR's private configuration from the signed image and the retained credential."""
    source = SOURCE.read_text()
    if source.count(MARKER) != 1:
        msg = 'Signed FRR configuration must contain exactly one Headscale secret reference'
        raise ValueError(msg)
    content = source.replace(MARKER, read_secret())
    descriptor, name = tempfile.mkstemp(prefix='.frr-', dir=TARGET.parent)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o640)
            os.fchown(stream.fileno(), 0, grp.getgrnam('frr').gr_gid)
        Path(name).replace(TARGET)
    finally:
        if Path(name).exists():
            Path(name).unlink()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError):
        msg = 'Unable to prepare authenticated Headscale BGP configuration'
        raise SystemExit(msg) from None
