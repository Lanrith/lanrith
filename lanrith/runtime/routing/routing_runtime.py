"""Materialize only declared BGP credentials from systemd's private store."""

import json
import os
import re
import stat
import tempfile
from pathlib import Path

MAX_CREDENTIALS = 64
MAX_ROUTING_SECRET_BYTES = 81


def materialize(manifest: dict, credentials: Path, target: Path) -> None:
    """Materialize the routing configuration using the installed credential bindings."""
    if (
        set(manifest) != {'schema', 'template', 'credentials'}
        or manifest['schema'] != 1
        or not isinstance(manifest['template'], str)
        or len(manifest['template']) > 1024 * 1024
        or not isinstance(manifest['credentials'], dict)
        or len(manifest['credentials']) > MAX_CREDENTIALS
    ):
        msg = 'Invalid routing credential manifest.'
        raise ValueError(msg)
    text = manifest['template']
    for marker, key in manifest['credentials'].items():
        if (
            not re.fullmatch(r'@LANRITH_BGP_[0-9]+@', marker)
            or text.count(marker) != 1
            or not re.fullmatch(r'[a-z][a-z0-9_-]{0,47}', key)
        ):
            msg = 'Invalid routing credential reference.'
            raise ValueError(msg)
        descriptor = os.open(credentials / key, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0
                or info.st_mode & 0o077
                or not 1 <= info.st_size <= MAX_ROUTING_SECRET_BYTES
            ):
                msg = 'Invalid routing credential metadata.'
                raise ValueError(msg)
            secret = stream.read(82).removesuffix(b'\n')
        # Restrict the token to FRR's single-token password grammar. Never log
        # the source or a daemon diagnostic containing the substituted line.
        if not re.fullmatch(rb'[a-zA-Z0-9_+=./:-]{1,80}', secret):
            msg = 'Invalid routing credential encoding.'
            raise ValueError(msg)
        text = text.replace(marker, secret.decode('ascii'))
    if '@LANRITH_BGP_' in text:
        msg = 'Unresolved routing credential.'
        raise ValueError(msg)
    descriptor, temporary = tempfile.mkstemp(prefix='.frr-', dir=target.parent)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o640)
        Path(temporary).replace(target)
    finally:
        if Path(temporary).exists():
            Path(temporary).unlink()


if __name__ == '__main__':
    try:
        materialize(
            json.loads(Path('/usr/share/lanrith/routing.json').read_bytes()),
            Path(os.environ['CREDENTIALS_DIRECTORY']),
            Path('/run/lanrith-routing/frr.conf'),
        )
    except Exception:
        msg = 'Unable to prepare authenticated routing configuration.'
        raise SystemExit(msg) from None
