"""Seed absent zones and prepare TSIG includes without reading private journals."""

from __future__ import annotations

import base64
import grp
import json
import os
import pwd
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import BinaryIO

MAX_ZONE_SEEDS = 64
MAX_WRITER_CREDENTIALS = 64
MIN_TSIG_KEY_BYTES = 16
MAX_TSIG_KEY_BYTES = 128


def read_regular(path: Path, maximum: int, *, private: bool = False) -> bytes:
    """Read a bounded regular file through its checked descriptor."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or not 0 < info.st_size <= maximum
            or (private and (info.st_uid != 0 or info.st_mode & 0o077))
        ):
            msg = 'Invalid DNS input metadata.'
            raise ValueError(msg)
        result = stream.read(maximum + 1)
        if len(result) > maximum:
            msg = 'DNS input exceeds its bound.'
            raise ValueError(msg)
        return result


class IncompleteRestoreError(ValueError):
    """A journal survives without its matching base zone."""


def existing_zone(target: Path, owner: int) -> bool:
    """Check that an existing persistent zone has the expected ownership."""
    try:
        metadata = target.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != owner or metadata.st_mode & 0o022:
        msg = 'Existing persistent DNS zone has unsafe metadata.'
        raise ValueError(msg)
    return True


def needs_seed(target: Path, owner: int) -> bool:
    """Determine whether the zone can be initialized from its image seed."""
    if existing_zone(target, owner):
        return False
    try:
        target.with_name(target.name + '.jnl').lstat()
    except FileNotFoundError:
        return True
    msg = f'Incomplete DNS restore for {target.name[3:]}: journal present without base zone.'
    raise IncompleteRestoreError(msg)


def _validate_key(secret: bytes) -> None:
    message = 'Invalid DNS credential encoding.'
    try:
        decoded = base64.b64decode(secret, validate=True)
    except ValueError:
        raise ValueError(message) from None

    if (
        not MIN_TSIG_KEY_BYTES <= len(decoded) <= MAX_TSIG_KEY_BYTES
        or base64.b64encode(decoded) != secret
    ):
        raise ValueError(message)


def _key_config(references: dict, credentials: Path) -> str:
    content = ''
    for key, reference in references.items():
        if not re.fullmatch(r'[a-zA-Z0-9_.-]{1,253}', key) or not re.fullmatch(
            r'[a-z][a-z0-9_-]{0,47}', reference
        ):
            msg = 'Invalid DNS credential reference.'
            raise ValueError(msg)
        secret = read_regular(credentials / reference, 256, private=True).removesuffix(b'\n')
        _validate_key(secret)
        content += f'key "{key}" {{ algorithm hmac-sha256; secret "{secret.decode("ascii")}"; }};\n'
    return content


def _copy_seed(source: Path, stream: BinaryIO) -> None:
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(source_fd, 'rb') as zone:
        info = os.fstat(zone.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            msg = 'Invalid DNS seed metadata.'
            raise ValueError(msg)
        shutil.copyfileobj(zone, stream)
        if stream.tell() != info.st_size:
            msg = 'DNS seed size changed while copying.'
            raise ValueError(msg)


def _install_seed(source: Path, target: Path, bind: pwd.struct_passwd) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix='.lanrith-seed-', dir=target.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            _copy_seed(source, stream)
            stream.flush()
            os.fchmod(stream.fileno(), 0o640)
            os.fchown(stream.fileno(), bind.pw_uid, bind.pw_gid)
            os.fsync(stream.fileno())
        if not needs_seed(target, bind.pw_uid):
            return
        try:
            # Link a complete file without replacing an existing name.
            # A killed initializer cannot leave a partially written zone.
            os.link(temporary, target, follow_symlinks=False)
        except FileExistsError:
            if not existing_zone(target, bind.pw_uid):
                msg = 'Concurrent DNS seed disappeared.'
                raise ValueError(msg) from None
        else:
            directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(temporary).unlink()


def _seed_zone(seed: dict, root: Path, bind: pwd.struct_passwd) -> None:
    if (
        set(seed) != {'source', 'target'}
        or not re.fullmatch(r'/usr/share/lanrith/zones/db\.[a-zA-Z0-9_.-]+', seed['source'])
        or seed['target'] != '/var/cache/bind/' + Path(seed['source']).name
    ):
        msg = 'Invalid persistent DNS seed.'
        raise ValueError(msg)
    source, target = root / seed['source'].lstrip('/'), root / seed['target'].lstrip('/')
    if target.parent.is_symlink() or not target.parent.is_dir():
        msg = 'Invalid persistent DNS directory.'
        raise ValueError(msg)

    if needs_seed(target, bind.pw_uid):
        _install_seed(source, target, bind)


def prepare(manifest: dict, credentials: Path, runtime: Path, *, root: Path = Path('/')) -> None:
    """Prepare missing zone seeds and runtime credentials for named."""
    if (
        set(manifest) != {'schema', 'seeds', 'credentials'}
        or manifest['schema'] != 1
        or not isinstance(manifest['seeds'], list)
        or len(manifest['seeds']) > MAX_ZONE_SEEDS
        or not isinstance(manifest['credentials'], dict)
        or len(manifest['credentials']) > MAX_WRITER_CREDENTIALS
    ):
        msg = 'Invalid authoritative DNS manifest.'
        raise ValueError(msg)
    content = _key_config(manifest['credentials'], credentials)
    bind = pwd.getpwnam('bind')
    for seed in manifest['seeds']:
        _seed_zone(seed, root, bind)
    descriptor, temporary = tempfile.mkstemp(prefix='.keys-', dir=runtime)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o640)
            os.fchown(stream.fileno(), 0, grp.getgrnam('bind').gr_gid)
        Path(temporary).replace(runtime / 'keys.conf')
    finally:
        if Path(temporary).exists():
            Path(temporary).unlink()


if __name__ == '__main__':
    try:
        manifest = json.loads(
            read_regular(Path('/usr/share/lanrith/authoritative.json'), 1024 * 1024)
        )
        prepare(
            manifest,
            Path(
                os.environ.get(
                    'CREDENTIALS_DIRECTORY', '/run/credentials/lanrith-dns-state.service'
                )
            ),
            Path('/run/lanrith-dns'),
        )
    except IncompleteRestoreError as error:
        raise SystemExit(str(error)) from None
    except Exception:
        msg = 'Unable to prepare authoritative DNS state.'
        raise SystemExit(msg) from None
