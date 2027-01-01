"""Publish an authenticated, ordered, per-invocation local accounting journal."""

import fcntl
import grp
import json
import os
import pwd
import secrets
import time
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO

ROOT = Path('/run/lanrith-radius')
SEGMENT_EVENTS = 8192
MAX_BYTES = 64 * 1024 * 1024
MAX_LINE = 8192
LOCK_SECONDS = 0.04
HEAD_LIMIT = 128
NONCE_HEX = 32
TOKEN_SIZE = 16 + NONCE_HEX
READY = b'OK\n'


def _file(name: str, uid: int, gid: int, payload: bytes) -> int:
    path = ROOT / name
    path.unlink(missing_ok=True)
    with path.open('xb') as stream:
        os.fchown(stream.fileno(), uid, gid)
        os.fchmod(stream.fileno(), 0o640)
        stream.write(payload)
        return os.fstat(stream.fileno()).st_ino


def bootstrap(policy: dict) -> None:
    """Create root-pinned files before FreeRADIUS drops its service privileges."""
    uid = pwd.getpwnam('freerad').pw_uid
    gid = grp.getgrnam('lanrith-evidence').gr_gid
    records = grp.getgrnam('lanrith-records').gr_gid
    ROOT.mkdir(mode=0o750, exist_ok=True)
    os.chown(ROOT, 0, gid)
    ROOT.chmod(0o750)
    origin = {
        'schema': 4,
        'unit': 'freeradius.service',
        'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'epoch': secrets.token_hex(16),
        'device': ROOT.stat().st_dev,
        'service_uid': uid,
        'evidence_gid': gid,
        'records_gid': records,
        'clients': sorted(client['name'] for client in policy['clients']),
        'ready_inode': _file('ready', uid, gid, READY),
        'events_inode': _file('events', uid, records, b''),
        'alternate_inode': _file('alternate', uid, records, b''),
        'progress_inode': _file('progress', uid, gid, b'0 0\n'),
    }
    _file('cache', uid, gid, b'{}')
    _file('cache-ready', uid, gid, READY)
    for name in ['cache', 'cache-ready']:
        (ROOT / name).chmod(0o600)
    _file('origin.json', 0, gid, json.dumps(origin).encode())


def lock(stream: BinaryIO) -> None:
    """Do not let a paused observer block an admission or accounting reply."""
    deadline = time.monotonic() + LOCK_SECONDS
    while True:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            if time.monotonic() >= deadline:
                raise TimeoutError from exc
            time.sleep(0.001)
        else:
            return


def invalidate(name: str = 'ready') -> None:
    """Disable reuse after a lost decision until a new root-pinned service epoch."""
    with suppress(OSError):
        os.truncate(ROOT / name, 0)


def _head(progress: BinaryIO) -> tuple[int, int]:
    data = progress.read(HEAD_LIMIT + 1)
    cursor, length = map(int, data.split())
    if (
        len(data) > HEAD_LIMIT
        or data != f'{cursor} {length}\n'.encode()
        or cursor < 0
        or not 0 <= length <= MAX_BYTES
        or (cursor == 0) != (length == 0)
    ):
        raise ValueError
    return cursor, length


def _publish(progress: BinaryIO, nas: str, event: dict | str, received_ms: int) -> str | None:
    lock(progress)
    cursor, length = _head(progress)
    progress.seek(0)
    progress.truncate()
    token = None
    if isinstance(event, dict) and 'admission' in event:
        # Issue the correlation token while holding the same lock as the cursor.
        # Even after many rotations, a retired position can never be minted again.
        nonce = event['admission']['id']
        if len(nonce) != NONCE_HEX or not all(c in '0123456789abcdef' for c in nonce):
            raise ValueError
        token = f'{cursor + 1:016x}{nonce}'
        event = {'admission': {**event['admission'], 'id': token}}

    frame = {
        'schema': 1,
        'cursor': cursor + 1,
        'received_ms': received_ms,
        'nas_id': nas,
        'event': event,
    }
    record = json.dumps(frame, separators=(',', ':')).encode() + b'\n'
    # Keep the just-completed segment accessible for a slow collector.
    # Neither file is renamed. Both inodes are pinned by the service manager.
    segment, index = divmod(cursor, SEGMENT_EVENTS)
    target = ROOT / ('alternate' if segment % 2 else 'events')
    mode = 'ab' if index else 'wb'
    if not index:
        length = 0
    if length + len(record) > MAX_BYTES or len(record) > MAX_LINE:
        raise ValueError

    with target.open(mode, buffering=0) as stream:
        if os.fstat(stream.fileno()).st_size != length or stream.write(record) != len(record):
            raise ValueError
    head = f'{cursor + 1} {length + len(record)}\n'.encode()
    if progress.write(head) != len(head):
        raise OSError
    return token


def append(nas: str, event: dict | str, received_ms: int) -> str | None:
    """Signal a failed append even when progress could not be opened."""
    try:
        with (ROOT / 'progress').open('r+b', buffering=0) as progress:
            return _publish(progress, nas, event, received_ms)
    except (OSError, ValueError, TypeError, KeyError):
        invalidate()
        raise
