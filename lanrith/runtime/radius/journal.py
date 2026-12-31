"""Publish an authenticated, ordered, per-invocation local accounting journal."""

import fcntl
import grp
import json
import os
import pwd
import secrets
from pathlib import Path

ROOT = Path('/run/lanrith-radius')
SEGMENT_EVENTS = 8192
MAX_BYTES = 64 * 1024 * 1024
MAX_LINE = 8192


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
        'schema': 2,
        'unit': 'freeradius.service',
        'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'epoch': secrets.token_hex(16),
        'device': ROOT.stat().st_dev,
        'service_uid': uid,
        'evidence_gid': gid,
        'records_gid': records,
        'clients': sorted(client['name'] for client in policy['clients']),
        'events_inode': _file('events', uid, records, b''),
        'alternate_inode': _file('alternate', uid, records, b''),
        'progress_inode': _file('progress', uid, gid, b'0 0\n'),
    }
    _file('origin.json', 0, gid, json.dumps(origin).encode())
    _file('cache', uid, gid, b'{}')
    (ROOT / 'cache').chmod(0o600)


def append(nas: str, event: dict | str, received_ms: int) -> None:
    """Advance the receipt cursor only after completing an entire local record."""
    with (ROOT / 'progress').open('r+b', buffering=0) as progress:
        fcntl.flock(progress, fcntl.LOCK_EX)
        cursor, length = map(int, progress.read(128).split())
        progress.seek(0)
        progress.truncate()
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
            return

        with target.open(mode, buffering=0) as stream:
            if os.fstat(stream.fileno()).st_size != length or stream.write(record) != len(record):
                return
        progress.write(f'{cursor + 1} {length + len(record)}\n'.encode())
