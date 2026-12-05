"""Project native sensor events before they enter the journal and metric spool."""

import argparse
import datetime as dt
import json
import os
import pwd
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path

from lanrith.runtime.observations.ids_health import (
    FIELDS,
    MAX_AGE,
    MAX_CLOCK_SKEW_SECONDS,
    OUTPUT,
    counters,
    integer,
    read_observation,
)

__all__ = ['read_observation']

PEER_CREDENTIAL_BYTES = 12


def timestamp(event: dict) -> dt.datetime:
    """Parse the event timestamp and normalize it to UTC."""
    stamp = dt.datetime.fromisoformat(event['timestamp'])
    if stamp.tzinfo is None:
        msg = 'Missing timestamp offset'
        raise ValueError(msg)
    return stamp.astimezone(dt.UTC)


def alert(event: dict, interface: str) -> dict | None:
    """Select the reviewed alerts for the configured input interface."""
    sid = event['alert']['signature_id']
    if event.get('in_iface') == interface and type(sid) is int and sid in (1000001, 1000002):
        return {'sid': sid, 'interface': interface, 'event_time': timestamp(event).isoformat()}

    return None


def sample(
    event: dict,
    previous: tuple[int, int, dict] | None,
    *,
    sender: int,
    now_mono: int,
    now_utc: float,
) -> dict:
    """Project a statistics event into the current observation and track engine restarts."""
    stats = event['stats']
    totals = {name: stats[group][key] for name, (group, key) in FIELDS.items()}
    wall = int(timestamp(event).timestamp())
    if (
        not counters(totals)
        or not integer(stats['uptime'])
        or not -MAX_CLOCK_SKEW_SECONDS <= now_utc - wall <= MAX_AGE
    ):
        msg = 'Invalid or stale sensor stats'
        raise ValueError(msg)
    delta = None
    if previous is not None:
        pid, uptime, last = previous
        if (
            pid == sender
            and uptime <= stats['uptime']
            and 0 < now_mono - last['monotonic_ns'] <= MAX_AGE * 10**9
            and all(last['totals'][name] <= total for name, total in totals.items())
        ):
            delta = {name: total - last['totals'][name] for name, total in totals.items()}
    return {'monotonic_ns': now_mono, 'timestamp': wall, 'totals': totals, 'delta': delta}


def publish(record: dict, path: Path = OUTPUT) -> None:
    """Atomically publish an IDS observation to its selected output file."""
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stream:
        try:
            json.dump(record, stream, separators=(',', ':'))
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            Path(stream.name).replace(path)
        finally:
            Path(stream.name).unlink(missing_ok=True)


def main() -> None:
    """Project accepted IDS events and maintain the local capture statistics."""
    parser = argparse.ArgumentParser()
    parser.add_argument('interface')
    parser.add_argument('--alerts', action='store_true')
    parser.add_argument('--stats', action='store_true')
    args = parser.parse_args()
    if int(os.environ['LISTEN_PID']) != os.getpid() or os.environ['LISTEN_FDS'] != '1':
        msg = 'Expected a single managed observation socket'
        raise ValueError(msg)
    uid = pwd.getpwnam('lanrith-ids').pw_uid
    previous = None
    with socket.socket(fileno=3) as receiver:
        while True:
            raw, credentials, flags, _ = receiver.recvmsg(128 * 1024, socket.CMSG_SPACE(12))
            if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                continue
            peers = [
                struct.unpack('3i', data)
                for level, key, data in credentials
                if level == socket.SOL_SOCKET
                and key == socket.SCM_CREDENTIALS
                and len(data) == PEER_CREDENTIAL_BYTES
            ]
            if len(peers) != 1 or peers[0][1] != uid:
                continue
            try:
                event = json.loads(raw)
                if event['event_type'] == 'alert' and args.alerts:
                    projected = alert(event, args.interface)
                    if projected:
                        sys.stdout.write(json.dumps(projected, separators=(',', ':')) + '\n')
                        sys.stdout.flush()
                elif event['event_type'] == 'stats' and args.stats:
                    latest = sample(
                        event,
                        previous,
                        sender=peers[0][0],
                        now_mono=time.monotonic_ns(),
                        now_utc=time.time(),
                    )
                    publish(latest)
                    previous = peers[0][0], event['stats']['uptime'], latest
            except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
                continue


if __name__ == '__main__':
    main()
