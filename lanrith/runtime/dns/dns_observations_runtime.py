"""Socket-activated, unprivileged DNS metadata collector with a bounded spool."""

import os
import pwd
import re
import select
import signal
import socket
import struct
import sys
import time
from collections.abc import Callable
from pathlib import Path
from socket import SocketType
from types import FrameType

from lanrith.runtime.dns import dns_metadata
from lanrith.runtime.observations.observation_spool import (
    LIMIT,
    LINE,
)
from lanrith.runtime.observations.observation_spool import (
    Spool as MetadataSpool,
)
from lanrith.runtime.policy.policy_runtime import decode, exact, read

MIN_OBSERVER_ID = 100
MAX_OBSERVER_ID = 59_999
HEALTH_INTERVAL_SECONDS = 3
ACTIVITY_TIMEOUT_SECONDS = 30
MAX_PENDING_OBSERVATIONS = 2048


MANIFEST = Path('/usr/share/lanrith/dns-observations.json')
DIRECTORY = Path('/run/lanrith-dns-observations')


def load(path: Path = MANIFEST, *, owner: int = 0) -> dict:
    """Read the DNS observation worker's account and spool configuration."""
    value = exact(
        decode(read(path, 4096, owner=owner), 4096),
        {'schema', 'record_schema', 'observer'},
        'DNS observations',
    )
    observer = exact(value['observer'], {'user', 'uid', 'gid'}, 'DNS reader')
    if (
        type(value['schema']) is not int
        or value['schema'] != 1
        or type(value['record_schema']) is not int
        or value['record_schema'] != 1
        or not isinstance(observer['user'], str)
        or re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', observer['user']) is None
        or any(
            type(observer[k]) is not int or not MIN_OBSERVER_ID <= observer[k] <= MAX_OBSERVER_ID
            for k in ('uid', 'gid')
        )
    ):
        msg = 'DNS reader contract differs.'
        raise ValueError(msg)
    account = pwd.getpwnam(observer['user'])
    if (account.pw_uid, account.pw_gid) != (observer['uid'], observer['gid']):
        msg = 'DNS reader identity drift.'
        raise ValueError(msg)
    return observer


class Spool(MetadataSpool):
    """Store DNS observations and counters for the current boot."""

    def __init__(
        self, path: Path = DIRECTORY, *, boot: Path = Path('/run/lanrith-dns-boot-id')
    ) -> None:
        """Use the DNS event directory and boot identity for spool health reports."""
        super().__init__(path, boot=boot, limit=LIMIT, line=LINE)


def listener() -> SocketType:
    """Open the dnstap listener used by the local resolver."""
    if (
        os.environ.get('LISTEN_PID') != str(os.getpid())
        or os.environ.get('LISTEN_FDS') != '1'
        or os.environ.get('LISTEN_FDNAMES') != 'dns-tap'
    ):
        msg = 'DNS socket activation differs.'
        raise ValueError(msg)
    source = socket.socket(fileno=3)
    if (
        source.family != socket.AF_UNIX
        or source.type != socket.SOCK_STREAM
        or not source.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
        or source.getsockname() != '/run/lanrith-dns-tap.sock'
    ):
        msg = 'DNS observation ingress differs.'
        raise ValueError(msg)
    source.settimeout(0.0)
    return source


def _read_frames(
    connection: SocketType, decoder: dns_metadata.FrameStream, pending: bytes, spool: Spool
) -> bytes:
    data = connection.recv(65536)
    if not data:
        msg = 'DNS tap disconnected.'
        raise ConnectionError(msg)
    frames, replies = decoder.feed(data)
    pending += b''.join(replies)
    if len(pending) > MAX_PENDING_OBSERVATIONS:
        msg = 'DNS control reply bound.'
        raise ValueError(msg)
    for frame in frames:
        try:
            value = dns_metadata.normalize(frame, now_ns=time.time_ns())
            if value is not None:
                spool.append(value)
        except (ValueError, KeyError, TypeError, OverflowError):
            spool.bump('rejected')
        except OSError:
            spool.bump('write_failed')
    return pending


def _accept_peer(
    source: SocketType, spool: Spool, unbound_uid: int, *, occupied: bool
) -> SocketType | None:
    peer, _ = source.accept()
    _, uid, _ = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid != unbound_uid or occupied:
        peer.close()
        spool.bump('rejected')
        return None
    return peer


def _ready_sockets(
    source: SocketType, connection: SocketType | None, pending: bytes
) -> tuple[list[SocketType], list[SocketType]]:
    readers = [source] if connection is None else [source, connection]
    writers = [connection] if connection is not None and pending else []
    ready, writable, _ = select.select(readers, writers, [], 0.2)
    return ready, writable


def serve(
    source: SocketType,
    spool: Spool,
    unbound_uid: int,
    *,
    stopped: Callable[[], bool] = lambda: False,
) -> None:
    """Process dnstap connections and publish accepted DNS observations to the spool."""
    connection, decoder, pending, active_at, health_at = None, None, b'', 0.0, 0.0
    try:
        while not stopped():
            now = time.monotonic()
            if now - health_at >= HEALTH_INTERVAL_SECONDS:
                spool.health()
                health_at = now
            # Idle/broken peers cannot retain the only connection forever.
            if connection is not None and now - active_at > ACTIVITY_TIMEOUT_SECONDS:
                connection.close()
                connection = None
                spool.bump('disconnects')
            ready, writable = _ready_sockets(source, connection, pending)
            if (
                source in ready
                and (
                    peer := _accept_peer(
                        source, spool, unbound_uid, occupied=connection is not None
                    )
                )
                is not None
            ):
                connection = peer
                decoder = dns_metadata.FrameStream()
                pending = b''
                active_at = now
                connection.settimeout(0.0)

            try:
                if connection in writable:
                    pending = pending[connection.send(pending) :]
                if connection in ready:
                    pending = _read_frames(connection, decoder, pending, spool)
                    active_at = now
            except (ValueError, OSError):
                if connection is not None:
                    connection.close()
                connection, pending = None, b''
                spool.bump('disconnects')
    finally:
        if connection is not None:
            connection.close()


def _check_observer(observer: dict) -> int:
    account = pwd.getpwnam('lanrith-dns-observer')
    unbound = pwd.getpwnam('unbound')
    if (
        os.geteuid() == 0
        or os.geteuid() != account.pw_uid
        or os.geteuid() in (observer['uid'], unbound.pw_uid)
        or os.getegid() != observer['gid']
        or set(os.getgroups()) - {observer['gid']}
    ):
        msg = 'DNS collector process identity differs.'
        raise ValueError(msg)
    return unbound.pw_uid


def main() -> int:
    """Receive DNS metadata from the activated socket and maintain the observation spool."""
    phase = 'contract'
    try:
        observer = load()
        phase = 'identity'
        unbound_uid = _check_observer(observer)
        done = False

        def stop(_signum: int, _frame: FrameType | None) -> None:
            nonlocal done
            done = True

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        phase = 'socket'
        with listener() as source:
            phase = 'spool'
            spool = Spool()
            phase = 'stream'
            serve(source, spool, unbound_uid, stopped=lambda: done)
    except (ValueError, OSError, KeyError) as error:
        reason = (
            str(error)
            if type(error) is ValueError and str(error).startswith('DNS observation ')
            else type(error).__name__
        )
        sys.stdout.write(
            ('Optional DNS observation collector unavailable: ' + phase + ' ' + reason) + '\n'
        )
        sys.stdout.flush()
        return 1

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
