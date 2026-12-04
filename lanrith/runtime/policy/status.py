"""Read one fixed policy status endpoint as the unprivileged operator."""

import argparse
import json
import os
import pwd
import socket
import stat
import struct
import sys
import time
from pathlib import Path
from socket import SocketType

OBSERVATION_SOCKET_MODE = 0o660
MAX_DIRECTORY_AGE_MS = 90_000


def receive(connection: SocketType, length: int) -> bytearray:
    """Read exactly the requested number of bytes from the status connection."""
    data = bytearray()
    while len(data) < length:
        part = connection.recv(length - len(data))
        if not part:
            msg = 'Incomplete policy status response'
            raise ValueError(msg)
        data.extend(part)
    return data


def query() -> dict:
    """Request the policy status report and validate the response envelope."""
    path = Path('/run/router-policy-ipc/status.sock')
    info = path.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid
        or stat.S_IMODE(info.st_mode) != OBSERVATION_SOCKET_MODE
    ):
        msg = 'Policy status endpoint metadata differs'
        raise ValueError(msg)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(path))
        _, uid, _ = struct.unpack(
            '3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if uid:
            msg = 'Policy status peer is not the root helper'
            raise ValueError(msg)
        data = b'{"schema_version":1,"operation":"status"}'
        connection.sendall(struct.pack('!I', len(data)) + data)
        (length,) = struct.unpack('!I', receive(connection, 4))
        if not 1 <= length <= 1024 * 1024:
            msg = 'Policy status response exceeds its bound'
            raise ValueError(msg)
        result = json.loads(receive(connection, length))
    if (
        result.get('schema_version') != 1
        or result.get('code')
        or not isinstance(result.get('report'), dict)
    ):
        msg = 'Policy status failed'
        raise ValueError(msg)
    return result['report']


def main() -> int | None:
    """Query the policy status socket within the requested wait interval."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wait', type=int, default=0, choices=range(121), metavar='SECONDS')
    wait = parser.parse_args().wait
    if os.geteuid() != pwd.getpwnam('router-policy-operator').pw_uid:
        msg = 'Use the separate policy operator identity'
        raise PermissionError(msg)
    deadline = time.monotonic() + wait
    while True:
        try:
            report = query()
            valid = (
                report.get('mode') == 'enforce'
                and report.get('helper_state') == 'ready'
                and report.get('floor_state') == 'matches_pinned_contract'
                and not report.get('last_failure')
                and report.get('directory_age_ms') is not None
                and 0 <= report['directory_age_ms'] < MAX_DIRECTORY_AGE_MS
            )
            if valid or not wait:
                sys.stdout.write(json.dumps(report, sort_keys=True) + '\n')
                return 0 if valid else 1
        except (OSError, ValueError, KeyError, TypeError):
            if not wait:
                raise
        if time.monotonic() >= deadline:
            msg = 'Policy enforcement did not become ready'
            raise TimeoutError(msg)
        time.sleep(1)


if __name__ == '__main__':
    raise SystemExit(main())
