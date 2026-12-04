"""Prepare the fixed Kea control socket as its unprivileged service identity."""

import errno
import os
import pwd
import re
import socket
import stat
import struct
import sys
import time
from pathlib import Path

CONTROL_DIRECTORY_MODE = 0o750
CONTROL_SOCKET_MODE = 0o600
ENDPOINT = Path('/run/kea/kea4-ctrl-socket')


def require(value: object) -> None:
    """Reject a Kea readiness check with a public diagnostic."""
    if not value:
        msg = 'Kea control readiness is unavailable.'
        raise ValueError(msg)


def constrain(path: Path, uid: int, pid: int, deadline: float) -> None:
    """Verify the peer PID and ownership before restricting the opened control socket."""
    require(path.is_absolute() and path.resolve(strict=True) == path)
    gid = os.getegid()
    for parent in (path.parent, *path.parent.parents):
        info = parent.lstat()
        require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == (uid if parent == path.parent else 0)
            and not info.st_mode & 0o022
            and (
                parent != path.parent
                or (info.st_gid == gid and stat.S_IMODE(info.st_mode) == CONTROL_DIRECTORY_MODE)
            )
        )

    descriptor = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        require(
            stat.S_ISSOCK(info.st_mode)
            and info.st_uid == uid
            and info.st_gid == gid
            and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) in (CONTROL_SOCKET_MODE, 0o660, 0o700)
        )

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(max(0.001, min(1, deadline - time.monotonic())))
            connection.connect(str(path))
            peer_pid, peer_uid, peer_gid = struct.unpack(
                '3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )
            require((peer_pid, peer_uid, peer_gid) == (pid, uid, gid))

        # O_PATH plus the procfs descriptor link changes this checked inode,
        # rather than following a replaced pathname. No request is sent to Kea.
        # Only the daemon identity and its constrained observation helpers need IPC.
        Path('/proc/self/fd/' + str(descriptor)).chmod(CONTROL_SOCKET_MODE)
        current = path.lstat()
        require(
            (current.st_dev, current.st_ino) == (info.st_dev, info.st_ino)
            and current.st_uid == uid
            and current.st_gid == gid
            and stat.S_IMODE(current.st_mode) == CONTROL_SOCKET_MODE
            and time.monotonic() <= deadline
        )
    finally:
        os.close(descriptor)


def ready(pid: int) -> None:
    """Wait for the configured Kea process to expose its protected control socket."""
    account = pwd.getpwnam('_kea')
    uid = account.pw_uid
    require(
        0 < uid < (1 << 32)
        and 0 < account.pw_gid < (1 << 32)
        and os.getuid() == os.geteuid() == uid
        and os.getgid() == os.getegid() == account.pw_gid
        and type(pid) is int
        and 1 < pid <= (1 << 31) - 1
    )
    deadline = time.monotonic() + 3
    while True:
        try:
            constrain(ENDPOINT, uid, pid, deadline)
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.ECONNREFUSED):
                raise
        else:
            return
        require(time.monotonic() < deadline)
        time.sleep(min(0.1, max(0, deadline - time.monotonic())))


def main(arguments: list[str] | None = None) -> int:
    """Check that the Kea control endpoint belongs to the selected daemon."""
    arguments = sys.argv[1:] if arguments is None else arguments
    if len(arguments) != 1 or re.fullmatch(r'[1-9][0-9]{0,9}', arguments[0]) is None:
        return 64
    try:
        ready(int(arguments[0]))
    except (OSError, KeyError, ValueError):
        sys.stderr.write('Kea control readiness failed.\n')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
