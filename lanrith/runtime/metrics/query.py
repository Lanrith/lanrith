"""Run bounded observation commands."""

import os
import selectors
import signal
import subprocess
import time
from collections.abc import Sequence
from contextlib import suppress
from typing import NamedTuple

BASE_LIMIT = 1024 * 1024


class CommandIO(NamedTuple):
    """File descriptors explicitly supplied to a bounded child process."""

    pass_fds: tuple[int, ...] = ()
    stderr: int = subprocess.DEVNULL


DEFAULT_IO = CommandIO()


class QueryError(ValueError):
    """An observation is unavailable, not an observed healthy or empty state."""


class QueryTimeoutError(QueryError):
    """The child did not complete before the caller's deadline."""


class CommandExitError(QueryError):
    """The program completed with a nonzero exit status."""

    def __init__(self, status: int) -> None:
        """Preserve the tool's status for callers that distinguish error classes."""
        super().__init__(status)
        self.status = status


def command(argv: Sequence[str], deadline: float, limit: int = BASE_LIMIT) -> str:
    """Read an observation within the scrape deadline and the two-second collector limit."""
    return run_bounded(argv, min(deadline, time.monotonic() + 2), limit)


def run_bounded(
    argv: Sequence[str],
    end: float,
    limit: int,
    *,
    environment: dict[str, str] | None = None,
    io: CommandIO = DEFAULT_IO,
) -> str:
    """Read bounded command output before the deadline and reap the process group."""
    if end <= time.monotonic():
        raise QueryTimeoutError
    with subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=io.stderr,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        env={'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C', **(environment or {})},
        pass_fds=io.pass_fds,
    ) as child:
        try:
            chunks, size = [], 0
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while True:
                    remaining = end - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise QueryTimeoutError
                    block = os.read(child.stdout.fileno(), min(65536, limit + 1 - size))
                    if not block:
                        break
                    size += len(block)
                    if size > limit:
                        raise QueryError
                    chunks.append(block)
            while (
                result := os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            ) is None:
                if time.monotonic() >= end:
                    raise QueryTimeoutError
                time.sleep(0.01)
            if result.si_code != os.CLD_EXITED:
                raise QueryError
            if result.si_status:
                raise CommandExitError(result.si_status)
            return b''.join(chunks).decode('utf-8')
        finally:
            # Keep the leader unreaped until its process group is stopped.
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
