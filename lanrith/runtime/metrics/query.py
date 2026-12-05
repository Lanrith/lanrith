"""Run bounded observation commands."""

import os
import selectors
import signal
import subprocess
import time
from collections.abc import Sequence
from contextlib import suppress

BASE_LIMIT = 1024 * 1024


class QueryError(ValueError):
    """An observation is unavailable, not an observed healthy or empty state."""


def command(argv: Sequence[str], deadline: float, limit: int = BASE_LIMIT) -> str:
    """Read bounded command output before the scrape deadline and reap its process group."""
    end = min(deadline, time.monotonic() + 2)
    if end <= time.monotonic():
        raise QueryError
    with subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        env={'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'},
    ) as child:
        try:
            chunks, size = [], 0
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while True:
                    remaining = end - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise QueryError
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
                    raise QueryError
                time.sleep(0.01)
            if result.si_code != os.CLD_EXITED or result.si_status != 0:
                raise QueryError
            return b''.join(chunks).decode('utf-8')
        finally:
            # Keep the leader unreaped until its process group is stopped.
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
