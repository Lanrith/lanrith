"""Bound interactive operations on external provisioning media."""

import ctypes
import os
import signal
from collections.abc import Iterator
from contextlib import contextmanager
from types import FrameType
from typing import Never

from lanrith.contracts.release.release import ReleaseError, require

OPERATOR_SECONDS = 15 * 60
BOOT_SECONDS = 300


def notify_manager(message: str) -> None:
    """Send the service manager a provisioning status or deadline notification."""
    if os.environ.get('NOTIFY_SOCKET'):
        result = ctypes.CDLL('libsystemd.so.0').sd_notify(0, message.encode('ascii'))
        require(result > 0, 'Cannot notify the initrd service manager.')


def extend_startup(seconds: int) -> None:
    """Extend the startup deadline by the operation budget and cleanup margin."""
    # The command/input deadline expires first, with time left for cleanup.
    notify_manager(f'EXTEND_TIMEOUT_USEC={(seconds + 60) * 1_000_000}')


@contextmanager
def input_deadline() -> Iterator[None]:
    """Bound interactive provisioning input and restore the previous alarm handler."""
    require(
        signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
        'Cannot replace an active provisioning timer.',
    )
    previous = signal.getsignal(signal.SIGALRM)

    def expired(_signum: int, _frame: FrameType | None) -> Never:
        msg = 'Provisioning input expired. Reboot to retry.'
        raise ReleaseError(msg)

    signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, OPERATOR_SECONDS)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
