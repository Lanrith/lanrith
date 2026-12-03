"""Initial clock readiness waits without opening policy or resetting history."""

import ctypes
import errno
import unittest
from unittest.mock import patch

from lanrith.compiler import render as config
from lanrith.runtime.policy import policy_runtime as runtime
from tests.support.radius.declarations import declaration


class ClockStartupTests(unittest.TestCase):
    """Wait for an admissible clock before publishing the initial policy state."""

    def test_read_only_query_and_error(self) -> None:
        """Exercise a read-only policy clock query and its error response."""

        def query(pointer: ctypes.c_void_p) -> int:
            self.assertEqual(
                list(ctypes.cast(pointer, ctypes.POINTER(ctypes.c_long * 64)).contents), [0] * 64
            )
            return 5

        with patch('ctypes.CDLL') as library:
            library.return_value.adjtimex.side_effect = query

            self.assertEqual(runtime.kernel_clock_state(), 5)
            library.return_value.adjtimex.side_effect = lambda _: -1

            with patch('ctypes.get_errno', return_value=errno.EPERM), self.assertRaises(OSError):
                runtime.kernel_clock_state()

    def test_unsynchronized_and_leap_states_wait_then_return(self) -> None:
        """Unsynchronized and leap states wait then return."""
        with (
            patch.object(runtime, 'kernel_clock_state', side_effect=[5, 1, 2, 3, 4, 0]),
            patch.object(runtime.time, 'sleep') as sleep,
            patch.object(runtime, 'command') as command,
        ):
            runtime.wait_clock()

        self.assertEqual(sleep.call_count, 5)
        command.assert_not_called()

    def test_deadline_does_not_wait_forever_or_change_policy(self) -> None:
        """Deadline does not wait forever or change policy."""
        with (
            patch.object(runtime, 'kernel_clock_state', return_value=5),
            patch.object(runtime.time, 'monotonic', side_effect=[10, 100]),
            patch.object(runtime.time, 'sleep') as sleep,
            patch.object(runtime, 'command') as command,
            self.assertRaises(runtime.PolicyRuntimeError),
        ):
            runtime.wait_clock()
        sleep.assert_not_called()
        command.assert_not_called()

    def test_helper_waits_inside_its_existing_privilege_boundary(self) -> None:
        """Helper waits inside its existing privilege boundary."""
        unit = config.render(declaration())['usr/lib/systemd/system/lanrith-policy-helper.service']

        self.assertIn('ExecStartPre=/usr/lib/lanrith/policy-runtime wait-clock\n', unit)
        self.assertIn('CapabilityBoundingSet=CAP_NET_ADMIN\n', unit)
        self.assertNotIn('CAP_SYS_TIME', unit)
        self.assertIn('TimeoutStartSec=200s\n', unit)
