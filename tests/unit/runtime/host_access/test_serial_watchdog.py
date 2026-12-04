"""Exercise serial supervision with a synthetic monotonic clock and manager."""

import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from lanrith.runtime.host_access import serial_idle_watchdog as watch

IDLE_EXPIRY_TIME = 145


class SerialWatchdogTests(unittest.TestCase):
    """Exercise getty supervision across activity, restarts and missing observations."""

    def setUp(self) -> None:
        """Start an active login with a 45-second deadline on the second UART."""
        with patch.object(
            Path, 'read_text', return_value='{"serial":{"tty":"ttyS1","timeout_seconds":45}}'
        ):
            self.policy = watch.configure()

        self.advance = partial(watch.advance, timeout=self.policy.timeout_seconds)
        self.login = watch.Sample('a', active=True, rx=10)
        self.unavailable = watch.Sample(None)
        self.state, expired = self.advance(watch.State(), self.login, 100)
        self.assertFalse(expired)

    def test_intermittent_and_persistent_errors_preserve_the_deadline(self) -> None:
        """Intermittent and persistent errors preserve the deadline."""
        unknown, expired = self.advance(self.state, self.unavailable, 130)

        self.assertEqual(unknown, self.state)
        self.assertFalse(expired)
        for sample in (self.login, watch.Sample('a', active=False, rx=10), self.unavailable):
            self.assertTrue(self.advance(unknown, sample, 145)[1])
        self.assertEqual(self.advance(unknown, watch.Sample(''), 145), (watch.State(), False))

    def test_fresh_input_and_replacement_have_their_own_deadline(self) -> None:
        """Fresh input and replacement have their own deadline."""
        for sample in (
            watch.Sample('a', active=True, rx=11),
            watch.Sample('b', active=True, rx=10),
        ):
            fresh, expired = self.advance(self.state, sample, 145)

            self.assertFalse(expired)
            self.assertEqual(fresh.deadline, 190)
            self.assertEqual(fresh.invocation, sample.invocation)

    def test_first_observation_and_missing_rx_have_bounded_deadlines(self) -> None:
        """First observation and missing rx have bounded deadlines."""
        unseen, _ = self.advance(watch.State(), self.unavailable, 100)
        for sample in (self.unavailable, self.login):
            self.assertTrue(self.advance(unseen, sample, 145)[1])
        missing, _ = self.advance(watch.State(), watch.Sample('a', active=True), 100)
        for sample in (watch.Sample('a', active=True), self.login):
            self.assertTrue(self.advance(missing, sample, 145)[1])

    def test_unknown_manager_result_is_distinct_from_confirmed_absence(self) -> None:
        """Unknown manager result is distinct from confirmed absence."""
        for error in (
            FileNotFoundError(),
            subprocess.TimeoutExpired('systemctl', 2),
            subprocess.CalledProcessError(1, 'systemctl'),
        ):
            with patch.object(subprocess, 'run', side_effect=error):
                self.assertEqual(watch.observe(self.policy), self.unavailable)
        for text in ('', 'MainPID=unreadable\nControlPID=0\n', 'MainPID=50\nControlPID=0\n'):
            with patch.object(subprocess, 'run', return_value=SimpleNamespace(stdout=text)):
                self.assertEqual(watch.observe(self.policy), self.unavailable)
        with patch.object(
            subprocess, 'run', return_value=SimpleNamespace(stdout='MainPID=0\nControlPID=0\n')
        ):
            self.assertEqual(watch.observe(self.policy), watch.Sample(''))

    def test_only_a_readable_prestart_process_earns_its_invocation_permit(self) -> None:
        """Grant the invocation permit only to a readable pre-start process."""
        invocation = '3' * 32
        with tempfile.TemporaryDirectory() as directory:
            permit = Path(directory) / 'getty'
            with patch.object(watch, 'PERMIT', permit):
                for main, control in ((0, 50), (50, 0)):
                    text = f'MainPID={main}\nControlPID={control}\nInvocationID={invocation}\n'
                    with patch.object(subprocess, 'run', return_value=SimpleNamespace(stdout=text)):
                        with patch.object(Path, 'read_text', side_effect=PermissionError()):
                            self.assertEqual(watch.observe(self.policy), self.unavailable)
                            self.assertFalse(permit.exists())
                        if control:
                            with patch.object(Path, 'read_text', return_value=''):
                                self.assertEqual(watch.observe(self.policy), watch.Sample(''))

                            self.assertEqual(permit.read_text(), invocation + ' 50\n')
                            permit.unlink()

    def test_final_observation_controls_enforcement(self) -> None:
        """Final observation controls enforcement."""

        def check_final_sample(final: watch.Sample, *, restart: bool) -> None:
            with self.subTest(final=final):
                now = 100

                def next_poll(_: object) -> None:
                    nonlocal now
                    if now == IDLE_EXPIRY_TIME:
                        raise StopIteration
                    now = 145

                manager = SimpleNamespace(run=Mock())
                clock = SimpleNamespace(monotonic=lambda: now, sleep=next_poll)
                observe = Mock(side_effect=[self.login, self.login, final])

                with (
                    patch.multiple(watch, observe=observe, time=clock, subprocess=manager),
                    redirect_stdout(io.StringIO()),
                    self.assertRaises(SystemExit if final == self.unavailable else StopIteration),
                ):
                    watch.main(self.policy)
                self.assertEqual(observe.call_count, 3)
                self.assertEqual(manager.run.called, restart)

        for final, restart in (
            (self.login, True),
            (watch.Sample('b', active=True, rx=10), False),
            (watch.Sample('a', active=True, rx=11), False),
            (self.unavailable, False),
        ):
            check_final_sample(final, restart=restart)
