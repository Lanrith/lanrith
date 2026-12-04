"""Tests for gated one-shot selection of the signed bound fallback."""

import json
import signal
import subprocess
import tempfile
import time
import unittest
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.recovery import recovery_select as select


class SelectTests(unittest.TestCase):
    """Gate the one-shot boot selection on the exact signed fallback."""

    def _prepare_efi_variables(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix='lanrith-select-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.esp = self.root / 'esp'
        (self.esp / 'EFI/Linux').mkdir(parents=True)
        self.entry = self.esp / 'EFI/Linux/lanrith_9.efi'
        self.entry.write_bytes(b'synthetic signed fixture')
        vendor = select.early_failure.LOADER_VENDOR
        self.variable = self.root / ('LoaderEntryOneShot' + vendor)
        self.default = self.root / ('LoaderEntryDefault' + vendor)
        self.default.write_bytes(bytes(4) + (self.entry.name + '\0').encode('utf-16-le'))
        (self.root / ('LoaderEntrySelected' + vendor)).write_bytes(
            bytes(4) + 'lanrith_10.efi\0'.encode('utf-16-le')
        )
        self.identity = {
            'uki_name': 'lanrith_10.efi',
            'fallback_binding': {
                'disk_by_id': '/dev/disk/by-id/test',
                'esp_uuid': '12345678-1234-1234-1234-123456789abc',
                'release': {'sequence': 9, 'uki_name': self.entry.name, 'uki_sha256': 'ab' * 32},
            },
        }

    def setUp(self) -> None:
        """Build a temporary EFI system partition and isolate the firmware selection variables."""
        self._prepare_efi_variables()
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

        def mock(obj: object, name: str, **kwargs: object) -> Mock:
            return self.stack.enter_context(patch.object(obj, name, **kwargs))

        mock(select.early_failure, 'EFI_VARIABLES', new=self.root)
        mock(select.factory, 'read_failure_identity', return_value=self.identity)
        mock(select.os, 'geteuid', return_value=0)
        mock(Path, 'is_file', return_value=True)
        mock(select.factory, 'secure_boot')
        mock(select.early_failure, 'failure_identity')
        mock(select.early_failure, 'observe_boot_esp')
        self.observe = mock(
            select.early_failure,
            'observe_bound_fallback',
            return_value={'sequence': 9, 'authorized_to_boot': False},
        )
        self.mounted = False

        def state_observation(*_: object) -> dict:
            self.assertFalse(self.mounted, 'State verifier must inspect an unmounted ESP')
            return {'scope': 'rollback-compatibility-observation', 'authorized_to_boot': False}

        self.state = mock(
            select.early_failure, 'observe_rollback_compatibility', side_effect=state_observation
        )
        mock(select.recovery_inputs, 'canonical_disk', return_value='/dev/vda')
        mock(select.recovery_inputs, 'disk_snapshot', return_value=({}, []))
        mock(select.recovery_inputs, 'partition', return_value='/dev/vda1')
        mock(select.recovery_inputs, 'stable_snapshot')

        @contextmanager
        def mounted(*_args: object) -> Iterator[Path]:
            self.assertFalse(self.mounted)
            self.mounted = True
            try:
                yield self.esp
            finally:
                self.mounted = False

        mock(select.recovery_inputs, 'mounted', side_effect=mounted)
        self.commands = []

        def command(args: Sequence[str | Path]) -> str:
            self.commands.append(args)
            if args[-1] == 'list':
                return json.dumps(
                    [
                        {
                            'type': 'type2',
                            'source': 'esp',
                            'path': str(self.entry),
                            'id': self.entry.name,
                        }
                    ]
                )
            if args[-2:] == ['set-oneshot', '']:
                self.variable.unlink(missing_ok=True)
                return ''
            if args[-2] == 'set-oneshot':
                self.variable.write_bytes(bytes(4) + (args[-1] + '\0').encode('utf-16-le'))
                return ''
            msg = 'Unexpected command'
            raise AssertionError(msg)

        mock(select.update, 'command', side_effect=command)

    def enable(self) -> None:
        """Enable qualified operator selection and install the fixture observers."""
        self.stack.enter_context(patch.object(select, 'OPERATOR_SELECTION_QUALIFIED', new=True))
        self.stack.enter_context(
            patch.object(select.early_failure, 'FALLBACK_AUTHENTICATION_QUALIFIED', new=True)
        )
        self.stack.enter_context(
            patch.object(select.early_failure, 'ROLLBACK_COMPATIBILITY_QUALIFIED', new=True)
        )

    def test_unqualified_selection_does_not_call_bootctl(self) -> None:
        """Unqualified selection does not call bootctl."""
        with self.assertRaises(ReleaseError):
            select.select_bound(confirm=lambda *_: '9')
        self.assertEqual(self.commands, [])
        self.assertFalse(self.variable.exists())

    def test_selects_only_verified_fallback_once_without_reboot(self) -> None:
        """Selects only verified fallback once without reboot."""
        self.enable()
        result = select.select_bound(confirm=lambda sequence, _digest: str(sequence))

        self.assertEqual(result['sequence'], 9)
        self.assertFalse(result['automatic_reboot'])
        self.assertFalse(result['default_changed'])
        self.assertEqual(self.commands[-1][-2:], ['set-oneshot', self.entry.name])
        self.assertGreaterEqual(self.observe.call_count, 3)
        self.assertEqual(self.state.call_count, 2)

    def test_menu_and_selector_recheck_accepted_default(self) -> None:
        """Recheck the accepted boot default in the selection menu and selector."""
        self.enable()

        self.assertIsNone(select.unavailable_reason())
        accepted = bytes(4) + 'lanrith_10.efi\0'.encode('utf-16-le')
        self.default.write_bytes(accepted)

        self.assertIn('current image is already', select.unavailable_reason())
        confirm = Mock()

        with self.assertRaisesRegex(ReleaseError, 'current image is already'):
            select.select_bound(confirm=confirm)
        confirm.assert_not_called()

        self.assertFalse(self.variable.exists())
        self.assertEqual(self.default.read_bytes(), accepted)
        self.assertEqual(self.commands, [])

    def test_change_of_default_during_selection_clears_only_our_override(self) -> None:
        """Clear only this selection's override if the default changes during selection."""
        self.enable()
        original = select.update.command.side_effect
        current = bytes(4) + 'lanrith_10.efi\0'.encode('utf-16-le')

        def choose(args: Sequence[str | Path]) -> str:
            result = original(args)
            if args[-2:] == ['set-oneshot', self.entry.name]:
                self.default.write_bytes(current)
            return result

        with (
            patch.object(select.update, 'command', side_effect=choose),
            self.assertRaisesRegex(ReleaseError, 'current image is already'),
        ):
            select.select_bound(confirm=lambda *_: '9')

        self.assertFalse(self.variable.exists())
        self.assertEqual(self.default.read_bytes(), current)

    def test_reboot_rechecks_confirmed_choice(self) -> None:
        """Recheck the confirmed boot choice before rebooting."""
        self.enable()
        selection = select.select_bound(confirm=lambda *_: '9')
        with patch.object(select.update, 'command') as reboot:
            select.reboot_selected(selection)
            reboot.assert_called_once_with(['systemctl', '--force', 'reboot'])
            reboot.reset_mock()
            other = bytes(4) + 'other.efi\0'.encode('utf-16-le')
            self.variable.write_bytes(other)

            with self.assertRaisesRegex(ReleaseError, 'changed'):
                select.reboot_selected(selection)
            reboot.assert_not_called()

            self.assertEqual(self.variable.read_bytes(), other)

    def test_missing_or_incompatible_state_never_selects_fallback(self) -> None:
        """Missing or incompatible state never selects fallback."""
        self.enable()
        self.state.side_effect = ReleaseError('unavailable verified root or incompatible state')

        with self.assertRaises(ReleaseError):
            select.select_bound(confirm=lambda *_: '9')
        self.assertEqual(self.commands, [])
        self.assertFalse(self.variable.exists())

    def test_state_must_still_match_after_operator_confirmation(self) -> None:
        """State must still match after operator confirmation."""
        self.enable()
        self.state.side_effect = [
            {'scope': 'rollback-compatibility-observation', 'authorized_to_boot': False},
            ReleaseError('state changed while awaiting confirmation'),
        ]

        with self.assertRaises(ReleaseError):
            select.select_bound(confirm=lambda *_: '9')
        self.assertEqual(self.commands, [])
        self.assertFalse(self.variable.exists())

    def test_unexpected_state_observation_cannot_authorize_selection(self) -> None:
        """Unexpected state observation cannot authorize selection."""
        self.enable()
        self.state.side_effect = None
        self.state.return_value = {
            'scope': 'rollback-compatibility-observation',
            'authorized_to_boot': True,
        }

        with self.assertRaises(ReleaseError):
            select.select_bound(confirm=lambda *_: '9')
        self.assertEqual(self.commands, [])
        self.assertFalse(self.variable.exists())

    def test_verification_timeout_restores_signal_handler_and_never_selects(self) -> None:
        """Verification timeout restores signal handler and never selects."""
        self.enable()
        prior = signal.getsignal(signal.SIGALRM)
        self.state.side_effect = TimeoutError('synthetic verification timeout')

        with self.assertRaises(TimeoutError):
            select.select_bound(confirm=lambda *_: '9')
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM), prior)
        self.assertEqual(self.commands, [])
        self.assertFalse(self.variable.exists())

    def test_confirmation_does_not_run_under_verification_deadline(self) -> None:
        """Confirmation does not run under verification deadline."""
        self.enable()

        def confirm(sequence: int, _digest: str) -> str:
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
            return str(sequence)

        self.assertEqual(select.select_bound(confirm=confirm)['sequence'], 9)

    def test_initial_disk_observation_timeout_keeps_selection_unchanged(self) -> None:
        """Initial disk observation timeout keeps selection unchanged."""
        self.enable()
        prior = signal.getsignal(signal.SIGALRM)

        with (
            patch.object(select, 'OBSERVATION_DEADLINE_SECONDS', 0.02),
            patch.object(
                select.recovery_inputs, 'canonical_disk', side_effect=lambda *_: time.sleep(1)
            ),
            self.assertRaises(TimeoutError),
        ):
            select.select_bound(confirm=lambda *_: '9')
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM), prior)
        self.assertEqual(self.commands, [])
        self.assertFalse(self.variable.exists())

    def test_existing_process_timer_is_not_replaced(self) -> None:
        """Existing process timer is not replaced."""
        callback = Mock()
        with (
            patch.object(select.signal, 'getitimer', return_value=(10.0, 0.0)),
            patch.object(select.signal, 'setitimer') as set_timer,
        ):
            with self.assertRaisesRegex(ReleaseError, 'existing timer'):
                select.bounded_observation(callback)
            callback.assert_not_called()
            set_timer.assert_not_called()

    def test_actual_observation_deadline_interrupts_a_stalled_check(self) -> None:
        """Interrupt a stalled check at the actual observation deadline."""
        prior = signal.getsignal(signal.SIGALRM)
        with (
            patch.object(select, 'OBSERVATION_DEADLINE_SECONDS', 0.02),
            self.assertRaises(TimeoutError),
        ):
            select.bounded_observation(lambda: time.sleep(1))

        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM), prior)

    def test_declined_confirmation_does_not_write_selection(self) -> None:
        """Declined confirmation does not write selection."""
        self.enable()

        with self.assertRaises(ReleaseError):
            select.select_bound(confirm=lambda *_: 'no')
        self.assertEqual(self.commands, [])
        self.assertFalse(self.variable.exists())

    def test_failed_post_selection_validation_clears_own_one_shot(self) -> None:
        """Clear the selected one-shot entry after post-selection validation fails."""
        self.enable()

        with (
            patch.object(
                select.recovery_inputs,
                'stable_snapshot',
                side_effect=[None, None, ReleaseError('synthetic topology change')],
            ),
            self.assertRaises(ReleaseError),
        ):
            select.select_bound(confirm=lambda *_: '9')
        self.assertFalse(self.variable.exists())
        self.assertEqual(self.commands[-1][-2:], ['set-oneshot', ''])

    def test_timed_out_set_clears_its_own_recorded_one_shot(self) -> None:
        """Clear only the recorded one-shot entry when the set operation times out."""
        self.enable()

        def command(args: Sequence[str | Path]) -> str:
            if args[-1] == 'list':
                return json.dumps(
                    [
                        {
                            'type': 'type2',
                            'source': 'esp',
                            'path': str(self.entry),
                            'id': self.entry.name,
                        }
                    ]
                )
            if args[-2:] == ['set-oneshot', '']:
                self.variable.unlink(missing_ok=True)
                return ''
            self.variable.write_bytes(bytes(4) + (self.entry.name + '\0').encode('utf-16-le'))
            msg = 'bootctl'
            raise subprocess.TimeoutExpired(msg, 30)

        with (
            patch.object(select.update, 'command', side_effect=command),
            self.assertRaises(subprocess.TimeoutExpired),
        ):
            select.select_bound(confirm=lambda *_: '9')

        self.assertFalse(self.variable.exists())

    def test_existing_selection_is_not_overwritten(self) -> None:
        """Existing selection is not overwritten."""
        self.enable()
        self.variable.write_bytes(b'old')

        with self.assertRaises(ReleaseError):
            select.select_bound(confirm=lambda *_: '9')
        self.assertEqual(self.variable.read_bytes(), b'old')
        self.assertEqual(self.commands, [])


if __name__ == '__main__':
    unittest.main()
