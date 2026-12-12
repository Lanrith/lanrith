"""Check the distinction between guest login, native health and boot acceptance."""

import subprocess
import unittest
from unittest.mock import ANY, Mock, call, patch

from tests.vm.platform import readiness, vm


def accepted(status: dict, image: dict, default: str, boot_id: str, sequence: int) -> bool:
    """Require every observation in the guest's acceptance check to pass."""
    return all(readiness.acceptance_checks(status, image, default, boot_id, sequence).values())


class ReadinessTests(unittest.TestCase):
    """Treat stale or mismatched observations as a failed boot rehearsal."""

    def test_probe_allows_agent_authentication_without_stdin(self) -> None:
        """Use the same sudo authentication path as the SSH boot check."""
        with patch.object(subprocess, 'run') as run:
            readiness.refresh_health()
            readiness.read_selector()

        self.assertEqual(
            [invocation.args[0][:2] for invocation in run.call_args_list],
            [['/usr/bin/sudo', '/usr/bin/systemctl'], ['/usr/bin/sudo', '/usr/bin/cat']],
        )
        for invocation in run.call_args_list:
            self.assertEqual(invocation.kwargs['stdin'], subprocess.DEVNULL)
            self.assertNotIn('env', invocation.kwargs)

    def test_probe_diagnostics_only_include_known_observations(self) -> None:
        """Keep arbitrary guest text out of CI diagnostics."""
        result = subprocess.CompletedProcess(
            [],
            1,
            stdout=b'{"step":"selector","selector":false,"refresh":"private","extra":true}',
            stderr=b'private',
        )

        self.assertEqual(
            vm.readiness_summary(result),
            {'returncode': 1, 'step': 'selector', 'selector': False},
        )

    def test_fallback_readiness_precedes_shutdown(self) -> None:
        """Observe the accepted slot over SSH while the fallback guest is still running."""
        events = Mock()
        guest = events.guest
        guest.ssh.side_effect = [
            None,
            None,
            Mock(returncode=1),
            Mock(stdout=b'{"boot":{"accepted":false}}'),
            Mock(stdout=b'{"deployment_sequence":10}'),
        ]

        with (
            patch.object(vm, 'boot', events.boot),
            patch.object(vm, 'check_state', events.check_state),
            patch.object(vm, 'verify_accepted', events.verify_accepted),
        ):
            vm.check_candidate_fallback(guest, '/upload', b'retained state')

        events.assert_has_calls(
            [
                call.boot(guest),
                call.guest.ssh('lanrith-runtime status'),
                call.check_state(guest, b'retained state', ANY),
                call.verify_accepted(guest, 10),
                call.guest.poweroff(),
            ]
        )

    def test_only_a_fresh_committed_boot_passes(self) -> None:
        """The selector and operator status must agree with the running boot."""
        entry = 'lanrith_10.efi'
        image = {'image_id': 'lanrith', 'configuration_sha256': 'b' * 64, 'deployment_sequence': 10}
        operator = {'accepted': {**image, 'uki_name': entry}}
        boot = {
            'image_id': 'lanrith',
            'deployment_sequence': 10,
            'boot_id': 'current',
            'selected_entry': entry,
            'boot_complete': True,
            'accepted': True,
        }
        health = {'state': 'complete', 'result': 'passed', 'age_seconds': 60}
        status = {**image, 'boot': boot, 'health': health}

        self.assertTrue(accepted(status, operator, entry, 'current', 10))
        self.assertFalse(accepted(status, operator, entry, 'previous', 10))
        self.assertFalse(accepted(status, operator, 'lanrith_7.efi', 'current', 10))
        self.assertFalse(accepted(status, {'accepted': None}, entry, 'current', 10))
        for invalid in (
            {'boot': None},
            {'boot': {**boot, 'accepted': False}},
            {'health': {**health, 'age_seconds': 61}},
            {'health': {**health, 'result': 'failed'}},
        ):
            with self.subTest(invalid=invalid):
                self.assertFalse(accepted({**status, **invalid}, operator, entry, 'current', 10))
