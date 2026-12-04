"""Exercise bounded SSH repair and the same-process socket acceptance boundary."""

import importlib.machinery
import importlib.util
import subprocess
import tempfile
import unittest
from ipaddress import IPv4Address
from pathlib import Path
from socket import INADDR_ANY
from unittest.mock import patch

WILDCARD_LISTENER = str(IPv4Address(INADDR_ANY))

HELPER = Path(__file__).resolve().parents[4] / 'lanrith/runtime/host_access/verify_ssh_listeners.py'
loader = importlib.machinery.SourceFileLoader('ssh_listeners', str(HELPER))
spec = importlib.util.spec_from_loader(loader.name, loader)
ssh = importlib.util.module_from_spec(spec)
loader.exec_module(ssh)


class SshListenerTests(unittest.TestCase):
    """Bound SSH listener repair attempts and verify which process owns the sockets."""

    def setUp(self) -> None:
        """Declare a dual-stack SSH listener and record the interface addresses it owns."""
        self.port = 2222
        self.v4 = '192.0.2.1'
        self.v6 = '2001:db8::1'
        self.expected = {self.v4, self.v6}
        self.interfaces = {'lan': list(self.expected)}
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(ssh, 'RETRY', Path(tmp) / 'attempts.json'))
        self.enterContext(patch.object(ssh, 'assigned', return_value=self.expected))
        self.unit = self.enterContext(
            patch.object(
                ssh.subprocess,
                'check_output',
                return_value='MainPID=123\nResult=success\nActiveState=active\n',
            )
        )
        self.run_unit = self.enterContext(patch.object(ssh.subprocess, 'run'))
        self.owned = self.enterContext(
            patch.object(ssh, 'listener_sockets', return_value={(self.v4, self.port)})
        )
        self.can_bind = self.enterContext(patch.object(ssh, 'bindable', return_value=True))
        self.enterContext(patch.object(ssh, 'report'))

    def check(self, *, repair: bool) -> int:
        """Check the fixture SSH management addresses using the selected repair mode."""
        return ssh.check(self.interfaces, self.expected, self.port, repair=repair)

    def test_reload_failures_are_bounded_and_new_state_resets_attempts(self) -> None:
        """Reload failures are bounded and new state resets attempts."""
        self.run_unit.side_effect = subprocess.CalledProcessError(1, 'systemctl')
        for _ in range(3):
            with self.assertRaises(subprocess.CalledProcessError):
                self.check(repair=True)
        self.check(repair=True)

        self.assertEqual(self.run_unit.call_count, 3)
        self.can_bind.return_value = False
        self.check(repair=True)

        self.assertFalse(ssh.RETRY.exists())
        self.can_bind.return_value = True
        self.run_unit.side_effect = None
        self.check(repair=True)

        self.assertEqual(self.run_unit.call_count, 4)
        self.owned.return_value = {(address, self.port) for address in self.expected}

        self.assertEqual(self.check(repair=False), 0)
        self.check(repair=True)

        self.assertEqual(self.run_unit.call_count, 4)
        self.owned.return_value.add((WILDCARD_LISTENER, self.port))

        self.assertEqual(self.check(repair=False), 1)

    def test_only_an_address_skipped_unit_can_be_started(self) -> None:
        """Only an address skipped unit can be started."""
        for result, state in [
            ('success', 'inactive'),
            ('exit-code', 'failed'),
            ('timeout', 'failed'),
        ]:
            self.unit.return_value = f'MainPID=0\nResult={result}\nActiveState={state}\n'
            self.check(repair=True)
        self.run_unit.assert_not_called()
        self.unit.return_value = 'MainPID=0\nResult=exec-condition\nActiveState=inactive\n'
        self.can_bind.return_value = False
        self.check(repair=True)
        self.run_unit.assert_not_called()
        self.can_bind.return_value = True
        self.check(repair=True)
        self.run_unit.assert_called_once_with(
            ['/usr/bin/systemctl', '--no-block', 'start', 'ssh.service'], check=True, timeout=2
        )

    def test_main_status_255_requires_current_process_bind_failure_evidence(self) -> None:
        """Main status 255 requires current process bind failure evidence."""
        fields = {
            'ActiveState': 'failed',
            'Result': 'exit-code',
            'ExecMainStatus': '255',
            'ExecMainPID': '44',
            'InvocationID': 'abcd' * 8,
        }
        self.run_unit.return_value = subprocess.CompletedProcess([], 1, stdout='')

        self.assertFalse(ssh.address_start_failure(fields))
        arguments = self.run_unit.call_args.args[0]

        self.assertIn('_PID=44', arguments)
        self.assertIn('_SYSTEMD_INVOCATION_ID=' + 'abcd' * 8, arguments)
        self.run_unit.return_value = subprocess.CompletedProcess(
            [], 0, stdout='fatal: Cannot bind any address.'
        )

        self.assertTrue(ssh.address_start_failure(fields))
        self.assertFalse(ssh.address_start_failure({**fields, 'ExecMainStatus': '1'}))
