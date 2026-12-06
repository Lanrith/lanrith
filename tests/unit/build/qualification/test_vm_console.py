"""Slow qualification operations cannot back up the guest's serial console."""

import json
import secrets
import socket
import subprocess
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from lanrith.contracts.release.release import ReleaseError
from tests.vm.platform.vm import Guest, SerialReader, boot, tpm_diagnostic


class ConsoleTests(unittest.TestCase):
    """Check what the serial console retains from bounded TPM diagnostics."""

    def test_tpm_diagnostic_only_retains_known_categories_and_bounded_numeric_codes(self) -> None:
        """TPM diagnostic only retains known categories and bounded numeric codes."""
        data = (
            b'Failed to get or create SRK: private-error-detail\n'
            b'ERROR:esys:src/tss2-esys/api/Esys_ReadPublic.c:98:Esys_ReadPublic() '
            b'Esys Finish ErrorCode (0x0000018B)\n'
            b'Esys_ReadPublic() Esys Finish ErrorCode (private-secret)\n'
            b'Esys_ReadPublic() Esys Finish ErrorCode (0x00000000001)\n'
            b'private-recovery-key\n'
        )

        value = tpm_diagnostic(data)

        self.assertEqual(value, {'errors': ['srk-get-or-create'], 'tss2_codes': ['0x0000018b']})
        self.assertNotIn('private-', json.dumps(value))
        self.assertEqual(tpm_diagnostic(b''), {'errors': [], 'tss2_codes': []})

        many = b''.join(
            f'Esys_ReadPublic() Esys Finish ErrorCode (0x{code:08x})\n'.encode()
            for code in range(100)
        )

        self.assertEqual(len(tpm_diagnostic(many)['tss2_codes']), 16)

    def test_failed_unit_diagnostic_keeps_complete_names_and_excludes_private_text(self) -> None:
        """Failed unit diagnostic keeps complete names and excludes private text."""
        guest = Guest.__new__(Guest)
        guest.ssh = Mock(
            return_value=SimpleNamespace(
                returncode=0,
                stdout=(
                    b'systemd-hostnamed.socket loaded failed failed Hostname Service Socket\n'
                    b'boot-complete.target loaded failed failed Boot Complete\n'
                    b'disposable-recovery-key-never-log-this\n'
                ),
                stderr=b'disposable-private-ssh-diagnostic',
            )
        )

        value = guest.service_diagnostic()

        self.assertEqual(
            value,
            {
                'query_succeeded': True,
                'failed_units': ['boot-complete.target', 'systemd-hostnamed.socket'],
            },
        )
        self.assertNotIn('disposable-', json.dumps(value))
        guest.ssh.assert_called_once_with(
            'systemctl list-units --failed --all --full --plain --no-legend --no-pager',
            success=False,
            timeout=10,
            agent=False,
        )

    def test_unavailable_ssh_diagnostic_does_not_replace_the_original_boot_failure(self) -> None:
        """Unavailable SSH diagnostic does not replace the original boot failure."""
        guest = Guest.__new__(Guest)
        guest.ssh = Mock(side_effect=subprocess.TimeoutExpired('ssh', 10))

        self.assertEqual(guest.service_diagnostic(), {'query_succeeded': False, 'failed_units': []})

    def test_failed_service_exit_status_is_read_without_elevation_or_private_output(self) -> None:
        """Failed service exit status is read without elevation or private output."""
        guest = Guest.__new__(Guest)
        guest.ssh = Mock(
            side_effect=[
                SimpleNamespace(
                    returncode=0,
                    stdout=b'systemd-tpm2-setup.service loaded failed failed TPM SRK Setup\n',
                ),
                SimpleNamespace(
                    returncode=0,
                    stdout=(
                        b'Id=systemd-tpm2-setup.service\nResult=exit-code\nExecMainCode=1\n'
                        b'ExecMainStatus=1\nStatusErrno=5\n'
                    ),
                    stderr=b'disposable-private-error',
                ),
            ]
        )

        value = guest.service_diagnostic()

        self.assertEqual(
            value['unit_status'],
            {
                'systemd-tpm2-setup.service': {
                    'Result': 'exit-code',
                    'ExecMainCode': 1,
                    'ExecMainStatus': 1,
                    'StatusErrno': 5,
                }
            },
        )
        self.assertNotIn('disposable-', json.dumps(value))
        self.assertFalse(guest.ssh.call_args.kwargs['agent'])
        self.assertNotIn('sudo', guest.ssh.call_args.args[0])

    def test_private_malformed_or_unrequested_service_properties_are_not_published(self) -> None:
        """Private malformed or unrequested service properties are not published."""
        valid = (
            b'Id=systemd-tpm2-setup.service\nResult=exit-code\nExecMainCode=1\n'
            b'ExecMainStatus=1\nStatusErrno=0\n'
        )
        for output in (
            valid.replace(b'Result=exit-code', b'Result=disposable-secret'),
            valid.replace(b'ExecMainStatus=1', b'ExecMainStatus=disposable-secret'),
            valid.replace(b'StatusErrno=0', b'StatusErrno=999999'),
            valid.replace(b'systemd-tpm2-setup.service', b'disposable-secret.service'),
            valid + b'Result=success\n',
            valid + b'StatusText=disposable-secret\n',
            b'x' * 65537,
        ):
            with self.subTest(output=output[:40]):
                guest = Guest.__new__(Guest)
                guest.ssh = Mock(
                    side_effect=[
                        SimpleNamespace(
                            returncode=0,
                            stdout=b'systemd-tpm2-setup.service loaded failed failed TPM\n',
                        ),
                        SimpleNamespace(returncode=0, stdout=output),
                    ]
                )

                value = guest.service_diagnostic()

                self.assertEqual(value['unit_status'], {})
                self.assertNotIn('disposable-', json.dumps(value))

    def test_failed_property_query_keeps_the_original_failed_unit(self) -> None:
        """Failed property query keeps the original failed unit."""
        guest = Guest.__new__(Guest)
        guest.ssh = Mock(
            side_effect=[
                SimpleNamespace(
                    returncode=0, stdout=b'systemd-tpm2-setup.service loaded failed failed TPM\n'
                ),
                subprocess.TimeoutExpired('ssh', 10),
            ]
        )

        self.assertEqual(
            guest.service_diagnostic(),
            {
                'query_succeeded': True,
                'failed_units': ['systemd-tpm2-setup.service'],
                'unit_status': {},
            },
        )

    def test_manual_boot_answers_the_recovery_only_disk_prompt(self) -> None:
        """Systemd asks only for the recovery key after the temporary slot is retired."""
        guest = Mock()
        key = secrets.token_hex(24)
        guest.state_passphrase = key
        guest.expect_any.return_value = 0
        guest.last_diagnostic = '{}'

        boot(guest, manual=True)

        prompt, _emergency = guest.expect_any.call_args.args[0]
        self.assertRegex(b'Please enter recovery key for disk var:', prompt)
        guest.serial.sendall.assert_called_once_with(key.encode() + b'\r')
        guest.ready.assert_called_once_with(root_access=True)

    def test_emergency_mode_stops_boot_before_sending_credentials_or_attempting_ssh(self) -> None:
        """Emergency mode stops boot before sending credentials or attempting SSH."""
        guest = Mock()
        guest.expect_any.return_value = 1
        guest.last_diagnostic = '{"flags":{"emergency-mode":true}}'

        with self.assertRaises(ReleaseError):
            boot(guest, manual=True)
        guest.serial.sendall.assert_not_called()
        guest.ready.assert_not_called()

    def test_consuming_a_recovery_prompt_preserves_only_safe_initrd_failure_categories(
        self,
    ) -> None:
        """Consuming a recovery prompt preserves only safe initrd failure categories."""
        guest = Guest.__new__(Guest)
        guest.console = SimpleNamespace(
            condition=threading.Condition(),
            data=(
                b'Failed to start lanrith-factory.service\nFactory installation failed closed.\n'
                b'Failed to get or create SRK: private-tpm-detail\n'
                b'disposable-recovery-key-never-log-this\nOffline recovery key: '
            ),
        )
        guest.qmp = None
        guest.qmp_events = []
        guest.observed_diagnostics = {}
        guest.diagnostic()
        guest.buffer = b'Failed to start systemd-boot-check-no-failures.service\n'

        encoded = guest.diagnostic()
        value = json.loads(encoded)

        self.assertEqual(
            value['failed_units'],
            ['lanrith-factory.service', 'systemd-boot-check-no-failures.service'],
        )
        self.assertEqual(value['literal_errors'], ['Factory installation failed closed.'])
        self.assertTrue(value['flags']['recovery-prompt'])
        self.assertEqual(value['tpm']['errors'], ['srk-get-or-create'])
        self.assertNotIn('private-tpm-detail', encoded)
        self.assertNotIn('disposable-recovery-key', encoded)

    def test_disposable_copy_survives_interleaved_status_and_only_reaches_selected_socket(
        self,
    ) -> None:
        """Disposable copy survives interleaved status and only reaches selected socket."""
        key = b'-'.join([b'bbbbbbbb'] * 8)
        guest = Guest.__new__(Guest)
        guest.serial = Mock()
        guest.console = SimpleNamespace(
            condition=threading.Condition(),
            closed=False,
            data=key + b'\r\nGuest startup status\r\nI saved the keyremaining',
        )
        guest.verify_disposable_copy(timeout=1)
        guest.serial.sendall.assert_called_once_with(b'\r')

        self.assertEqual(guest.buffer, b'remaining')
        self.assertFalse(hasattr(guest, 'recovery_key'))

    def test_serial_selection_diagnostic_keeps_only_allowlisted_command(self) -> None:
        """Serial selection diagnostic keeps only allowlisted command."""
        guest = Guest.__new__(Guest)
        guest.console = SimpleNamespace(
            condition=threading.Condition(),
            data=(
                b'Synthetic serial selection diagnostic: release update.py:command:32 errno=2 '
                b'command=bootctl\n'
                b'private-serial-input-do-not-log\n'
            ),
        )
        guest.qmp = None
        guest.qmp_events = []
        guest.observed_diagnostics = {}

        encoded = guest.diagnostic()

        self.assertIn('errno=2 command=bootctl', encoded)
        self.assertNotIn('private-serial-input', encoded)

    def test_console_drains_without_an_expect_call_and_retains_bounded_output(self) -> None:
        """Console drains without an expect call and retains bounded output."""
        receiving, sending = socket.socketpair()
        receiving.settimeout(0.05)
        sending.settimeout(3)
        console = SerialReader(receiving)
        marker = b'disposable-console-end'
        try:
            # More than a socket buffer or the retained console history. A
            # synchronous reader would block this send during an SSH operation.
            sending.sendall(b'x' * (2 * SerialReader.LIMIT) + marker)
            with console.condition:
                self.assertTrue(
                    console.condition.wait_for(lambda: console.data.endswith(marker), timeout=3)
                )
                self.assertLessEqual(len(console.data), SerialReader.LIMIT)
        finally:
            sending.close()
            console.close()

        self.assertFalse(console.thread.is_alive())
        self.assertEqual(console.data, b'')

    def test_console_eof_wakes_waiters_and_cleanup_is_idempotent(self) -> None:
        """Console eof wakes waiters and cleanup is idempotent."""
        receiving, sending = socket.socketpair()
        receiving.settimeout(0.05)
        console = SerialReader(receiving)
        try:
            sending.shutdown(socket.SHUT_WR)
            with console.condition:
                self.assertTrue(console.condition.wait_for(lambda: console.closed, timeout=3))
        finally:
            sending.close()
            console.close()
        console.close()

        self.assertFalse(console.thread.is_alive())
