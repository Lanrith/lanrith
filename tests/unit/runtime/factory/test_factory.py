"""Destructive target eligibility fails closed for unsafe disk conditions."""

import copy
import json
import tempfile
import unittest
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.factory import installer
from lanrith.runtime.factory.installer import eligible
from tests.support.legacy import factory


@contextmanager
def target_fixture(answers: Iterable[str] | None = None) -> Iterator[tuple]:
    """Simulate target discovery and console answers for a stable fixture disk identity."""
    identity = '/dev/disk/by-id/virtio-synthetic-disk'
    disk = {
        'name': '/dev/synthetic-disk',
        'type': 'disk',
        'ro': False,
        'log-sec': 512,
        'size': 128 * 1024**3,
        'mountpoints': [None],
        'tran': None,
    }
    link = MagicMock(spec=Path)
    link.__str__.return_value = identity
    link.name = 'virtio-synthetic-disk'
    link.is_symlink.return_value = True
    link.resolve.return_value = Path(disk['name'])
    directory = Mock()
    directory.glob.return_value = [link]

    def path(value: str) -> Path:
        if value == identity:
            return link
        return directory if value == '/dev/disk/by-id' else Path(value)

    installed = {'storage': {'esp_mib': 1024, 'root_mib': 4096, 'state_mib': 65536}}
    console = Mock()
    console.input.side_effect = answers
    with (
        patch.object(installer, 'Path', side_effect=path),
        patch.object(
            installer, 'command', return_value=json.dumps({'blockdevices': [disk]})
        ) as command,
    ):
        yield installed, identity, console, command, link, disk


class FactorySelectionTests(unittest.TestCase):
    """Check target selection and explicit confirmation during factory installation."""

    def test_confirmation_retries_require_the_exact_phrase_and_selected_identity(self) -> None:
        """Confirmation retries require the exact phrase and selected identity."""
        for wrong in (
            '',
            'ERASE-AND-INSTALL',
            'erase-and-install /dev/disk/by-id/virtio-synthetic-disk',
            'ERASE-AND-INSTALL /dev/disk/by-id/a-different-disk',
        ):
            with (
                self.subTest(wrong=wrong),
                target_fixture() as (installed, identity, console, command, _, _),
            ):
                console.input.side_effect = [identity, wrong, 'ERASE-AND-INSTALL ' + identity]

                self.assertEqual(
                    installer.target(installed, '/dev/boot-disk', console), '/dev/synthetic-disk'
                )
                self.assertEqual(console.input.call_count, 3)
                self.assertEqual(command.call_count, 2)
                self.assertTrue(all(call.args[0][0] == 'lsblk' for call in command.call_args_list))
                self.assertTrue(
                    any(
                        'Confirmation did not match' in call.args[0]
                        for call in console.write.call_args_list
                    )
                )

    def test_confirmation_attempts_are_bounded_and_cancel_never_returns_a_disk(self) -> None:
        """Confirmation attempts are bounded and cancel never returns a disk."""
        for answers in (['', 'wrong', 'ERASE-AND-INSTALL'], ['CANCEL']):
            with (
                self.subTest(answers=answers),
                target_fixture() as (installed, identity, console, command, _, _),
            ):
                console.input.side_effect = [identity, *answers]

                with self.assertRaises(ReleaseError):
                    installer.target(installed, '/dev/boot-disk', console)
                self.assertEqual(command.call_count, 1)
                self.assertEqual(console.input.call_count, len(answers) + 1)

    def test_correct_confirmation_still_rechecks_identity_and_disk_eligibility(self) -> None:
        """Recheck disk identity and eligibility even after the operator confirms the target."""
        for change in ('identity', 'mounted'):
            with (
                self.subTest(change=change),
                target_fixture() as (installed, identity, console, command, link, disk),
            ):
                console.input.side_effect = [identity, 'wrong', 'ERASE-AND-INSTALL ' + identity]
                if change == 'identity':
                    link.resolve.side_effect = [Path(disk['name']), Path('/dev/changed-disk')]
                else:
                    command.side_effect = [
                        json.dumps({'blockdevices': [disk]}),
                        json.dumps({'blockdevices': [{**disk, 'mountpoints': ['/in-use']}]}),
                    ]
                message = 'identity changed' if change == 'identity' else 'became ineligible'

                with self.assertRaisesRegex(ReleaseError, message):
                    installer.target(installed, '/dev/boot-disk', console)
                self.assertEqual(console.input.call_count, 3)
                self.assertTrue(all(call.args[0][0] == 'lsblk' for call in command.call_args_list))

    def test_candidates_and_recheck_obey_installed_pin_and_transport(self) -> None:
        """Apply the installed pin and transport constraints during discovery and recheck."""
        for transport, pin, changed, admitted in (
            ('sata', None, None, True),
            ('usb', None, None, False),
            ('usb', 'match', None, True),
            ('sata', 'wrong', None, False),
            ('sata', None, 'usb', False),
        ):
            with (
                self.subTest(transport=transport, pin=pin, changed=changed),
                target_fixture() as fixture,
            ):
                installed, identity, console, command, _, disk = fixture
                if pin:
                    installed['storage']['target'] = (
                        identity if pin == 'match' else '/dev/disk/by-id/other'
                    )
                initial = {**disk, 'tran': transport}
                recheck = {**initial, 'tran': changed or transport}
                command.side_effect = [
                    json.dumps({'blockdevices': [row]}) for row in (initial, recheck)
                ]
                console.input.side_effect = ([] if pin else [identity]) + [
                    'ERASE-AND-INSTALL ' + identity
                ]
                if admitted:
                    self.assertEqual(
                        installer.target(installed, '/dev/boot', console), disk['name']
                    )
                    self.assertTrue(installer.profile_allows(installed, recheck))
                else:
                    with self.assertRaises(ReleaseError):
                        installer.target(installed, '/dev/boot', console)
                    if not changed:
                        console.input.assert_not_called()
                self.assertTrue(
                    all(
                        'TRAN' in call.args[0][call.args[0].index('--output') + 1]
                        for call in command.call_args_list
                    )
                )

    def test_unbound_or_different_tpm_policy_is_rejected_even_with_a_valid_token(self) -> None:
        """Unbound or different TPM policy is rejected even with a valid token."""
        valid = {'type': 'systemd-tpm2', 'tpm2-pcrs': [7]}

        self.assertEqual(
            factory.enrollment_tokens({'tokens': {'0': valid}}, tpm_required=True), ['systemd-tpm2']
        )
        self.assertEqual(factory.enrollment_tokens({'tokens': {}}, tpm_required=False), [])
        for tokens in (
            {},
            [],
            {'0': None},
            {'0': {'type': 'systemd-recovery'}},
            *(
                {'0': valid, '1': {**valid, 'tpm2-pcrs': pcrs}}
                for pcrs in (None, [], [0], [7, 11], ['7'])
            ),
        ):
            with self.subTest(tokens=tokens), self.assertRaises(ReleaseError):
                factory.enrollment_tokens({'tokens': tokens}, tpm_required=True)

    def test_boot_disk_readonly_mount_holders_and_sector_constraints(self) -> None:
        """Enforce boot disk, read-only, mounted device, holder and sector restrictions."""
        disk = {
            'name': '/dev/synthetic-disk',
            'type': 'disk',
            'ro': False,
            'log-sec': 512,
            'size': 128 * 1024**3,
            'mountpoints': [None],
            'children': [{'name': '/dev/synthetic-part', 'type': 'part', 'mountpoints': [None]}],
        }

        self.assertTrue(eligible(disk, '/dev/boot-disk', 80 * 1024**3))
        self.assertFalse(eligible(disk, '/dev/synthetic-disk', 80 * 1024**3))
        for change in (
            {'ro': True},
            {'ro': 0},
            {'log-sec': 4096},
            {'size': 8 * 1024**3},
            {'type': 'loop'},
            {'mountpoints': ['/mnt/in-use']},
            {'children': [{'name': '/dev/synthetic-part', 'type': 'crypt', 'mountpoints': [None]}]},
            {
                'children': [
                    {'name': '/dev/synthetic-part', 'type': 'part', 'mountpoints': ['/var']}
                ]
            },
        ):
            value = copy.deepcopy(disk)
            value.update(change)
            with self.subTest(change=change):
                self.assertFalse(eligible(value, '/dev/boot-disk', 80 * 1024**3))

    def test_provisioning_checks_offline_copy_before_retiring_bootstrap_password(self) -> None:
        """Exercise the private keyfile and refuse retirement on failed confirmation."""
        installed = {
            'boot': {},
            'machine_id': 'a' * 32,
            'state_partuuid': 'state-uuid',
            'state_directory': '/var/lib/lanrith',
        }
        row = {
            'type': installer.VAR_GUID,
            'device': '/dev/synthetic8',
            'label': 'var',
            'uuid': 'state-uuid',
        }
        commands = []
        for accepted in (False, True):
            commands.clear()

            def execute(arguments: list[str], **kwargs: object) -> str:
                commands.append(arguments)
                if arguments[0] == 'systemd-repart':
                    keyfile = Path(
                        next(
                            arg.split('=', 1)[1]
                            for arg in arguments
                            if arg.startswith('--key-file=')
                        )
                    )
                    self.assertEqual(keyfile.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(arguments[-1], '/dev/synthetic')
                if '--recovery-key' in arguments:
                    self.assertTrue(kwargs['terminal'])
                return json.dumps(
                    {'tokens': {'1': {'type': 'systemd-recovery', 'keyslots': ['2']}}}
                )

            with (
                self.subTest(accepted=accepted),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(
                    installer.tempfile, 'TemporaryDirectory', return_value=nullcontext(temporary)
                ),
                patch.object(installer, 'SYSROOT', Path(temporary)),
                patch.object(installer, 'require_physical_input'),
                patch.object(installer, 'command', side_effect=execute),
                patch.object(installer, 'geometry', return_value=[row]),
                patch.object(installer.getpass, 'getpass', return_value='recorded copy'),
                patch.object(installer, 'matches', return_value=accepted) as confirm,
            ):
                if accepted:
                    installer.provision_state(installed, '/dev/synthetic')
                else:
                    with self.assertRaisesRegex(ReleaseError, 'offline recovery copy'):
                        installer.provision_state(installed, '/dev/synthetic')
                self.assertEqual(
                    (Path(temporary) / 'var/lib/lanrith/provisioned-v3').is_file(), accepted
                )
                confirm.assert_called_once_with('/dev/synthetic8', '2', bytearray(b'recorded copy'))
            self.assertEqual(any('--wipe-slot=password' in cmd for cmd in commands), accepted)
