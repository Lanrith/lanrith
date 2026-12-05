"""Check pre-write decisions in the guided factory installer."""

import gzip
import hashlib
import json
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

from lanrith.contracts.release import release
from lanrith.runtime.factory import installer, wizard


class GuidedInstallTests(unittest.TestCase):
    """Exercise offline checks without opening a target block device."""

    def test_network_check_reports_missing_and_overlapping_selectors(self) -> None:
        """MAC, udev path and driver selectors must each identify a different NIC."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            nic = root / 'eth0'
            (nic / 'device').mkdir(parents=True)
            driver = root / 'driver/virtio_net'
            driver.mkdir(parents=True)
            (nic / 'device/driver').symlink_to(driver)
            (nic / 'address').write_text('02:00:00:00:01:01\n')
            sysfs = root / 'net'
            sysfs.mkdir()
            (sysfs / 'eth0').symlink_to(nic)
            roles = [
                {'name': 'wan', 'match': {'mac': '02:00:00:00:01:01'}},
                {'name': 'lan', 'match': {'driver': 'virtio*'}},
                {'name': 'other', 'match': {'path': 'usb-*'}},
            ]
            with patch.object(wizard, 'command', return_value='ID_PATH=pci-0\n'):
                issues = wizard.network_checks(roles, sysfs)
                single = wizard.network_checks(roles[:1], sysfs)

        self.assertEqual(single, [])
        self.assertEqual(len(issues), 5)
        self.assertIn('none', issues[2])
        self.assertIn('eth0', issues[-1])

    def test_corrupt_image_stops_before_target_selection(self) -> None:
        """Reject the source while all target operations are still unreachable."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            disk = b'original disk'
            (root / 'disk').write_bytes(gzip.compress(b'x' * len(disk)))
            profile = {
                'installed': {},
                'interfaces': [],
                'disk': {'size': len(disk), 'sha256': hashlib.sha256(disk).hexdigest()},
            }
            ui = Mock()
            ui.progress.return_value = nullcontext(lambda _percent: None)

            with self.assertRaisesRegex(release.ReleaseError, 'failed verification'):
                installer.check_install_profile(profile, root, None, ui, root)

            ui.dialog.assert_not_called()

    def test_disk_appearing_under_the_same_name_requires_fresh_review(self) -> None:
        """A hotplugged replacement cannot inherit the consent for its predecessor."""
        name = '/dev/disk/by-id/synthetic'
        row = {'name': '/dev/vda', 'size': 64 * 1024**3, 'diskseq': '3'}
        ui = Mock()
        ui.dialog.side_effect = [name, None, name, '']
        with (
            patch.object(
                installer,
                'disk_choices',
                side_effect=[{name: row}, {name: row}, {name: row | {'diskseq': '4'}}],
            ),
            self.assertRaisesRegex(release.ReleaseError, 'disk changed'),
        ):
            installer.choose_disk(ui, {}, '/dev/vdb', 100)

        review = ui.dialog.call_args_list[-1].args
        self.assertIn('--defaultno', review)
        self.assertIn('Back', review)

    def test_unprotected_profile_needs_no_release_password(self) -> None:
        """A plain installer skips the unlock screen."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            data = {'interfaces': []}
            (root / 'profile').write_bytes(gzip.compress(json.dumps(data).encode()))
            ui = Mock()
            self.assertEqual(installer.unlock_profile(ui, root, protected=False), (data, None))
            ui.password.assert_not_called()

    def test_boot_passphrase_back_and_generated_default(self) -> None:
        """Back edits the first entry and preserves the saved choice on cancellation."""
        old = b'existing long boot passphrase'
        new = 'replacement long boot passphrase'
        ui = Mock()
        ui.dialog.side_effect = ['initial long boot passphrase', None, new, new]

        self.assertEqual(installer.state_password(ui, old), new.encode())
        self.assertTrue(all('Back' in item.args for item in ui.dialog.call_args_list))
        ui.dialog.side_effect = [None, '']
        self.assertEqual(installer.state_password(ui, old), old)
        self.assertIsNone(installer.state_password(ui, old))

    def test_generated_key_can_be_used_without_opening_the_passphrase_editor(self) -> None:
        """Confirming a disk on a TPM-less system defaults to the generated credential."""
        disk = '/dev/disk/by-id/test'
        row = {'name': '/dev/vda', 'size': 40 * 1024**3}
        ui = Mock()
        ui.dialog.side_effect = [disk, '']

        with patch.object(installer, 'disk_choices', return_value={disk: row}):
            result = installer.choose_disk(ui, {'boot': {'tpm': 'disabled'}}, '/dev/sda', 100)

        self.assertEqual(result, (disk, row, None))
        self.assertIn('Boot passphrase', ui.dialog.call_args_list[0].args)
        ui.password.assert_not_called()

    def test_only_confirmation_dismisses_private_recovery_key(self) -> None:
        """The key goes through an anonymous file and stays available after Escape."""
        key = '-'.join(['cccccccc'] * 8)
        ui = wizard.Wizard({})
        answers = iter([None, ''])

        def confirm(*args: str, pass_fds: tuple[int, ...]) -> str | None:
            self.assertNotIn(key, ' '.join(args))
            self.assertIn('I saved the key', args)
            text = Path(f'/proc/self/fd/{pass_fds[0]}').read_text()
            self.assertIn(key, text)
            self.assertIn('every boot', text)
            return next(answers)

        with patch.object(ui, 'dialog', side_effect=confirm) as dialog:
            ui.recovery_key(key, boot_key=True)

        self.assertEqual(dialog.call_count, 2)
