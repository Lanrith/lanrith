"""Exercise the factory-only firmware change without using host EFI state."""

import hashlib
import json
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, patch

from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.factory import boot_default, installer

OLD = 'old-router_257.efi'
NEW = 'replacement_1.efi'
DISK = '/dev/vda'
USB = '/dev/vdb'
PROFILE = {'uki_name': NEW}


class BootDefaultTests(unittest.TestCase):
    """Only remove a reviewed default after verifying a durable replacement."""

    def setUp(self) -> None:
        """Provide a private EFI store and one synthetic target ESP."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.variable = self.root / 'LoaderEntryDefault-test'
        self.enterContext(patch.object(boot_default, 'DEFAULT_VARIABLE', self.variable))
        self.loader = self.root / 'LoaderInfo-test'
        self.loader.write_bytes(
            (6).to_bytes(4, 'little') + 'systemd-boot 257\0'.encode('utf-16-le')
        )
        self.enterContext(patch.object(boot_default, 'BOOTCTL', '/bin/false'))
        self.entries = self.root / 'EFI/Linux'
        self.entries.mkdir(parents=True)
        (self.entries / OLD).write_bytes(b'old')
        self.select(OLD)
        self.row = {'name': DISK, 'type': 'disk', 'maj:min': '254:0', 'disk-seq': 4}
        self.inventory = [self.row, {'name': USB, 'type': 'disk'}]
        self.enterContext(
            patch.object(
                boot_default, '_linux_entries', side_effect=lambda _plan: nullcontext(self.entries)
            )
        )
        self.run = self.enterContext(
            patch.object(boot_default, 'command', side_effect=self.command)
        )

    def select(self, entry: str) -> None:
        """Create a loader variable including EFI attributes."""
        self.variable.write_bytes((7).to_bytes(4, 'little') + (entry + '\0').encode('utf-16-le'))

    def command(self, args: list, *, esp: Path | None = None) -> str:
        """Constrain firmware commands to deletion of the single reviewed default."""
        if args[0] == 'lsblk':
            return json.dumps({'blockdevices': self.inventory})
        if args == ['sync']:
            return ''

        self.assertEqual(args, [boot_default.BOOTCTL, 'set-default', ''])
        self.assertEqual(esp, self.root)
        self.variable.unlink()
        return ''

    def install(self) -> tuple[boot_default.Reinstall, str]:
        """Replace the old deployment on the fixture after review."""
        plan = boot_default.review(USB, DISK, PROFILE)
        (self.entries / OLD).unlink()
        (self.entries / NEW).write_bytes(b'new')
        return plan, hashlib.sha256(b'new').hexdigest()

    def test_first_install_and_matching_entry_need_no_change(self) -> None:
        """An unset or matching default leaves the firmware alone."""
        self.variable.unlink()
        self.assertIsNone(boot_default.review(USB, DISK, PROFILE))
        self.select(NEW)
        self.assertIsNone(boot_default.review(USB, DISK, PROFILE))
        self.run.assert_not_called()

    def test_foreign_entry_other_disk_or_missing_file_stops_before_writing(self) -> None:
        """An unrelated preference must survive even if it resembles a deployment."""
        self.select('other.conf')
        with self.assertRaisesRegex(ReleaseError, 'Unrelated'):
            boot_default.review(USB, DISK, PROFILE)
        self.select('spare_3.efi')
        with self.assertRaisesRegex(ReleaseError, 'absent'):
            boot_default.review(USB, DISK, PROFILE)
        self.inventory.append({'name': '/dev/vdc', 'type': 'disk'})
        with self.assertRaisesRegex(ReleaseError, 'ambiguous'):
            boot_default.review(USB, DISK, PROFILE)
        self.assertEqual(boot_default.default_entry(self.variable), 'spare_3.efi')

    def test_direct_kernel_boot_cannot_offer_a_firmware_change(self) -> None:
        """Refuse before erasure if the loader would reject the firmware operation."""
        self.loader.unlink()

        with self.assertRaisesRegex(ReleaseError, 'through systemd-boot'):
            boot_default.review(USB, DISK, PROFILE)

        self.run.assert_not_called()

    def test_cancel_preserves_default(self) -> None:
        """The erase decision does not implicitly authorize a firmware reset."""
        ui = Mock()
        ui.dialog.return_value = None
        with self.assertRaisesRegex(ReleaseError, 'cancelled'):
            installer.review_default(ui, USB, self.row | {'diskseq': '4'}, PROFILE)

        self.assertIn('--defaultno', ui.dialog.call_args.args)
        self.assertEqual(boot_default.default_entry(self.variable), OLD)

    def test_interrupted_write_and_changed_disk_keep_default(self) -> None:
        """A mismatched UKI or a different disk generation cannot change firmware."""
        plan, digest = self.install()

        with self.assertRaisesRegex(ReleaseError, 'differs'):
            boot_default.reconcile(plan, '0' * 64)
        self.row['disk-seq'] += 1
        with self.assertRaisesRegex(ReleaseError, 'disk changed'):
            boot_default.reconcile(plan, digest)
        self.assertEqual(boot_default.default_entry(self.variable), OLD)

    def test_changed_or_pending_boot_prevents_reset(self) -> None:
        """Do not overwrite an intervening choice, trial or one-shot."""
        plan, digest = self.install()
        self.select('newer_10.efi')
        with self.assertRaisesRegex(ReleaseError, 'preference changed'):
            boot_default.reconcile(plan, digest)
        self.assertEqual(boot_default.default_entry(self.variable), 'newer_10.efi')
        self.select(OLD)
        for variable in ['LoaderEntryOneShot', 'LoaderBootCountPath']:
            pending = self.root / (variable + '-test')
            pending.touch()
            with self.assertRaisesRegex(ReleaseError, 'pending'):
                boot_default.reconcile(plan, digest)
            pending.unlink()
        self.assertEqual(boot_default.default_entry(self.variable), OLD)

    def test_firmware_readback_required_and_acceptance_left_to_first_boot(self) -> None:
        """An ineffective firmware write cannot report success."""
        plan, digest = self.install()
        self.run.side_effect = lambda args, **_kw: (
            self.command(args) if args[0] != boot_default.BOOTCTL else ''
        )
        with self.assertRaisesRegex(ReleaseError, 'retained'):
            boot_default.reconcile(plan, digest)
        self.assertEqual(boot_default.default_entry(self.variable), OLD)

        self.run.side_effect = self.command
        boot_default.reconcile(plan, digest)

        self.assertFalse(self.variable.exists())
        self.assertEqual(list(self.entries.iterdir()), [self.entries / NEW])
