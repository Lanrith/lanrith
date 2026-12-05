"""Unit tests for the gated offline target claim boundary."""

import os
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, patch

from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.recovery import recovery_restore_target as target


class TargetClaimTests(unittest.TestCase):
    """Verify exclusive target claims and the gate before opening a restore device."""

    def setUp(self) -> None:
        """Prepare target partitions and capture the device operations used to claim them."""
        self.binding = {
            'schema': 1,
            'target_disk_by_id': '/dev/disk/by-id/target',
            'backup_disk_by_id': '/dev/disk/by-id/backup',
            'state_partuuid': '12345678-1234-1234-1234-123456789abc',
            'state_uuid': '22345678-1234-1234-1234-123456789abc',
            'backup_partuuid': '32345678-1234-1234-1234-123456789abc',
        }
        self.rows = [{'device': '/dev/vdb1', 'disk': '/dev/vdb', 'mounted': False, 'size': 4096}]
        self.snapshot = ({'sector': 512}, self.rows)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

        def mock(obj: object, name: str, **kwargs: object) -> Mock:
            return self.stack.enter_context(patch.object(obj, name, **kwargs))

        mock(target.recovery_authority, 'permits', return_value=False)
        mock(target.os, 'geteuid', return_value=0)
        mock(target.Path, 'is_file', return_value=True)
        mock(target.boot_device, 'secure_boot')
        mock(target.boot_device, 'verified_root', return_value=('/dev/vda', None))
        mock(
            target.recovery_inputs,
            'canonical_disk',
            side_effect=lambda p: '/dev/vdb' if p.endswith('target') else '/dev/vdc',
        )
        self.snapshot_mock = mock(
            target.recovery_inputs, 'disk_snapshot', return_value=self.snapshot
        )
        mock(target.recovery_inputs, 'partition', return_value='/dev/vdb1')
        mock(target.update, 'command', side_effect=lambda c: '0' if c[-1] == '/dev/vdb1' else '1')
        self.open = mock(target.os, 'open', return_value=42)
        self.close = mock(target.os, 'close')
        mock(target.os, 'fstat', return_value=SimpleNamespace(st_mode=0o060000, st_rdev=17))
        mock(target.os, 'stat', return_value=SimpleNamespace(st_rdev=17))
        mock(target.recovery_restore_transaction, 'target_size', return_value=4096)

    def test_gate_is_closed_without_opening_target(self) -> None:
        """Gate is closed without opening target."""
        with (
            self.assertRaises(ReleaseError),
            target.claim(self.binding, expected_size=4096),
        ):
            pass
        self.open.assert_not_called()

    def test_claim_requires_exclusive_open_and_revalidates(self) -> None:
        """Claim requires exclusive open and revalidates."""
        with (
            patch.object(target, 'TARGET_CLAIM_QUALIFIED', new=True),
            target.claim(self.binding, expected_size=4096) as (fd, check),
        ):
            self.assertEqual(fd, 42)
            check()
        flags = self.open.call_args.args[1]

        self.assertEqual(
            flags & (os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC),
            os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
        self.close.assert_called_once_with(42)

        self.assertGreaterEqual(self.snapshot_mock.call_count, 3)

    def test_target_topology_change_rejects_and_closes(self) -> None:
        """Target topology change rejects and closes."""
        with (
            patch.object(target, 'TARGET_CLAIM_QUALIFIED', new=True),
            self.assertRaises(ReleaseError),
            target.claim(self.binding, expected_size=4096) as (_, check),
        ):
            self.snapshot_mock.return_value = ({'sector': 4096}, self.rows)
            check()
        self.close.assert_called_once_with(42)

    def test_busy_target_is_rejected_before_open(self) -> None:
        """Busy target is rejected before open."""
        self.rows[0]['mounted'] = True

        with (
            patch.object(target, 'TARGET_CLAIM_QUALIFIED', new=True),
            self.assertRaises(ReleaseError),
            target.claim(self.binding, expected_size=4096),
        ):
            pass
        self.open.assert_not_called()

    def test_backup_disk_alias_is_rejected_before_open(self) -> None:
        """Backup disk alias is rejected before open."""
        with (
            patch.object(target, 'TARGET_CLAIM_QUALIFIED', new=True),
            patch.object(target.recovery_inputs, 'canonical_disk', return_value='/dev/vdb'),
            self.assertRaises(ReleaseError),
            target.claim(self.binding, expected_size=4096),
        ):
            pass
        self.open.assert_not_called()

    def test_changed_block_device_identity_is_rejected_and_closed(self) -> None:
        """Changed block device identity is rejected and closed."""
        with (
            patch.object(target, 'TARGET_CLAIM_QUALIFIED', new=True),
            patch.object(target.os, 'stat', return_value=SimpleNamespace(st_rdev=18)),
            self.assertRaises(ReleaseError),
            target.claim(self.binding, expected_size=4096),
        ):
            pass
        self.close.assert_called_once_with(42)


if __name__ == '__main__':
    unittest.main()
