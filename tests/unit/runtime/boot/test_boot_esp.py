"""EFI discovery must follow the running root's disk, not a fixed mount path."""

import json
import os
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple
from unittest.mock import patch

from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.update import update


class _EspFixture(NamedTuple):
    """Mount records, partition geometry and remount behavior of the synthetic ESP."""

    parent: str = '/dev/vda'
    kind: str = 'vfat'
    mounted: bool = True
    multiple: bool = False
    nested: bool = False
    options: str = 'ro,nodev,nosuid,noexec'
    parttype: str = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
    duplicate_partition: bool = False
    restore: bool = False
    after: str | None = None
    remounts: list | None = None
    other_esp: bool = False


_ESP_FIXTURE_DEFAULTS = _EspFixture()


class BootESPTests(unittest.TestCase):
    """Resolve the boot ESP and validate its mount and partition identity."""

    def observe(self, esp: Path, *, fixture: _EspFixture = _ESP_FIXTURE_DEFAULTS) -> Path:
        """Observe the selected ESP using the fixture mount and partition inventory."""
        actual_stat = Path.stat

        def root_owned(path: Path, **options: bool) -> os.stat_result:
            info = list(actual_stat(path, **options))
            info[4] = 0
            return os.stat_result(info)

        def command(arguments: Sequence[str | Path], **_: object) -> str:
            if arguments[0] == 'bootctl':
                return str(esp) + '\n'
            if arguments[0] == 'mount':
                self.assertEqual(
                    arguments,
                    ['mount', '--options', 'remount,ro,nodev,nosuid,noexec', '--', str(esp)],
                )
                fixture.remounts.append(str(esp))
                return ''
            if arguments[0] == 'findmnt':
                self.assertIn('--target', arguments)
                self.assertIn('--uniq', arguments)
                self.assertIn(str(esp / 'EFI'), arguments)
                rows = [
                    {
                        'source': '/dev/vda1',
                        'fstype': fixture.kind,
                        'target': str(esp / 'EFI' if fixture.nested else esp),
                        'options': fixture.after if fixture.remounts else fixture.options,
                    }
                ]
                return json.dumps({'filesystems': rows * 2 if fixture.multiple else rows})
            msg = 'Unexpected diagnostic command.'
            raise AssertionError(msg)

        partitions = [{'device': '/dev/vda1', 'disk': fixture.parent, 'type': fixture.parttype}] * (
            2 if fixture.duplicate_partition else 1
        )
        if fixture.other_esp:
            partitions.append({**partitions[0], 'device': '/dev/vda9'})
        with (
            patch.object(Path, 'stat', autospec=True, side_effect=root_owned),
            patch.object(Path, 'is_mount', return_value=fixture.mounted),
            patch.object(update, 'root_disk', return_value=('/dev/vda', {2, 3})),
            patch.object(update, 'command', side_effect=command),
            patch.object(update, 'geometry', return_value=partitions),
        ):
            return (
                update.restore_esp({'esp': 'auto'})
                if fixture.restore
                else update.boot_esp({'esp': 'auto'}, disk='/dev/vda')
            )

    def test_automatic_esp_detection_supports_both_standard_mount_names(self) -> None:
        """Automatic ESP detection supports both standard mount names."""
        with tempfile.TemporaryDirectory() as temporary:
            for name in ('boot', 'efi'):
                esp = Path(temporary) / name
                (esp / 'EFI').mkdir(parents=True)

                self.assertEqual(self.observe(esp), esp)

    def test_foreign_unmounted_nonfat_and_ambiguous_filesystems_are_rejected(self) -> None:
        """Foreign unmounted nonfat and ambiguous filesystems are rejected."""
        with tempfile.TemporaryDirectory() as temporary:
            esp = Path(temporary) / 'boot'
            (esp / 'EFI').mkdir(parents=True)
            for change in (
                {'parent': '/dev/vdb'},
                {'kind': 'ext4'},
                {'mounted': False},
                {'multiple': True},
                {'nested': True},
                {'options': 'rw,nodev,nosuid,noexec'},
                {'options': 'ro,nodev,nosuid'},
                {'parttype': 'other'},
                {'duplicate_partition': True},
            ):
                with self.subTest(change=change), self.assertRaises(ReleaseError):
                    self.observe(esp, fixture=_EspFixture(**change))

    def test_post_stop_requires_exact_geometry_and_verified_flag_readback(self) -> None:
        """Post stop requires exact geometry and verified flag readback."""
        with tempfile.TemporaryDirectory() as temporary:
            esp = Path(temporary) / 'boot'
            (esp / 'EFI').mkdir(parents=True)
            for change, writes, succeeds in (
                ({'options': 'ro,nodev,nosuid,noexec'}, 0, True),
                ({'after': 'ro,nodev,nosuid,noexec'}, 1, True),
                ({'after': 'rw,nodev,nosuid,noexec'}, 1, False),
                ({'after': 'ro,nodev,nosuid'}, 1, False),
                ({'parent': '/dev/vdb'}, 0, False),
                ({'duplicate_partition': True}, 0, False),
                ({'multiple': True}, 0, False),
                ({'parttype': 'other'}, 0, False),
                ({'other_esp': True}, 0, False),
            ):
                with self.subTest(change=change):
                    remounts = []
                    args = {
                        'options': 'rw,nodev,nosuid,noexec',
                        'restore': True,
                        'remounts': remounts,
                        **change,
                    }
                    if succeeds:
                        self.assertEqual(self.observe(esp, fixture=_EspFixture(**args)), esp)
                    else:
                        with self.assertRaises(ReleaseError):
                            self.observe(esp, fixture=_EspFixture(**args))
                    self.assertEqual(remounts, [str(esp)] * writes)

    def test_writable_window_is_bounded_and_always_restores_read_only_mount(self) -> None:
        """Writable window is bounded and always restores read-only mount."""
        with tempfile.TemporaryDirectory() as temporary:
            esp = Path(temporary)
            commands = []
            fail_close = False

            def command(arguments: Sequence[str | Path], **_: object) -> str:
                commands.append(arguments)
                if fail_close and arguments[2].startswith('remount,ro'):
                    msg = 'synthetic close failure'
                    raise ReleaseError(msg)
                return ''

            with (
                patch.object(Path, 'is_mount', return_value=True),
                patch.object(update, 'command', side_effect=command),
                patch.object(update.os, 'fsync') as fsync,
            ):
                with (
                    self.assertRaisesRegex(RuntimeError, 'body failure'),
                    update.writable_esp({}, esp=esp),
                ):
                    msg = 'body failure'
                    raise RuntimeError(msg)
                self.assertEqual(
                    commands[0][0:3], ['mount', '--options', 'remount,rw,nodev,nosuid,noexec']
                )
                self.assertEqual(
                    commands[1][0:3], ['mount', '--options', 'remount,ro,nodev,nosuid,noexec']
                )
                fsync.assert_not_called()
            commands.clear()
            fail_close = True
            with (
                patch.object(Path, 'is_mount', return_value=True),
                patch.object(update, 'command', side_effect=command),
                patch.object(update.os, 'fsync'),
                self.assertRaisesRegex(ReleaseError, 'synthetic close failure'),
                update.writable_esp({}, esp=esp),
            ):
                pass
            commands.clear()
            fail_close = False
            with (
                patch.object(Path, 'is_mount', return_value=True),
                patch.object(update, 'command', side_effect=command),
                patch.object(update.os, 'fsync') as fsync,
            ):
                with update.writable_esp({}, esp=esp):
                    pass

                self.assertEqual(len(commands), 2)
                fsync.assert_called_once()
