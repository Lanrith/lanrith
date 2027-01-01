"""Exercise the boundary between the independent lease producer and owner sampler."""

import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.runtime.policy import facts, leases

SCOPE = {'subnets': {'1': 'devices'}}
SAMPLE = {'sampled': 10000, 'addresses': [{'observed': {'observed_ms': 10000}}]}


def publish(path: Path, value: dict) -> None:
    """Replace the complete snapshot in one filesystem transaction."""
    stage = path.with_name('stage')
    stage.write_text(json.dumps(value))
    stage.chmod(0o640)
    stage.replace(path)


class SnapshotTests(unittest.TestCase):
    """Only stable, authentic observations may survive the handoff."""

    def setUp(self) -> None:
        """Give each case a separate directory with no ambient owner files."""
        directory = self.enterContext(TemporaryDirectory())
        self.path = Path(directory) / 'current'
        self.enterContext(patch.object(leases, 'DIRECTORY', self.path.parent))
        account = SimpleNamespace(pw_uid=os.getuid())
        self.enterContext(patch.object(facts.pwd, 'getpwnam', return_value=account))

    def test_reopen(self) -> None:
        """Replace just after open or after read and require the fresh observation."""
        original = os.fstat
        for at in (1, 2):
            publish(self.path, {'sampled': 9900, 'addresses': []})
            calls = 0

            def replace(fd: int, step: int = at) -> os.stat_result:
                nonlocal calls
                calls += 1
                if calls == step:
                    publish(self.path, SAMPLE)
                return original(fd)

            with self.subTest(step=at), patch.object(os, 'fstat', side_effect=replace):
                observed = facts.read_snapshot(self.path, os.getuid())

            self.assertEqual(observed, SAMPLE)
            self.assertEqual(calls, at + 2)

    def test_replacement_bound(self) -> None:
        """A continuously changing source cannot keep the owner sampler busy."""
        publish(self.path, SAMPLE)
        original = os.fstat

        def replace(fd: int) -> os.stat_result:
            publish(self.path, SAMPLE)
            return original(fd)

        with (
            patch.object(os, 'fstat', side_effect=replace) as status,
            self.assertRaises(ValueError),
        ):
            facts.read_snapshot(self.path, os.getuid())

        self.assertEqual(status.call_count, facts.SNAPSHOT_ATTEMPTS)

    def test_withdrawal(self) -> None:
        """Never reuse a superseded positive when the replacement is a withdrawal."""
        publish(self.path, SAMPLE)
        original = os.fstat
        calls = 0
        after_read = 2

        def replace(fd: int) -> os.stat_result:
            nonlocal calls
            calls += 1
            if calls == after_read:
                publish(self.path, {'sampled': 10001, 'addresses': []})
            return original(fd)

        with (
            patch.object(os, 'fstat', side_effect=replace),
            patch.object(facts.time, 'time_ns', return_value=10_002_000_000),
        ):
            self.assertEqual(facts.dhcp(SCOPE), [])
        self.assertEqual(calls, 4)

    def test_provenance(self) -> None:
        """Only accept a regular file with the selected owner and one link."""
        publish(self.path, SAMPLE)
        with self.assertRaises(ValueError):
            facts.read_snapshot(self.path, os.getuid() + 1)

        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            facts.read_snapshot(self.path, os.getuid())

        self.path.chmod(0o640)
        self.path.with_name('alias').hardlink_to(self.path)
        with self.assertRaises(ValueError):
            facts.read_snapshot(self.path, os.getuid())

        link = self.path.with_name('link')
        link.symlink_to(self.path)
        with self.assertRaises(OSError):
            facts.read_snapshot(link, os.getuid())

    def test_malformed(self) -> None:
        """A corrupt producer must not supply ownership or interrupt the other sources."""
        for invalid in ({'sampled': 10000.0}, {'addresses': {}}, {'addresses': None}):
            publish(self.path, SAMPLE | invalid)
            with (
                self.subTest(change=invalid),
                patch.object(facts.time, 'time_ns', return_value=10_000_000_000),
            ):
                self.assertEqual(facts.dhcp(SCOPE), [])

    def test_age_at_completion(self) -> None:
        """The read may span a tick or the age ceiling. Never move the source time."""
        publish(self.path, SAMPLE)
        original = facts.read_snapshot
        with patch.object(facts.time, 'time_ns') as now:
            for end, valid in ((9999, False), (10000, True), (11000, True), (11001, False)):
                now.return_value = 9_999_000_000

                def complete(path: Path, uid: int, finish: int = end) -> dict:
                    data = original(path, uid)
                    now.return_value = finish * 1_000_000
                    return data

                with (
                    self.subTest(end=end),
                    patch.object(facts, 'read_snapshot', side_effect=complete),
                ):
                    leases_read = facts.dhcp(SCOPE)

                    self.assertEqual(leases_read, SAMPLE['addresses'] if valid else [])
