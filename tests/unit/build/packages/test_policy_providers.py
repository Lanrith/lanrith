"""Require complete local provider receipts for the selected policy binaries."""

import tempfile
import unittest
from pathlib import Path

from lanrith.contracts.release.release import ReleaseError, canonical
from scripts.qualify import policy_providers as check

COMMANDS = {'router-policy-reader': 'a' * 64}
INPUTS = {'base_sha256': 'b' * 64, 'commands': COMMANDS}


class ProviderEvidenceTests(unittest.TestCase):
    """Exercise the local provider review independently of the provider itself."""

    def setUp(self) -> None:
        """Create a private file for the synthetic console."""
        self.log = Path(self.enterContext(tempfile.TemporaryDirectory())) / 'console'

    def write(self, records: list[dict]) -> None:
        """Use the runner's newline-delimited JSON protocol."""
        self.log.write_bytes(b'\n'.join(canonical(row) for row in records))

    def test_standalone_reader(self) -> None:
        """Require the expected reader digest and an explicit functional pass."""
        result = {'result': 'pass', 'provider': 'openldap', 'production_approved': False}
        self.write([{'reader_sha256': 'a' * 64}, result])
        self.assertEqual(check.receipt(self.log, 'openldap', INPUTS)['routed_observations'], 0)

        for rows in [
            [result],
            [{'reader_sha256': 'c' * 64}, result],
            [{'reader_sha256': 'a' * 64}],
        ]:
            self.write(rows)
            with self.assertRaises(ReleaseError):
                check.receipt(self.log, 'openldap', INPUTS)

    def test_routed_provider(self) -> None:
        """Missing edits, uncorrelated inspection or absent controls prevent success."""
        records = [{'binaries': COMMANDS, 'base': INPUTS['base_sha256']}]
        for name in check.STEPS:
            records.append(
                {'test': 'T03', 'step': name, 'read_ms': 5, 'completed_ms': 6, 'inspected_ms': 7}
            )
            records.append(
                {
                    'test': 'T05',
                    'step': name,
                    'read_complete_ms': 6,
                    'inspected_ms': 7,
                    'samples': 10,
                    'independent_checks': 1,
                }
            )
        records.append({'result': 'pass', 'provider': 'samba_ad', 'production_approved': False})
        self.write(records)
        result = check.receipt(self.log, 'samba_ad', INPUTS)
        self.assertEqual(result['routed_observations'], len(check.STEPS))

        for index, change in [
            (0, {'base': 'c' * 64}),
            (1, {'step': 'wrong'}),
            (2, {'inspected_ms': 8}),
            (2, {'independent_checks': 0}),
            (-1, {'result': 'skipped'}),
        ]:
            invalid = records.copy()
            invalid[index] = invalid[index] | change
            self.write(invalid)
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                check.receipt(self.log, 'samba_ad', INPUTS)
