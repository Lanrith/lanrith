"""Persistence checks follow Kea's logical lease records through file cleanup."""

import csv
import io
import json
import runpy
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from tests.vm.platform.vm import STATE, lease_snapshot


class LeasePersistenceTests(unittest.TestCase):
    """Verify that lease identity and contents survive migration and rotation."""

    def row(self, **changes: object) -> dict:
        """Create a Kea lease row with the supplied field overrides."""
        return {
            'address': '192.0.2.123',
            'hwaddr': '02:00:00:00:02:01',
            'client_id': '',
            'valid_lifetime': '3600',
            'expire': '4102444800',
            'subnet_id': '1',
            'fqdn_fwd': '0',
            'fqdn_rev': '0',
            'hostname': 'synthetic',
            'state': '0',
            'user_context': '',
            'pool_id': '0',
        } | changes

    def write(self, path: Path, rows: list[dict], *, legacy: bool = False) -> None:
        """Write Kea lease rows using the current or legacy CSV schema."""
        fields = list(self.row())
        if legacy:
            fields.remove('pool_id')
        with path.open('w', newline='') as stream:
            writer = csv.DictWriter(
                stream, fieldnames=fields, extrasaction='ignore', lineterminator='\n'
            )
            writer.writeheader()
            writer.writerows(rows)

    def test_serialized_lease_reader_runs_in_the_guest_namespace(self) -> None:
        """Run the Python emitted for the guest against a synthetic Kea lease file."""
        program = STATE.split("python3 - <<'PY'\n", 1)[1].split('\nPY\n', 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            lease = directory / 'leases.csv'
            self.write(lease, [self.row()], legacy=True)
            script = directory / 'read_leases.py'
            script.write_text(program.replace('/var/lib/kea/kea-leases4.csv', str(lease)))
            output = io.StringIO()

            with redirect_stdout(output):
                runpy.run_path(str(script))

        self.assertEqual(json.loads(output.getvalue()), {'192.0.2.123': self.row()})

    def test_schema_migration_and_file_rotation_preserve_the_lease(self) -> None:
        """Schema migration and file rotation preserve the lease."""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'leases.csv'
            self.write(path, [self.row()], legacy=True)
            before = lease_snapshot(path)
            self.write(Path(str(path) + '.2'), [self.row()])
            self.write(path, [])

            self.assertEqual(lease_snapshot(path), before)
            self.assertEqual(before, {'192.0.2.123': self.row()})

    def test_completed_generation_supersedes_inputs_and_current_updates_win(self) -> None:
        """Prefer the completed lease generation and apply newer updates on top."""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'leases.csv'
            self.write(Path(str(path) + '.2'), [self.row(hostname='obsolete')])
            self.write(Path(str(path) + '.1'), [self.row(hostname='also-obsolete')])
            self.write(Path(str(path) + '.completed'), [self.row(hostname='completed')])
            self.write(path, [])

            self.assertEqual(lease_snapshot(path)['192.0.2.123']['hostname'], 'completed')
            self.write(path, [self.row(hostname='current')])

            self.assertEqual(lease_snapshot(path)['192.0.2.123']['hostname'], 'current')

    def test_missing_changed_and_deleted_leases_cannot_match_the_original_state(self) -> None:
        """Missing changed and deleted leases cannot match the original state."""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'leases.csv'
            self.write(Path(str(path) + '.2'), [self.row()])
            self.write(path, [])
            before = lease_snapshot(path)
            self.write(path, [self.row(valid_lifetime='0')])

            self.assertEqual(lease_snapshot(path), {})
            self.assertNotEqual(lease_snapshot(path), before)
            self.write(path, [self.row(hwaddr='02:00:00:00:02:02')])

            self.assertNotEqual(lease_snapshot(path), before)

    def test_incomplete_and_unknown_rows_fail_instead_of_disappearing(self) -> None:
        """Incomplete and unknown rows fail instead of disappearing."""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'leases.csv'
            self.write(path, [self.row()])
            valid = path.read_text()
            for value in (
                'address\n192.0.2.123\n',
                valid + 'broken,row\n',
                valid.replace(',3600,', ',invalid,'),
            ):
                with self.subTest(value=value):
                    path.write_text(value)

                    with self.assertRaises(ValueError):
                        lease_snapshot(path)
