"""Exercise the independent Rust dependency reviewer without running package code."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from automation.common import MaintenanceError
from automation.dependencies import cargo_dependencies as cargo
from automation.dependencies import inputs
from automation.review import proposal

REASON = {
    'package': 'ipnet',
    'ecosystem': 'crates.io',
    'id': 'RUSTSEC-2099-0001',
    'installed': '2.1.2',
    'fixed': '2.1.5',
    'type': 'security-fix',
}
OLD = 'a' * 64
NEW = 'c' * 64
POLICY = {'repository': cargo.REPOSITORY}


def lock(version: str, checksum: str) -> bytes:
    """Generate Cargo v4 records including an explicitly versioned transitive edge."""
    return f'''version = 4

[[package]]
name = "ipnet"
version = "{version}"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{checksum}"

[[package]]
name = "policy"
version = "0.1.0"
dependencies = [
 "ipnet {version}",
]
'''.encode()


def advisory(queries: list) -> list:
    """Keep a later patch vulnerable too, forcing a second candidate."""
    return [
        {'vulns': [{'id': REASON['id']}]} if q['version'] in {'2.1.2', '2.1.4'} else {}
        for q in queries
    ]


def index() -> bytes:
    """Include a yanked release and a minor upgrade alongside the reviewed patch."""
    return b'\n'.join(
        json.dumps(
            {
                'name': 'ipnet',
                'cksum': NEW,
                'vers': version,
                'yanked': version == '2.1.3',
            }
        ).encode()
        for version in ('2.1.3', '2.1.4', '2.1.5', '2.2.0')
    )


class CargoTests(unittest.TestCase):
    """Recompute both proposal bytes and their independently sourced reasons."""

    def setUp(self) -> None:
        """Pin public metadata and leave real proposal and validation entrypoints intact."""
        self.metadata = self.enterContext(patch.object(cargo, 'fetch', return_value=index()))
        self.enterContext(patch.object(cargo, 'osv_queries', side_effect=advisory))
        self.evidence = self.enterContext(
            patch.object(inputs, 'reason', return_value=REASON.copy())
        )
        self.before = lock('2.1.2', OLD)
        self.after = lock('2.1.5', NEW)

    def test_patch_and_versioned_edges(self) -> None:
        """Skip the legacy toolchain and verify the tag and digest on independent review."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'Cargo.lock').write_bytes(self.before)
            (root / 'go.mod').write_text('legacy marker')
            reasons = cargo.update(root, inputs.reason)
            self.assertEqual((root / 'Cargo.lock').read_bytes(), self.after)
            self.assertEqual((root / 'go.mod').read_text(), 'legacy marker')

        self.evidence.assert_called_once_with(REASON['id'], 'crates.io', 'ipnet', '2.1.2', '2.1.5')
        self.metadata.assert_called_once_with('https://index.crates.io/ip/ne/ipnet')
        self.assertEqual(reasons, [REASON])
        before = inputs.DependencyRevision({'Cargo.lock': self.before}, {}.__getitem__)
        after = inputs.DependencyRevision({'Cargo.lock': self.after}, {}.__getitem__)
        self.assertEqual(inputs.validate_changes(before, after, reasons, POLICY), [])
        self.assertEqual(self.metadata.call_count, 2)

    def test_no_standalone_checksum_source_or_edge_edits(self) -> None:
        """Reject a substituted archive, graph edit, unsupported source or extraneous reason."""
        for data in (
            lock('2.1.5', OLD),
            self.after.replace(b'ipnet 2.1.5', b'ipnet 2.1.2'),
            self.after.replace(b'github.com', b'example.test'),
            self.after + b'# edit\n',
        ):
            with self.subTest(data=data), self.assertRaises(MaintenanceError):
                cargo.validate(self.before, data, [REASON], inputs.reason)
        with self.assertRaises(MaintenanceError):
            cargo.validate(self.before, self.after, [], inputs.reason)
        with self.assertRaises(MaintenanceError):
            cargo.resolve(self.before.replace(b'github.com', b'example.test'), inputs.reason)

    def test_advisory_absence_and_missing_patch(self) -> None:
        """Do not auto-upgrade unaffected dependencies or widen the allowed version series."""
        self.assertEqual(cargo.resolve(self.after, inputs.reason), (self.after, []))
        self.metadata.assert_not_called()
        self.metadata.return_value = index().splitlines()[-1]
        with self.assertRaises(MaintenanceError):
            cargo.resolve(self.before, inputs.reason)

    def test_review_scope(self) -> None:
        """Disallow unrelated file changes and cross-repository proposal reuse."""
        before = inputs.DependencyRevision({'Cargo.lock': self.before}, {}.__getitem__)
        after = inputs.DependencyRevision({'Cargo.lock': self.after}, {}.__getitem__)
        with self.assertRaises(MaintenanceError):
            inputs.validate_changes(before, after, [REASON], {'repository': 'Lanrith/lanrith'})
        after.changes['Cargo.toml'] = b'other'
        with self.assertRaises(MaintenanceError):
            inputs.validate_changes(before, after, [REASON], POLICY)

    def test_rust_root_is_not_proposed_or_scanned_as_legacy(self) -> None:
        """Use only Cargo inputs for an agent checkout retaining historical sources."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'Cargo.lock').write_bytes(self.after)
            (root / 'go.mod').write_text('legacy marker')
            (root / 'security').mkdir()
            (root / 'security/update-policy.json').write_text(
                json.dumps({**POLICY, 'paid_ai': False})
            )
            commands = [
                subprocess.CompletedProcess([], 0, stdout='b' * 40),
                subprocess.CompletedProcess([], 0, stdout=b''),
                subprocess.CompletedProcess([], 0, stdout='Cargo.lock\0go.mod\0'),
            ]
            with (
                patch.object(proposal, 'run', side_effect=commands),
                patch.object(proposal, 'scan_go') as scan,
                patch.object(proposal.go_dependencies, 'update') as update,
            ):
                result = proposal.propose(root, root, cargo.REPOSITORY, 'fixture')
            self.assertIsNone(result)
            scan.assert_not_called()
            update.assert_not_called()
