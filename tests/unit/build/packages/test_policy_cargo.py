"""Admit only the exact Rust package, lock and audit subjects from a pinned release."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.build.packages import policy_cargo
from lanrith.contracts.release.release import ReleaseError, file_record
from scripts.security import security_audit


class RustRelease(unittest.TestCase):
    """Exercise the package admission and retained-rescan boundaries."""

    def setUp(self) -> None:
        """Create synthetic packages and a separate manifest pin."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.name = 'router-policy-reader'
        self.doc = self.root / 'usr/share/doc' / self.name
        self.doc.mkdir(parents=True)
        self.package = self.root / 'reader.deb'
        self.package.write_bytes(b'packaged')
        self.reader = self.root / 'usr/bin' / self.name
        self.reader.parent.mkdir(parents=True)
        self.reader.write_bytes(b'command')
        self.notices = self.doc / 'THIRD-PARTY-NOTICES'
        self.notices.write_bytes(b'copyright')

        self.lock = self.doc / 'Cargo.lock'
        self.lock.write_text(
            ''.join(
                f'[[package]]\nname = "{name}"\nversion = "0.1.0"\n'
                for name in sorted(policy_cargo.WORKSPACE)
            )
            + f'[[package]]\nname = "test"\nversion = "1.2.3"\nsource = "{policy_cargo.REGISTRY}"\n'
            'checksum = "' + '3' * 64 + '"\n'
        )
        self.data = {
            'schema': policy_cargo.DISTRIBUTION,
            'toolchain': '1.101.0',
            'source_commit': 'a' * 40,
            'version': '0.1.1',
            'sbom_sha256': 'd' * 64,
            'notices_sha256': file_record(self.notices)['sha256'],
            'cargo_lock_sha256': file_record(self.lock)['sha256'],
            'binary_sha256': dict.fromkeys(
                set.union(*policy_cargo.COMMANDS.values()), file_record(self.reader)['sha256']
            ),
            'crates': [{'name': 'test', 'version': '1.2.3', 'license': 'MIT', 'sha256': '3' * 64}],
            'audit': {
                'scanner': 'cargo-audit',
                'version': '0.23.0',
                'report': {
                    'database': {'last-commit': 'f' * 40},
                    'lockfile': {'dependency-count': 6},
                    'settings': {
                        'ignore': [],
                        'target_arch': [],
                        'target_os': [],
                        'severity': None,
                    },
                    'vulnerabilities': {'found': False, 'count': 0, 'list': []},
                    'warnings': {},
                },
            },
        }

    def select(self) -> dict:
        """Pin the metadata as the component download step would."""
        path = self.doc / 'cargo.json'
        path.write_bytes(json.dumps(self.data).encode())
        return {
            'tag': 'v0.1.1',
            'source_commit': 'a' * 40,
            'workflow_commit': 'a' * 40,
            'files': {
                'security.txt': file_record(path)['sha256'],
                'sbom.cdx.json': 'd' * 64,
                'THIRD-PARTY-NOTICES': file_record(self.notices)['sha256'],
                self.package.name: file_record(self.package)['sha256'],
            },
        }

    def test_binding(self) -> None:
        """Reassess every locked crate before accepting unchanged binary bytes."""
        with patch.object(
            policy_cargo.advisories,
            'report',
            return_value={'feed_sha256': '1' * 64, 'findings': []},
        ) as query:
            result = policy_cargo.assess(self.root, self.package, self.name, self.select())
            query.assert_called_once_with(
                [{'package': {'ecosystem': 'crates.io', 'name': 'test'}, 'version': '1.2.3'}]
            )
            self.assertEqual(
                result['binary_sha256'], {self.name: file_record(self.reader)['sha256']}
            )
            self.reader.write_bytes(b'new-command')
            with self.assertRaises(ReleaseError):
                policy_cargo.assess(self.root, self.package, self.name, self.select())
            self.assertEqual(query.call_count, 1)

    def test_advisory_and_integrity(self) -> None:
        """A release signature alone cannot waive a missing input or a finding."""
        with (
            patch.object(policy_cargo.advisories, 'report', return_value={'findings': ['blocked']}),
            self.assertRaises(ReleaseError),
        ):
            policy_cargo.assess(self.root, self.package, self.name, self.select())

        selected = self.select()
        selected['workflow_commit'] = 'b' * 40
        with self.assertRaises(ReleaseError):
            policy_cargo.check_metadata(self.root, self.name, selected)
        self.data['crates'][0]['sha256'] = '4' * 64
        with self.assertRaises(ReleaseError):
            policy_cargo.check_metadata(self.root, self.name, self.select())
        self.data['crates'] = []
        with self.assertRaises(ReleaseError):
            policy_cargo.check_metadata(self.root, self.name, self.select())

    def test_retained_audit(self) -> None:
        """A retained mixed toolchain report cannot skip a required rescan."""
        reports = {
            name: {
                'distribution': policy_cargo.DISTRIBUTION,
                'binary_sha256': dict.fromkeys(commands, 'a' * 64),
                'queries': ['crate'],
            }
            for name, commands in policy_cargo.COMMANDS.items()
        }
        self.assertEqual(
            set(security_audit.rust_subjects(reports)), set.union(*policy_cargo.COMMANDS.values())
        )
        del reports[self.name]
        with self.assertRaises(ReleaseError):
            security_audit.rust_subjects(reports)
