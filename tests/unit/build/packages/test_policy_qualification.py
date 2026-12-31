"""Keep local policy qualification receipts tied to the tested software."""

import tempfile
import unittest
from pathlib import Path

from lanrith.contracts.release.release import ReleaseError, canonical, file_record
from scripts.qualify import policy_agent as runner

AGENT = 'e' * 40
COMMAND = 'router-policy-helper'
BINARY = 'd' * 64
BASE = 'a' * 64
LOCK = 'b' * 64


class CandidateTests(unittest.TestCase):
    """Check the boundary between untrusted test artifacts and the local VM summary."""

    def setUp(self) -> None:
        """Write a minimal isolated guest receipt and a separate expected identity."""
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inputs = {
            'commands': {COMMAND: BINARY},
            'agent': AGENT,
            'base_sha256': BASE,
            'lock_sha256': LOCK,
        }
        self.guest = {
            'files': {'usr/bin/' + COMMAND: BINARY},
            'commit': AGENT,
            'base_sha256': BASE,
            'suite': 'access',
            'sources': {'Cargo.lock': LOCK},
        }
        self.console = self.path / 'access.log'
        self.console.write_bytes(b'POLICY_VM_PASS access\n')

    def write(self) -> None:
        """Create matching digests as a guest runner would do, including for substituted data."""
        source = self.path / 'access.inputs.json'
        source.write_bytes(canonical(self.guest))
        result = {
            'result': 'pass',
            'suite': 'access',
            'inputs_sha256': file_record(source)['sha256'],
            'console_sha256': file_record(self.console)['sha256'],
        }
        (self.path / 'access.result.json').write_bytes(canonical(result))

    def test_changed_sources_and_console(self) -> None:
        """Reject substitutions even if the new input document has its own complete checksum."""
        self.write()
        result = runner.receipt(self.path, 'access', self.inputs)
        self.assertEqual(result['result'], 'pass')

        self.console.write_text('partial')
        with self.assertRaises(ReleaseError):
            runner.receipt(self.path, 'access', self.inputs)

        for key, value in (
            ('files', {'usr/bin/' + COMMAND: BASE}),
            ('sources', {'Cargo.lock': BINARY}),
            ('base_sha256', BINARY),
            ('commit', 'a' * 40),
            ('suite', 'other'),
        ):
            original = self.guest[key]
            self.guest[key] = value
            self.write()
            with self.subTest(key=key), self.assertRaises(ReleaseError):
                runner.receipt(self.path, 'access', self.inputs)
            self.guest[key] = original

    def test_package_set_and_digest(self) -> None:
        """Require every command package and all three sidecars at the chosen revision."""
        manifest = {
            'schema': 'lanrith-component-v1',
            'version': '0.1.1',
            'architecture': 'amd64',
            'source_commit': AGENT,
            'files': {},
        }
        names = ['security.txt', 'sbom.cdx.json', 'THIRD-PARTY-NOTICES']
        names.extend(
            f'router-policy-{name}_0.1.1_amd64.deb' for name in ('reader', 'collector', 'helper')
        )
        for name in names:
            path = self.path / name
            path.write_text(name)
            record = file_record(path)
            del record['name']
            manifest['files'][name] = record
        target = self.path / 'component-release.json'
        target.write_bytes(canonical(manifest))

        selected = runner.selection(self.path, AGENT)
        self.assertEqual(selected['source_commit'], AGENT)
        with self.assertRaises(ReleaseError):
            runner.selection(self.path, 'a' * 40)
        (self.path / 'security.txt').write_text('other')
        with self.assertRaises(ReleaseError):
            runner.selection(self.path, AGENT)

        del manifest['files']['security.txt']
        target.write_bytes(canonical(manifest))
        with self.assertRaises(ReleaseError):
            runner.selection(self.path, AGENT)
