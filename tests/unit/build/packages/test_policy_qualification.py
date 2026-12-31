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

    def test_rehashed_failure_or_duplicate_is_still_a_failure(self) -> None:
        """An otherwise coherent guest record may not excuse a failed or skipped case."""
        for line in ['POLICY_VM_PASS access', 'POLICY_VM_FAIL', 'POLICY_VM_SKIP']:
            self.console.write_text('POLICY_VM_PASS access\n' + line + '\n')
            self.write()
            with self.subTest(line=line), self.assertRaises(ReleaseError):
                runner.receipt(self.path, 'access', self.inputs)

    def test_cold_boot_history_and_reboot_evidence(self) -> None:
        """Require the same negative history across rollback and three real boot identities."""
        guest = {'cold_boots': runner.BOOTS}
        boots = [
            {
                'test': 'T08',
                'kernel_boot': f'00000001-0000-0000-0100-{index:012x}',
                'history_sha256': LOCK if phase == 'restore' else BASE,
                'phase': phase,
            }
            for index, phase in enumerate(runner.BOOTS)
        ]
        self.console.write_bytes(
            b''.join(
                canonical(item) + b'\nPOLICY_VM_PASS rollback/' + item['phase'].encode() + b'\n'
                for item in boots
            )
        )
        runner.verify_console(self.console, 'rollback', guest)

        for index, replace in [
            (1, {'history_sha256': BINARY}),
            (2, {'history_sha256': BASE}),
            (1, {'kernel_boot': boots[0]['kernel_boot']}),
            (0, {'phase': 'inert'}),
        ]:
            changed = boots.copy()
            changed[index] = changed[index] | replace
            with self.subTest(index=index, replace=replace), self.assertRaises(ReleaseError):
                runner.verify_boots([canonical(item) for item in changed], guest)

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
