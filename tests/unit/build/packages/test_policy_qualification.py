"""Keep local policy qualification receipts tied to the tested software."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from lanrith.contracts.release.release import ReleaseError, canonical, file_record
from scripts.qualify import policy_agent as runner
from scripts.qualify import policy_traffic as traffic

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
        modules = {
            'qualification/diagnostics.py': BINARY,
            'qualification/suites/access.py': LOCK,
        }
        harness = {'qualification/vm.py': BASE, 'qualification/guest.py': LOCK, **modules}
        self.inputs = {
            'reviewed_sources': {'workspace': {'Cargo.lock': LOCK}, 'guest': harness},
            'commands': {COMMAND: BINARY},
            'agent': AGENT,
            'base_sha256': BASE,
            'lock_sha256': LOCK,
        }
        self.guest = {
            'files': {
                **modules,
                'usr/bin/' + COMMAND: BINARY,
                'init': LOCK,
                'suite': hashlib.sha256(b'access').hexdigest(),
            },
            'initrd_sha256': BASE,
            'vmlinuz': BASE,
            'base.cpio.gz': LOCK,
            'builder': BASE,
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
            ('files', self.guest['files'] | {'usr/bin/' + COMMAND: BASE}),
            ('files', self.guest['files'] | {'qualification/guest.py': BASE}),
            ('files', self.guest['files'] | {'init': BASE}),
            ('files', self.guest['files'] | {'suite': BASE}),
            ('builder', LOCK),
            ('initrd_sha256', ''),
            ('vmlinuz', 'missing'),
            ('base.cpio.gz', 'missing'),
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

    def test_guest_checks_only_the_exact_reviewed_modules(self) -> None:
        """Rehashing a modified overlay cannot hide omissions, additions or host tools."""
        files = self.guest['files']
        for path in ('qualification/diagnostics.py', 'qualification/suites/access.py'):
            with self.subTest(missing=path), self.assertRaises(ReleaseError):
                self.guest['files'] = {key: value for key, value in files.items() if key != path}
                self.write()
                runner.receipt(self.path, 'access', self.inputs)

        for path in (
            'qualification/suites/access.py',
            'qualification/suites/extra.py',
            'qualification/diagnostics.py',
            'qualification/vm.py',
        ):
            with self.subTest(changed=path), self.assertRaises(ReleaseError):
                self.guest['files'] = files | {path: BASE}
                self.write()
                runner.receipt(self.path, 'access', self.inputs)

    def test_combine_revalidates_each_result_and_rejects_reuse(self) -> None:
        """A completed subset is usable only once and only for its original candidate."""
        self.write()
        result = runner.receipt(self.path, 'access', self.inputs)
        report = {
            **self.inputs,
            'status': 'incomplete',
            'results': {},
            'providers': {},
            'lanrith': 'f' * 40,
            'production_approved': False,
        }
        selected = {**report, 'status': 'partial', 'results': {'access': result}}
        target = self.path / runner.SUMMARY
        output = self.path / 'combined'
        output.mkdir()

        for change in [
            {'status': 'incomplete'},
            {'lanrith': 'd' * 40},
            {'production_approved': 0},
            {'agent': 'a' * 40},
            {'results': {'other': result}},
            {'providers': {'other': result}},
            {'status': 'pass'},
        ]:
            target.write_bytes(canonical(selected | change))
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                runner.include(self.path, output, report)

        target.write_bytes(canonical(selected))
        runner.include(self.path, output, report)
        self.assertEqual(report['results'], selected['results'])
        self.assertEqual(report['status'], 'incomplete')
        self.assertEqual(runner.receipt(output, 'access', report), result)
        with self.assertRaises(ReleaseError):
            runner.include(self.path, output, report)

    def test_combine_rejects_tampered_receipts(self) -> None:
        """Never trust a summary when its source measurements have changed."""
        self.write()
        result = runner.receipt(self.path, 'access', self.inputs)
        summary = {
            **self.inputs,
            'status': 'partial',
            'providers': {},
            'results': {'access': result},
        }
        (self.path / runner.SUMMARY).write_bytes(canonical(summary))
        self.console.write_bytes(b'POLICY_VM_FAIL')
        output = self.path / 'combined'
        output.mkdir()

        report = dict(summary, status='incomplete', results={})
        with self.assertRaises(ReleaseError):
            runner.include(self.path, output, report)
        self.assertFalse(report['results'])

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

    def test_expiry_requires_complete_bounded_measurements(self) -> None:
        """Reject even an inconclusive timer read with positive delivery evidence."""
        timers = [
            {
                'test': 'T05',
                'step': 'timer',
                'side': side,
                'role': role,
                'read_ms': 2,
                'earliest_ms_before': 101,
                'latest_ms_before': 99,
            }
            for side in ('from4', 'to6')
            for role in ('open', 'match')
        ]
        summary = {
            'test': 'T05',
            'step': 'busy_expiry',
            'withdrawal_ms': 2000,
            'updates': 6,
            'controls': 32,
            'tcp_last_before_ms': 120,
            'udp_last_before_ms': 131,
        }

        def records(rows: list[dict]) -> list[bytes]:
            return [canonical(item) for item in rows]

        traffic.verify_timers(records([*timers, summary]), 'kernel')
        traffic.verify_timers(records([*timers, summary | {'withdrawal_ms': 1800}]), 'faults')
        for change in (
            {'read_ms': 94, 'earliest_ms_before': 158, 'latest_ms_before': 64},
            {'read_ms': 102, 'latest_ms_before': -1},
            {'read_ms': 0},
            {'role': 'match'},
        ):
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                traffic.verify_timers(records([timers[0] | change, *timers[1:], summary]), 'kernel')

        for change in (
            {'withdrawal_ms': 1800},
            {'updates': 1},
            {'tcp_last_before_ms': 351},
            {'controls': False},
            {'udp_last_before_ms': 0},
        ):
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                traffic.verify_timers(records([*timers, summary | change]), 'kernel')

    def test_nat64_session_and_control_receipts(self) -> None:
        """A success marker cannot replace the before, during and after observations."""
        stages = []
        for name, expected in traffic.REUSE_STAGES.items():
            if expected is None:
                row = {
                    'step': name,
                    'samples': 8,
                    'static_rounds': 8,
                    'post_cutoff_samples': 2,
                    'withdrawal_bound_ns': 1_900_000_000,
                }
            else:
                existing, fresh = expected
                row = {
                    'stage': name,
                    'existing': existing,
                    'fresh': fresh,
                    'static_legs': [3, 3, 2, 2],
                    'policy_legs': [int(fresh)] * 4,
                }
            stages.append({'test': 'T04', **row})

        def inspect(rows: list[dict]) -> None:
            self.console.write_bytes(
                b''.join(canonical(item).rstrip() + b'\n' for item in rows)
                + b'POLICY_VM_PASS session_reuse\n'
            )
            runner.verify_console(self.console, 'session_reuse', {})

        inspect(stages)
        for rows in (stages[1:], [*stages, stages[-1]], list(reversed(stages))):
            with self.assertRaises(ReleaseError):
                inspect(rows)

        for name, change in (
            ('disabled', {'static_legs': [1, 1, 1, 0]}),
            ('before', {'policy_legs': [True, 1, 1, 1]}),
            ('reuse', {'withdrawal_bound_ns': 2_000_000_001}),
            ('reuse', {'static_rounds': 7}),
            ('reuse', {'post_cutoff_samples': 0}),
            ('replay', {'fresh': True}),
            ('restart', {'policy_legs': [0, 1, 0, 0]}),
            ('new-episode', {'existing': True}),
            ('delayed-stop', {'fresh': False}),
        ):
            modified = stages.copy()
            index = list(traffic.REUSE_STAGES).index(name)
            modified[index] = stages[index] | change
            with self.subTest(name=name, change=change), self.assertRaises(ReleaseError):
                inspect(modified)

    def test_matrix_requires_paired_admissions_and_interleaved_delivery(self) -> None:
        """Check both modes and reject a single missing observation or a changed reply."""
        rows = []

        def packet(port: int, *, allowed: bool) -> None:
            rows.append(
                {
                    'sequence': str(len(rows)),
                    'start_ns': 10,
                    'finish_ns': 20,
                    'port': port,
                    'control': True,
                    'expected': allowed,
                    'expected_reply': allowed,
                    'delivered': allowed,
                    'replied': allowed,
                }
            )

        timing = {
            'test': 'T12',
            'request': 'auth',
            'duration_ns': 1_000_000,
            'budget_s': 5,
            'reply_code': 2,
        }
        accounting = timing | {'request': 'acct', 'reply_code': 5}
        for mode in ('stopped', 'enforce'):
            rows.extend((timing, accounting))
            for scope in traffic.SCOPES:
                rows.extend([timing] * traffic.CASES)
                packet(9000, allowed=mode == 'enforce')
                rows.append({'test': 'T12', 'continuous_probes': 1})
                packet(9000, allowed=mode == 'enforce')
                packet(9002, allowed=False)
                rows.append(
                    {
                        'test': 'T12',
                        'scope': scope,
                        'mode': mode,
                        'matched': True,
                        'cases': 12,
                    }
                )
            rows.append(accounting)
            packet(9000, allowed=False)
            packet(9002, allowed=False)

        def inspect(records: list[dict]) -> None:
            self.console.write_bytes(
                b''.join(canonical(item).rstrip() + b'\n' for item in records)
                + b'POLICY_VM_PASS radius_matrix\n'
            )
            runner.verify_console(self.console, 'radius_matrix', {})

        inspect(rows)
        for key, value in (
            ('reply_code', 3),
            ('duration_ns', 5_000_000_000),
            ('control', False),
            ('continuous_probes', 0),
            ('matched', False),
            ('delivered', True),
            ('replied', True),
        ):
            changed = rows.copy()
            index = next(i for i, row in enumerate(rows) if key in row)
            changed[index] = rows[index] | {key: value}
            with self.subTest(key=key), self.assertRaises(ReleaseError):
                inspect(changed)
        with self.assertRaises(ReleaseError):
            inspect(rows[:-1])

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
