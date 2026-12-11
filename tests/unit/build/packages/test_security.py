"""Retain policy outcomes when extracting the existing Debian evaluator."""

import contextlib
import copy
import importlib.util
import io
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
specification = importlib.util.spec_from_file_location(
    'debian_gate', ROOT / 'scripts/security/audit_debian_vulnerabilities.py'
)
gate = importlib.util.module_from_spec(specification)
specification.loader.exec_module(gate)


class DebianPolicyTests(unittest.TestCase):
    """Apply Debian revision and backport policy to available security fixes."""

    def evaluate(
        self, status: str, urgency: str = 'low', installed: str = '1.0-1', fixed: str = ''
    ) -> list:
        """Evaluate a synthetic package against the given Debian tracker release status."""
        records = [{'source': 'synthetic', 'source_version': installed}]
        tracker = {
            'synthetic': {
                'CVE-EXAMPLE': {
                    'releases': {
                        'trixie': {'status': status, 'urgency': urgency, 'fixed_version': fixed}
                    }
                }
            }
        }
        return gate.evaluate(records, tracker, 'trixie')[0]

    def test_available_backported_fix_blocks_older_debian_revision(self) -> None:
        """Available backported fix blocks older debian revision."""
        self.assertTrue(self.evaluate('resolved', installed='1.0-1', fixed='1.0-1+deb13u1'))
        self.assertFalse(
            self.evaluate('resolved', installed='1.0-1+deb13u1', fixed='1.0-1+deb13u1')
        )

    def test_end_of_life_blocks_even_without_a_fixed_version(self) -> None:
        """An unsupported suite cannot wait for a publisher fix."""
        for status in ('open', 'undetermined'):
            with self.subTest(status=status):
                self.assertTrue(self.evaluate(status, 'end-of-life'))
                self.assertTrue(self.evaluate(status, fixed='1.0-1+deb13u1'))

    def test_tracker_evidence_is_retained_until_a_fix_is_published(self) -> None:
        """Admission follows the Debian suite and installed source version on each scan."""
        record = {'source': 'synthetic', 'source_version': '1.0-1'}
        release = {'urgency': 'not yet assigned'}
        tracker = {'synthetic': {'CVE-EXAMPLE': {'releases': {'trixie': release}}}}
        for status, expected in (
            ('undetermined', 'undetermined'),
            ('open', 'awaiting-upstream-fix'),
        ):
            with self.subTest(status=status):
                release['status'] = status
                waiting = []

                actionable, _, _, undetermined, _ = gate.evaluate(
                    [record], tracker, 'trixie', waiting=waiting
                )

                self.assertEqual(actionable, [])
                self.assertEqual(undetermined, int(status == 'undetermined'))
                self.assertEqual(len(waiting), 1)
                self.assertEqual(waiting[0]['id'], 'CVE-EXAMPLE')
                self.assertEqual(waiting[0]['tracker_record'], release)
                self.assertEqual(waiting[0]['state'], expected)
                self.assertEqual(waiting[0]['installed'], '1.0-1')
                self.assertEqual(waiting[0]['suite'], 'trixie')

        release.update(status='resolved', fixed_version='1.0-1+deb13u1')
        waiting = []
        self.assertTrue(gate.evaluate([record], tracker, 'trixie', waiting=waiting)[0])
        self.assertEqual(waiting, [])

        record['source_version'] = release['fixed_version']
        self.assertEqual(gate.evaluate([record], tracker, 'trixie', waiting=waiting)[0], [])
        self.assertEqual(waiting, [])

    def test_unknown_advisory_status_and_urgency_fail_closed(self) -> None:
        """Unknown advisory status and urgency fail closed."""
        for status, urgency in (('unknown', 'low'), ('open', 'invented')):
            with (
                self.subTest(status=status, urgency=urgency),
                self.assertRaises(gate.DebianAuditError),
            ):
                self.evaluate(status, urgency)

    def test_cli_keeps_its_data_error_status_and_diagnostic(self) -> None:
        """Command callers still receive status 65 and the original failure message."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = [str(ROOT / 'scripts/security/audit_debian_vulnerabilities.py')]
            for name in ('manifest', 'policy', 'tracker', 'source-map', 'status'):
                arguments.extend(['--' + name, str(root / name)])
            arguments.extend(
                [
                    '--release',
                    'v0.1.46',
                    '--suite',
                    'trixie',
                    '--tracker-url',
                    'https://security-tracker.debian.org/tracker/data/json',
                ]
            )
            diagnostic = io.StringIO()

            with (
                patch.object(sys, 'argv', arguments),
                contextlib.redirect_stderr(diagnostic),
                self.assertRaises(SystemExit) as stopped,
            ):
                runpy.run_path(arguments[0], run_name='__main__')

            self.assertEqual(stopped.exception.code, 65)
            self.assertIn('Debian vulnerability gate failed: missing file:', diagnostic.getvalue())
            self.assertFalse((root / 'status').exists())


class SensorBackportTests(unittest.TestCase):
    """Check the complete backport revision and its upstream advisory provenance."""

    def test_full_backport_revision_is_checked_and_missing_sid_is_rejected(self) -> None:
        """Full backport revision is checked and missing sid is rejected."""
        version = '1:8.0.8-1~bpo13+2'
        record = {
            'package': 'suricata',
            'version': version,
            'source': 'suricata',
            'source_version': version,
            'provenance': 'debian-metadata',
        }
        row = {'status': 'resolved', 'fixed_version': '1:8.0.7-1'}
        tracker = {'suricata': {'CVE-example': {'releases': {'sid': row}}}}

        self.assertEqual(gate.sensor_backport_assessment([record], tracker), ([], 1))
        row['fixed_version'] = '1:8.0.8-1'

        self.assertEqual(len(gate.sensor_backport_assessment([record], tracker)[0]), 1)
        for missing in [{}, {'suricata': {}}, {'suricata': {'CVE-example': {'releases': {}}}}]:
            with self.subTest(feed=missing), self.assertRaises(gate.DebianAuditError):
                gate.sensor_backport_assessment([record], missing)
        with self.assertRaises(gate.DebianAuditError):
            gate.sensor_backport_assessment([dict(record, provenance='local-policy')], tracker)


class SignedKernelTests(unittest.TestCase):
    """Check advisories for the source underlying the signed kernel package."""

    def setUp(self) -> None:
        """Prepare signed kernel package metadata and the tracker entry for its source."""
        self.metadata = {
            'Package': 'linux-image-6.12.113+deb13-amd64',
            'Version': '6.12.113-1',
            'Architecture': 'amd64',
            'Source': 'linux-signed-amd64 (6.12.113+1)',
            'Built-Using': 'linux (= 6.12.113-1)',
        }
        self.record = {
            'package': self.metadata['Package'],
            'version': self.metadata['Version'],
            'architecture': 'amd64',
            'source': 'linux-signed-amd64',
            'source_version': '6.12.113+1',
            'provenance': 'debian-metadata',
        }
        self.tracker = {
            'linux': {
                'CVE-KERNEL-EXAMPLE': {
                    'releases': {
                        'trixie': {
                            'status': 'resolved',
                            'urgency': 'high',
                            'fixed_version': '6.12.114-1',
                        }
                    }
                }
            }
        }

    def test_fresh_signed_metadata_checks_underlying_source_and_kernel_advisories(self) -> None:
        """Fresh signed metadata checks underlying source and kernel advisories."""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'Packages'
            path.write_text(''.join(k + ': ' + v + '\n' for k, v in self.metadata.items()))
            records = gate.build_source_map(
                [(self.metadata['Package'], '6.12.113-1', 'amd64')], path, {}
            )

        self.assertEqual(records, [self.record])
        findings = gate.evaluate(records, self.tracker, 'trixie')[0]

        self.assertEqual(
            findings, [('CVE-KERNEL-EXAMPLE', 'linux', '6.12.113-1', '6.12.114-1', 'available-fix')]
        )

    def test_retained_signed_map_is_evaluated_without_rewriting_its_provenance(self) -> None:
        """Retained signed map is evaluated without rewriting its provenance."""
        original = copy.deepcopy(self.record)

        self.assertTrue(gate.evaluate([self.record], self.tracker, 'trixie')[0])
        self.assertEqual(self.record, original)
        fixed = dict(self.record, version='6.12.114-1', source_version='6.12.114+1')

        self.assertFalse(gate.evaluate([fixed], self.tracker, 'trixie')[0])

    def test_metapackage_wrapper_does_not_hide_or_conflict_with_the_payload(self) -> None:
        """Metapackage wrapper does not hide or conflict with the payload."""
        meta = dict(self.record, package='linux-image-amd64')

        self.assertEqual(
            gate.source_from_record(
                dict(self.metadata, Package='linux-image-amd64', **{'Built-Using': ''})
            ),
            ('linux-signed-amd64', '6.12.113+1'),
        )

        findings, evaluated, _, _, tracked = gate.evaluate(
            [meta, self.record], self.tracker, 'trixie'
        )

        self.assertEqual((len(findings), evaluated, tracked), (1, 1, 1))

    def test_missing_ambiguous_or_conflicting_built_using_fails_closed(self) -> None:
        """Missing ambiguous or conflicting built using fails closed."""
        for value in (
            '',
            'linux (= 6.12.114-1)',
            'gcc-14 (= 14.2.0-1)',
            'linux (6.12.113-1)',
            'linux (= 6.12.113-1), linux (= 6.12.114-1)',
            'linux (>= 6.12.113-1)',
        ):
            with self.subTest(value=value), self.assertRaises(gate.DebianAuditError):
                gate.source_from_record(dict(self.metadata, **{'Built-Using': value}))
        missing = dict(self.metadata)
        del missing['Source']

        with self.assertRaises(gate.DebianAuditError):
            gate.source_from_record(missing)

    def test_binary_only_rebuild_revision_is_not_a_kernel_source_version(self) -> None:
        """Binary only rebuild revision is not a kernel source version."""
        metadata = dict(self.metadata, Version='6.12.113-1+b7')

        self.assertEqual(gate.source_from_record(metadata), ('linux-signed-amd64', '6.12.113+1'))
        record = dict(self.record, version='6.12.113-1+b7')

        self.assertEqual(gate.advisory_source(record), ('linux', '6.12.113-1'))

    def test_unrecognised_payload_source_or_version_cannot_skip_the_kernel_scan(self) -> None:
        """Unrecognised payload source or version cannot skip the kernel scan."""
        for source, version in (
            ('untracked-kernel', '6.12.113-1'),
            ('linux-signed-amd64', 'latest'),
            ('linux', '6.12.113-1'),
        ):
            record = dict(self.record, source=source, version=version)

            with (
                self.subTest(source=source, version=version),
                self.assertRaises(gate.DebianAuditError),
            ):
                gate.evaluate([record], self.tracker, 'trixie')

    def test_folded_built_using_is_read_and_duplicate_fields_are_rejected(self) -> None:
        """Folded built using is read and duplicate fields are rejected."""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'Packages'
            text = ''.join(
                k + ': ' + v + '\n' for k, v in self.metadata.items() if k != 'Built-Using'
            )
            path.write_text(text + 'Built-Using:\n linux (= 6.12.113-1)\n')

            self.assertEqual(
                gate.source_from_record(gate.deb822_records(path)[0]),
                ('linux-signed-amd64', '6.12.113+1'),
            )
            path.write_text(
                text + 'Built-Using: linux (= 6.12.113-1)\nBuilt-Using: linux (= 6.12.114-1)\n'
            )

            with self.assertRaises(gate.DebianAuditError):
                gate.deb822_records(path)

    def test_missing_kernel_feed_cannot_report_a_successful_scan(self) -> None:
        """Missing kernel feed cannot report a successful scan."""
        for tracker in ({}, {'linux': {}}):
            with self.subTest(tracker=tracker), self.assertRaises(gate.DebianAuditError):
                gate.evaluate([self.record], tracker, 'trixie')


if __name__ == '__main__':
    unittest.main()
