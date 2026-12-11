"""Prevent build-only npm findings when the OSV index has not caught up."""

import copy
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from automation import common
from automation.common import MaintenanceError, canonical
from automation.dependencies import inputs
from lanrith.build.packages import npm_advisories as npm
from lanrith.contracts.release.release import ReleaseError

ROOT = Path(__file__).resolve().parents[4]
CROSS_SPAWN = 'GHSA-w3gc-668g-rf8f'
MINIMATCH = 'GHSA-3924-r96c-gp9w'


class NpmAdvisoryParityTests(unittest.TestCase):
    """Keep npm findings attributable, actionable and independently verifiable."""

    def setUp(self) -> None:
        """Reproduce the two advisories missing from OSV during PR #143."""
        self.modules = [
            {'name': 'cross-spawn', 'version': '7.1.0'},
            {'name': 'minimatch', 'version': '11.0.8'},
        ]
        self.records = {
            'cross-spawn': {
                'id': 1251581,
                'url': 'https://github.com/advisories/' + CROSS_SPAWN,
                'severity': 'high',
                'vulnerable_versions': '>=7.0.0 <7.1.1',
            },
            'minimatch': {
                'id': 1251593,
                'url': 'https://github.com/advisories/' + MINIMATCH,
                'severity': 'low',
                'vulnerable_versions': '>=11.0.6 <=11.0.9',
            },
        }
        self.advisory = {
            'ghsa_id': CROSS_SPAWN,
            'type': 'reviewed',
            'github_reviewed_at': '2026-12-04T19:52:52Z',
            'withdrawn_at': None,
            'vulnerabilities': [
                {
                    'package': {'ecosystem': 'npm', 'name': 'cross-spawn'},
                    'first_patched_version': '7.1.1',
                }
            ],
        }
        self.calls = []

    def fetch(
        self, url: str, *, data: dict | None = None, maximum: int = npm.MAX_RESPONSE
    ) -> bytes:
        """Serve npm findings and an empty but complete OSV response."""
        self.calls.append((url, data, maximum))
        if url == npm.BULK_URL:
            return canonical(
                {
                    item['name']: [self.records[item['name']]]
                    for item in self.modules
                    if data.get(item['name']) == [item['version']]
                }
            )
        if url == npm.GITHUB_URL + CROSS_SPAWN:
            return canonical(self.advisory)
        if url == npm.GITHUB_URL + MINIMATCH:
            return canonical(
                {
                    **self.advisory,
                    'ghsa_id': MINIMATCH,
                    'vulnerabilities': [
                        {
                            'package': {'ecosystem': 'npm', 'name': 'minimatch'},
                            'first_patched_version': '11.0.10',
                        }
                    ],
                }
            )
        self.assertEqual(url, 'https://api.osv.dev/v1/querybatch')
        return canonical({'results': [{} for _ in data['queries']]})

    def test_empty_osv_cannot_hide_npm_findings_and_fixed_versions_are_clean(self) -> None:
        """Detect both actionable findings even while OSV returns no vulnerabilities."""
        failed = npm.report(self.modules, request=self.fetch)
        fixed = npm.report(
            [
                {'name': 'cross-spawn', 'version': '7.1.1'},
                {'name': 'minimatch', 'version': '11.0.10'},
            ],
            request=self.fetch,
        )

        self.assertEqual(
            {a for finding in failed['findings'] for a in finding['advisories']},
            {CROSS_SPAWN, MINIMATCH},
        )
        self.assertEqual(failed['result'], 'fail')
        self.assertEqual(fixed['result'], 'pass')
        self.assertEqual(fixed['findings'], [])

    def test_multiple_installed_versions_are_never_conflated(self) -> None:
        """An advisory for one version must not implicate a fixed installed sibling."""
        modules = [self.modules[0], {'name': 'cross-spawn', 'version': '7.1.1'}]

        findings = npm.bulk(modules, request=self.fetch)['findings']

        self.assertEqual([item['query']['version'] for item in findings], ['7.1.0'])
        self.assertEqual(len(self.calls), 2)

    def test_empty_npm_cannot_hide_an_osv_only_finding(self) -> None:
        """Keep the previous OSV coverage when the registry has no corresponding finding."""

        def request(url: str, **_kwargs: object) -> bytes:
            if url == npm.BULK_URL:
                return b'{}'
            return canonical({'results': [{'vulns': [{'id': CROSS_SPAWN}]}, {}]})

        result = npm.report(self.modules, request=request)

        self.assertEqual(result['result'], 'fail')
        self.assertEqual(
            result['findings'],
            [
                {
                    'query': {
                        'package': {'ecosystem': 'npm', 'name': 'cross-spawn'},
                        'version': '7.1.0',
                    },
                    'advisories': [CROSS_SPAWN],
                    'source': 'osv',
                }
            ],
        )

    def test_feed_failure_preserves_the_other_finding_without_passing(self) -> None:
        """Keep useful npm evidence when OSV is unavailable and still block admission."""

        def request(url: str, **kwargs: object) -> bytes:
            if url != npm.BULK_URL:
                message = 'private transport detail'
                raise OSError(message)
            return self.fetch(url, **kwargs)

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'audit.json'
            with self.assertRaisesRegex(ReleaseError, 'coverage is incomplete'):
                npm.report(self.modules, diagnostic=path, request=request)
            record = json.loads(path.read_bytes())

            self.assertEqual(record['result'], 'error')
            self.assertEqual(len(record['findings']), 2)
            self.assertEqual(record['errors'], {'osv': 'OSError'})
            self.assertNotIn('private transport detail', path.read_text())

    def test_malformed_or_misdirected_npm_evidence_cannot_pass(self) -> None:
        """Reject errors, unrelated packages, malformed rows and attacker-selected URLs."""
        for response in (
            {'error': 'unavailable'},
            {'unrequested': []},
            {'cross-spawn': {}},
            {'cross-spawn': [None]},
            {'cross-spawn': [dict(self.records['cross-spawn'], url='https://evil.invalid/')]},
            {'cross-spawn': [dict(self.records['cross-spawn'], severity='invented')]},
        ):
            with self.subTest(response=response), self.assertRaises(ReleaseError):
                npm.bulk(
                    self.modules,
                    request=lambda *_args, _response=response, **_kwargs: canonical(_response),
                )

    def test_lock_coverage_includes_development_optional_and_nested_packages(self) -> None:
        """Coverage must describe the complete graph used by the UI build."""
        lock = {
            'lockfileVersion': 3,
            'packages': {
                '': {},
                'node_modules/cross-spawn': {'version': '7.1.0', 'dev': True},
                'node_modules/parent/node_modules/cross-spawn': {
                    'version': '7.1.1',
                    'optional': True,
                },
            },
        }

        self.assertEqual(
            npm.lock_modules(lock), [self.modules[0], {'name': 'cross-spawn', 'version': '7.1.1'}]
        )

    def test_independent_review_accepts_exact_fix_and_rejects_changed_evidence(self) -> None:
        """The reviewer must independently reproduce the exact proposal evidence."""
        with patch.object(inputs, 'fetch', side_effect=self.fetch):
            reason = inputs.npm_reason(CROSS_SPAWN, 'cross-spawn', '7.1.0', '7.1.1')
            inputs.validate_reason(reason)
            self.advisory['epss'] = {'percentage': 0.5, 'percentile': 0.9}
            inputs.validate_reason(reason)
            self.advisory['updated_at'] = '2026-12-05T10:00:00Z'
            with self.assertRaisesRegex(MaintenanceError, 'evidence changed'):
                inputs.validate_reason(reason)

        self.assertEqual(reason['source'], npm.GITHUB_URL + CROSS_SPAWN)

    def test_github_transport_only_allows_public_advisory_reads(self) -> None:
        """Never turn the metadata archiver into an authenticated arbitrary API client."""
        response = subprocess.CompletedProcess([], 0, canonical(self.advisory), b'')
        with patch.object(common.subprocess, 'run', return_value=response) as api:
            value = common.fetch(npm.GITHUB_URL + CROSS_SPAWN)
            self.assertEqual(json.loads(value), self.advisory)
            self.assertEqual(api.call_args.args[0][:4], ['gh', 'api', '--method', 'GET'])
            self.assertIn('advisories/' + CROSS_SPAWN, api.call_args.args[0])
            with self.assertRaises(MaintenanceError):
                common.api('advisories/' + CROSS_SPAWN, method='POST', payload={})

            for url, data in (
                ('https://api.github.com/user', None),
                (npm.GITHUB_URL + CROSS_SPAWN + '?private=true', None),
                (npm.GITHUB_URL + CROSS_SPAWN, {'unexpected': True}),
            ):
                with self.subTest(url=url, data=data), self.assertRaises(MaintenanceError):
                    common.fetch(url, data=data)
            self.assertEqual(api.call_count, 1)

    def test_unreviewed_withdrawn_wrong_package_and_unfixed_versions_are_rejected(self) -> None:
        """Never convert an untrusted advisory or an unrelated update into approval."""
        original = copy.deepcopy(self.advisory)
        for changes in (
            {'type': 'unreviewed'},
            {'github_reviewed_at': None},
            {'withdrawn_at': '2026-12-05'},
            {'ghsa_id': MINIMATCH},
            {'vulnerabilities': []},
        ):
            with (
                self.subTest(changes=changes),
                patch.object(inputs, 'fetch', side_effect=self.fetch),
            ):
                self.advisory = dict(original, **changes)
                with self.assertRaises(ValueError):
                    inputs.npm_reason(CROSS_SPAWN, 'cross-spawn', '7.1.0', '7.1.1')
        self.advisory = original
        for installed, fixed in (('7.1.1', '7.1.2'), ('7.1.0', '7.1.0'), ('7.1.0', '8.0.0')):
            with (
                self.subTest(installed=installed, fixed=fixed),
                patch.object(inputs, 'fetch', side_effect=self.fetch),
                self.assertRaises(ValueError),
            ):
                inputs.npm_reason(CROSS_SPAWN, 'cross-spawn', installed, fixed)

    def test_unfixed_advisory_does_not_hide_fixable_or_missing_coverage(self) -> None:
        """Keep the raw finding while evaluating explicit patch availability separately."""
        self.advisory['vulnerabilities'][0]['first_patched_version'] = None
        value = npm.admission_report(self.modules, request=self.fetch)

        self.assertEqual(value['result'], 'fail')
        self.assertEqual(value['admission_result'], 'fail')
        self.assertEqual(value['awaiting_upstream_fixes'][0]['id'], CROSS_SPAWN)
        self.assertEqual(value['blocking_findings'][0]['advisories'], [MINIMATCH])
        value = npm.admission_report(self.modules[:1], request=self.fetch)
        self.assertEqual(value['result'], 'fail')
        self.assertEqual(value['admission_result'], 'pass')
        self.assertTrue(value['findings'])
        del self.advisory['vulnerabilities'][0]['first_patched_version']
        with self.assertRaisesRegex(ReleaseError, 'patch availability'):
            npm.admission_report(self.modules[:1], request=self.fetch)

    def test_retained_scan_reports_npm_findings_when_osv_is_empty(self) -> None:
        """Report the npm advisory against the published Alloy UI inventory."""
        spec = importlib.util.spec_from_file_location(
            'retained', ROOT / 'scripts/security/security_audit.py'
        )
        retained = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(retained)
        actual_report = npm.admission_report

        def scan(items: list, **kwargs: object) -> dict:
            return actual_report(items, request=self.fetch, **kwargs)

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(npm, 'admission_report', side_effect=scan),
        ):
            root = Path(temporary)
            failures, errors = retained.dependency_scan(self.modules, 'alloy-ui-dependencies', root)
            report = json.loads((root / 'alloy-ui-dependencies-diagnostic.json').read_bytes())

        self.assertTrue(report['findings'])
        self.assertEqual(failures, ['alloy-ui-dependencies'])
        self.assertEqual(errors, [])


if __name__ == '__main__':
    unittest.main()
