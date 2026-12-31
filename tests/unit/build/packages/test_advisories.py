"""Malformed responses and missing Git dependency coverage fail security admission."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.build.packages import advisories, published
from lanrith.contracts.release.release import ReleaseError
from scripts.build import custom_packages
from scripts.security import security_audit


class AdvisoryTests(unittest.TestCase):
    """Recheck advisory applicability and coverage against retained package sources."""

    def test_tayga_fixes_apply_only_to_the_release_that_records_them(self) -> None:
        """Retained builds cannot inherit the current TAYGA release's fixes."""
        feed = [
            {'ghsa_id': identity, 'vulnerabilities': [{'patched_versions': '0.9.7'}]}
            for identity in ('GHSA-gpxq-j6rf-wcw5', 'GHSA-jw75-v248-rq8f')
        ]
        unfixed = {'ghsa_id': 'GHSA-unfixed', 'vulnerabilities': [{'patched_versions': None}]}
        feed.append(unfixed)
        pins = json.loads(published.LOCK.read_bytes())
        pins['vpp'] = {}

        with patch.object(custom_packages, '_advisory_feed', side_effect=[[], feed]):
            reports = custom_packages.upstream_reviews(pins, Path())

        self.assertEqual(reports['tayga-internal']['awaiting_upstream_fixes'], [unfixed])
        for report, expected in (
            (reports['tayga-internal'], []),
            ({}, ['native-upstream-advisory']),
        ):
            components = {'vpp': {}, 'tayga-internal': report}
            failures, waiting = [], []
            responses = [SimpleNamespace(stdout='[]'), SimpleNamespace(stdout=json.dumps(feed))]

            with patch.object(security_audit, '_run', side_effect=responses):
                security_audit.native_advisories(components, failures, waiting)

            self.assertEqual(failures, expected)
            self.assertEqual(waiting, [unfixed])

        feed[0]['vulnerabilities'][0]['patched_versions'] = '0.9.8'
        with (
            patch.object(custom_packages, '_advisory_feed', side_effect=[[], feed]),
            self.assertRaises(ReleaseError),
        ):
            custom_packages.upstream_reviews(pins, Path())

    def test_retained_source_coverage_rechecks_the_required_fix_not_only_the_id(self) -> None:
        """Recheck the fixed source version when evaluating a retained advisory."""
        feed = [{'ghsa_id': 'GHSA-example', 'vulnerabilities': [{'patched_versions': 'v0.9.0'}]}]
        fixes = {'GHSA-example': [{'fixed_tag': 'v0.9.0', 'fixed_commit': 'a' * 40}]}

        self.assertTrue(advisories.source_coverage(feed, fixes))
        feed[0]['vulnerabilities'][0]['patched_versions'] = 'v0.11.0'

        with self.assertRaises(ReleaseError):
            advisories.source_coverage(feed, fixes)
        with self.assertRaises(ReleaseError):
            advisories.source_coverage(feed, {})

    def test_git_dependencies_get_both_package_and_commit_coverage(self) -> None:
        """Require package and commit coverage for dependencies obtained from Git."""
        queries = advisories.cargo_queries(
            {
                'package': [
                    {'name': 'local-source', 'version': '0.1.0'},
                    {
                        'name': 'registry-dependency',
                        'version': '1.0.0',
                        'source': 'registry+https://example.invalid',
                    },
                    {
                        'name': 'git-dependency',
                        'version': '2.0.0',
                        'source': 'git+https://example.invalid/source#' + 'a' * 40,
                    },
                ]
            }
        )

        self.assertEqual(len(queries), 3)
        self.assertEqual(queries[-1], {'commit': 'a' * 40})
        with self.assertRaises(ReleaseError):
            advisories.cargo_queries(
                {'package': [{'name': 'dependency', 'version': '1', 'source': 'git+floating'}]}
            )

    def test_errors_truncation_pagination_and_findings_are_not_clean_results(self) -> None:
        """Errors truncation pagination and findings are not clean results."""
        queries = [
            {'package': {'ecosystem': 'Maven', 'name': 'example:component'}, 'version': '1.0.0'}
        ]
        for value in (
            {'results': []},
            {'results': [{'error': 'unavailable'}]},
            {'results': [{'next_page_token': 'more'}]},
            {'results': [{'vulns': False}]},
            {'results': [{'vulns': [{'id': 'EXAMPLE-1'}]}]},
        ):
            with (
                self.subTest(value=value),
                patch(
                    'lanrith.build.https.HTTPSRequest.open',
                    return_value=io.BytesIO(json.dumps(value).encode()),
                ),
                self.assertRaises(ReleaseError),
            ):
                advisories.assess(queries)
        with patch(
            'lanrith.build.https.HTTPSRequest.open', return_value=io.BytesIO(b'{"results":[{}]}')
        ):
            self.assertEqual(len(advisories.assess(queries)), 64)

    def test_diagnostic_retains_query_coverage_advisory_ids_and_ranges(self) -> None:
        """Diagnostic retains query coverage advisory IDS and ranges."""
        queries = [{'package': {'ecosystem': 'npm', 'name': 'synthetic'}, 'version': '1.0.0'}]
        vulnerability = {
            'id': 'OSV-SYNTHETIC-1',
            'affected': [
                {
                    'package': {'ecosystem': 'npm', 'name': 'synthetic'},
                    'ranges': [
                        {'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '1.0.1'}]}
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / 'diagnostic.json'
            response = {'results': [{'vulns': [{'id': vulnerability['id']}]}]}

            with (
                patch(
                    'lanrith.build.https.HTTPSRequest.open',
                    side_effect=(
                        io.BytesIO(json.dumps(response).encode()),
                        io.BytesIO(json.dumps(vulnerability).encode()),
                    ),
                ),
                self.assertRaises(ReleaseError),
            ):
                advisories.assess(queries, diagnostic=record)

            value = json.loads(record.read_text())

            self.assertEqual(value['result'], 'fail')
            self.assertEqual(value['query_count'], 1)
            self.assertEqual(value['queries'], queries)
            self.assertEqual(value['advisory_ids'], ['OSV-SYNTHETIC-1'])
            self.assertTrue(value['advisory_details_complete'])
            self.assertEqual(
                value['advisories'][0]['affected'][0]['ranges'][0]['events'][-1], {'fixed': '1.0.1'}
            )
            self.assertEqual(record.stat().st_mode & 0o777, 0o600)

    def test_report_keeps_findings_available_to_the_retained_release_scanner(self) -> None:
        """Report keeps findings available to the retained release scanner."""
        queries = [{'package': {'ecosystem': 'npm', 'name': 'synthetic'}, 'version': '1.0.0'}]
        response = {'results': [{'vulns': [{'id': 'OSV-SYNTHETIC-1'}]}]}
        with patch(
            'lanrith.build.https.HTTPSRequest.open',
            return_value=io.BytesIO(json.dumps(response).encode()),
        ):
            value = advisories.report(queries)

        self.assertEqual(
            value['findings'], [{'query': queries[0], 'advisories': ['OSV-SYNTHETIC-1']}]
        )
        self.assertEqual(len(value['feed_sha256']), 64)
        with (
            patch(
                'lanrith.build.https.HTTPSRequest.open',
                return_value=io.BytesIO(json.dumps(response).encode()),
            ),
            self.assertRaises(ReleaseError),
        ):
            advisories.assess(queries)

    def test_report_rejects_malformed_or_paginated_coverage_instead_of_known_findings(self) -> None:
        """Report rejects malformed or paginated coverage instead of known findings."""
        for response in (
            {'results': [{'vulns': [{'id': False}]}]},
            {'results': [{'next_page_token': 'more'}]},
        ):
            with (
                self.subTest(response=response),
                patch(
                    'lanrith.build.https.HTTPSRequest.open',
                    return_value=io.BytesIO(json.dumps(response).encode()),
                ),
                self.assertRaises(ReleaseError),
            ):
                advisories.report([{'commit': 'a' * 40}])

    def test_advisory_detail_failure_is_recorded_without_leaking_transport_details(self) -> None:
        """Advisory detail failure is recorded without leaking transport details."""
        queries = [{'package': {'ecosystem': 'npm', 'name': 'synthetic'}, 'version': '1.0.0'}]
        response = {'results': [{'vulns': [{'id': 'OSV-SYNTHETIC-1'}]}]}
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / 'diagnostic.json'

            with (
                patch(
                    'lanrith.build.https.HTTPSRequest.open',
                    side_effect=(
                        io.BytesIO(json.dumps(response).encode()),
                        OSError('private proxy credential'),
                    ),
                ),
                self.assertRaises(ReleaseError),
            ):
                advisories.assess(queries, diagnostic=record)

            value = json.loads(record.read_text())

            self.assertFalse(value['advisory_details_complete'])
            self.assertEqual(
                value['advisories'],
                [{'id': 'OSV-SYNTHETIC-1', 'result': 'error', 'error': 'OSError'}],
            )
            self.assertNotIn('private proxy credential', record.read_text())

    def test_clean_and_transport_diagnostics_are_bounded_and_do_not_expose_errors(self) -> None:
        """Clean and transport diagnostics are bounded and do not expose errors."""
        queries = [{'commit': 'a' * 40}]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            clean = root / 'clean.json'
            with patch(
                'lanrith.build.https.HTTPSRequest.open',
                return_value=io.BytesIO(b'{"results":[{}]}'),
            ):
                advisories.assess(queries, diagnostic=clean)

            self.assertEqual(json.loads(clean.read_text())['result'], 'pass')
            failed = root / 'failed.json'

            with (
                patch(
                    'lanrith.build.https.HTTPSRequest.open',
                    side_effect=OSError('private credential detail'),
                ),
                self.assertRaises(OSError),
            ):
                advisories.assess(queries, diagnostic=failed)

            value = json.loads(failed.read_text())

            self.assertEqual(value['result'], 'error')
            self.assertEqual(value['error'], 'OSError')
            self.assertNotIn('private credential detail', failed.read_text())
