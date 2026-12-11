"""Unpatched findings remain visible while independent, verifiable fixes can ship."""

import copy
import unittest
from unittest.mock import patch

from automation.dependencies import inputs
from lanrith.build.packages import go_security, remediation
from lanrith.contracts.release.release import ReleaseError, canonical
from tests.support.go_scanner import output


class RemediationPolicyTests(unittest.TestCase):
    """Exercise complete, fixed, incomplete and changing upstream patch evidence."""

    def setUp(self) -> None:
        """Bind the fixture to one exact installed module and reachable symbol."""
        self.package = {'ecosystem': 'Go', 'name': 'example.org/a/nested'}
        self.advisory = {
            'id': 'GO-2026-9999',
            'affected': [
                {
                    'package': self.package,
                    'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}]}],
                }
            ],
        }
        self.finding = {
            'osv': self.advisory['id'],
            'trace': [
                {
                    'module': 'example.org/a',
                    'package': 'example.org/a/nested/transport',
                    'function': 'Send',
                }
            ],
        }

    def scan(self, **kwargs: dict) -> dict:
        """Run the real shared gate with the complete protocol fixture."""
        return go_security.assess(
            output(findings=(self.finding,), advisories=(self.advisory,), **kwargs),
            mode='source',
            compiler='1.27.4',
        )

    def test_unfixed_symbol_is_preserved_with_exact_nested_owner_and_evidence(self) -> None:
        """A parent-module N/A cannot hide the actual affected nested module."""
        result = self.scan()

        self.assertEqual(result['admission_result'], 'pass')
        self.assertEqual(len(result['findings']), 1)
        self.assertEqual(result['blocking_findings'], [])
        record = result['awaiting_upstream_fixes'][0]
        self.assertEqual(record['query'], {'package': self.package, 'version': 'v1.3.0'})
        self.assertEqual(record['state'], 'awaiting-upstream-fix')
        self.assertEqual(record['advisory'], self.advisory)
        self.assertEqual(len(record['advisory_sha256']), 64)
        self.assertTrue(record['observed_at'])

    def test_new_published_fix_automatically_restores_the_block(self) -> None:
        """No permanent exception survives a feed gaining an available patch."""
        self.assertEqual(self.scan()['admission_result'], 'pass')
        self.advisory['affected'][0]['ranges'][0]['events'].append({'fixed': '1.3.1'})

        result = self.scan()

        self.assertEqual(result['admission_result'], 'fail')
        self.assertEqual(result['awaiting_upstream_fixes'], [])
        self.assertEqual(len(result['blocking_findings']), 1)

    def test_incomplete_wrong_package_and_withdrawn_evidence_never_allow(self) -> None:
        """Missing metadata is not proof that upstream has no fix."""
        variants = [
            {},
            {'ranges': []},
            {'ranges': [{'type': 'SEMVER', 'events': []}]},
            {'package': {'ecosystem': 'Go', 'name': 'foreign.example/a'}},
        ]
        original = copy.deepcopy(self.advisory)
        for affected in variants:
            self.advisory = copy.deepcopy(original)
            self.advisory['affected'] = [affected]
            with self.subTest(affected=affected), self.assertRaises(ReleaseError):
                self.scan()
        self.advisory = {**original, 'withdrawn': '2026-12-11T00:00:00Z'}
        with self.assertRaises(ReleaseError):
            self.scan()
        with self.assertRaisesRegex(ReleaseError, 'missing'):
            go_security.assess(output(findings=(self.finding,)), mode='source')

    def test_complete_scan_required_even_when_process_returned_zero(self) -> None:
        """JSON mode exits zero with vulnerabilities, so status alone never admits."""
        for raw in (b'', b'{}', output() + b'{', canonical({'config': {}})):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                go_security.assess(raw, mode='source')
        with self.assertRaisesRegex(ReleaseError, 'compiler'):
            self.scan(compiler='1.27.3')
        with self.assertRaises(ReleaseError):
            go_security.assess(output(mode='binary'), mode='source')

    def test_mixed_findings_keep_fixable_blockers_and_unfixed_evidence(self) -> None:
        """An unpatched advisory cannot hide a second advisory with a fix."""
        fixed = copy.deepcopy(self.advisory)
        fixed['id'] = 'GO-2026-9998'
        fixed['affected'][0]['ranges'][0]['events'].append({'fixed': '1.3.1'})
        result = go_security.assess(
            output(
                findings=(self.finding, {**self.finding, 'osv': fixed['id']}),
                advisories=(self.advisory, fixed),
            ),
            mode='source',
        )

        self.assertEqual(result['admission_result'], 'fail')
        self.assertEqual(result['blocking_findings'][0]['advisories'], [fixed['id']])
        self.assertEqual(result['awaiting_upstream_fixes'][0]['id'], self.advisory['id'])

    def test_real_scanner_repeated_advisories_are_allowed_but_conflicts_block(self) -> None:
        """Govulncheck repeats the same OSV record while traversing multiple packages."""
        raw = output(findings=(self.finding,), advisories=(self.advisory, self.advisory))
        self.assertEqual(go_security.assess(raw, mode='source')['admission_result'], 'pass')
        changed = {**self.advisory, 'summary': 'Changed during the same scan'}
        with self.assertRaisesRegex(ReleaseError, 'Conflicting'):
            go_security.assess(raw + canonical({'osv': changed}), mode='source')

    def test_nested_module_already_fixed_is_not_confused_with_an_unfixed_parent(self) -> None:
        """Use the actual nested SBOM version and retain proof for a false parent attribution."""
        self.advisory['affected'][0]['ranges'][0]['events'].append({'fixed': '1.3.0'})
        result = self.scan()

        self.assertEqual(result['admission_result'], 'pass')
        self.assertEqual(result['awaiting_upstream_fixes'], [])
        self.assertEqual(len(result['already_fixed_findings']), 1)
        self.assertEqual(result['already_fixed_findings'][0]['advisory'], self.advisory)
        self.advisory['affected'][0]['ranges'][0]['events'].append({'introduced': '1.3.0'})
        self.assertEqual(self.scan()['admission_result'], 'fail')

    def test_parent_namespace_finding_uses_the_advisory_module_version(self) -> None:
        """Nested helper wrappers must be resolved through the exact advisory owner."""
        self.advisory['affected'][0]['package'] = {'ecosystem': 'Go', 'name': 'example.org/a'}
        self.advisory['affected'][0]['ranges'][0]['events'].append({'fixed': '1.2.1'})
        result = self.scan()

        self.assertEqual(result['admission_result'], 'fail')
        self.assertEqual(result['blocking_findings'][0]['query']['version'], 'v1.2.0')
        self.assertEqual(
            result['module_attribution_corrections'][0]['advisory_owner'], 'example.org/a'
        )
        self.advisory['affected'][0]['ranges'][0]['events'][-1]['fixed'] = '1.2.0'
        self.assertEqual(self.scan()['admission_result'], 'pass')

    def test_source_feed_requires_explicit_absence_of_patched_versions(self) -> None:
        """Null is explicit; missing fields or incomplete affected coverage block."""
        value = {'ghsa_id': 'GHSA-w3gc-668g-rf8f', 'vulnerabilities': [{'patched_versions': None}]}
        self.assertTrue(remediation.source_unfixed(value))
        for rows in ([], [{}], [{'patched_versions': ''}], [{'patched_versions': '1.3.1'}]):
            with self.subTest(rows=rows):
                self.assertFalse(remediation.source_unfixed({**value, 'vulnerabilities': rows}))


class PartialGoPatchTests(unittest.TestCase):
    """Resolve only advisories genuinely fixed by a verified stable Go patch."""

    def test_remaining_inventory_advisory_does_not_cancel_resolved_fixes(self) -> None:
        """Reproduce the Go 1.26.12 inventory overlap that blocked overnight proposals."""
        with (
            patch.object(
                inputs, 'fetch_json', return_value=[{'version': 'go1.26.12', 'stable': True}]
            ),
            patch.object(
                inputs,
                'osv_queries',
                side_effect=[
                    [{'vulns': [{'id': 'GO-2026-7037'}, {'id': 'GO-2026-7038'}]}],
                    [{'vulns': [{'id': 'GO-2026-7038'}]}],
                ],
            ),
            patch.object(inputs, 'reason', return_value={'id': 'GO-2026-7037'}) as reason,
        ):
            selected, reasons = inputs.go_security_update('1.26.11', ['1.26'])

        self.assertEqual(selected, '1.26.12')
        self.assertEqual(reasons, [{'id': 'GO-2026-7037'}])
        reason.assert_called_once_with('GO-2026-7037', 'Go', 'stdlib', '1.26.11', '1.26.12')

    def test_no_new_verified_patch_does_not_invent_a_candidate(self) -> None:
        """The mandatory scanner decides applicability when the toolchain cannot advance."""
        with (
            patch.object(
                inputs, 'fetch_json', return_value=[{'version': 'go1.27.4', 'stable': True}]
            ),
            patch.object(inputs, 'osv_queries', return_value=[{'vulns': [{'id': 'GO-2026-9999'}]}]),
            patch.object(inputs, 'reason') as reason,
        ):
            self.assertEqual(inputs.go_security_update('1.27.4', ['1.27']), ('1.27.4', []))
        reason.assert_not_called()
