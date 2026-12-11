"""Retirement cannot hide scanner outages or an unsafe newest release."""

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.contracts.release.release import ReleaseError

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    'retained_security', ROOT / 'scripts/security/security_audit.py'
)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class RetainedSupportTests(unittest.TestCase):
    """Use authenticated inventories when assessing supported and retired releases."""

    def test_legacy_and_phase_b_binary_sets_follow_the_authenticated_inventory(self) -> None:
        """Derive both legacy and phase B binary sets from the authenticated inventory."""
        components = {'router-policy-helper': {'binary_sha256': {'router-policy-helper': 'a' * 64}}}

        legacy = audit.retained_binary_names(components)

        self.assertEqual(len(legacy), 10)
        self.assertNotIn('router-policy-profile', legacy)
        components['router-policy-helper']['binary_sha256']['router-policy-profile'] = 'b' * 64

        current = audit.retained_binary_names(components)

        self.assertEqual(current, legacy | {'router-policy-profile'})

    def test_an_unsafe_latest_release_cannot_retire_itself_or_an_older_release(self) -> None:
        """An unsafe latest release cannot retire itself or an older release."""
        newest = {
            'result': 'fail',
            'scanner_errors': [],
            'supported': True,
            'platform_version': '1.0.2',
        }
        older = {
            'result': 'fail',
            'scanner_errors': [],
            'supported': True,
            'platform_version': '1.0.1',
        }
        audit.support_decisions([(None, newest), (None, older)])

        self.assertTrue(newest['supported'])
        self.assertTrue(older['supported'])

    def test_a_fixed_new_release_retires_known_findings_but_keeps_unknown_coverage_blocking(
        self,
    ) -> None:
        """A fixed new release retires known findings but keeps unknown coverage blocking."""
        newest = {
            'result': 'pass',
            'scanner_errors': [],
            'supported': True,
            'platform_version': '1.0.3',
        }
        vulnerable = {
            'result': 'fail',
            'scanner_errors': [],
            'supported': True,
            'platform_version': '1.0.2',
        }
        unavailable = {
            'result': 'fail',
            'scanner_errors': ['alloy-embedded-java'],
            'supported': True,
            'platform_version': '1.0.1',
        }
        with tempfile.TemporaryDirectory() as temporary:
            audit.support_decisions(
                [(None, newest), (Path(temporary), vulnerable), (None, unavailable)]
            )

        self.assertFalse(vulnerable['supported'])
        self.assertEqual(vulnerable['result'], 'fail')
        self.assertEqual(vulnerable['superseded_by'], '1.0.3')
        self.assertTrue(unavailable['supported'])

    def test_dependency_findings_are_distinguished_from_service_or_schema_failure(self) -> None:
        """Dependency findings are distinguished from service or schema failure."""
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary)
            for name in ('pam-dependencies', 'alloy-embedded-java', 'alloy-ui-dependencies'):
                scanner = (
                    audit.npm_advisories if name == 'alloy-ui-dependencies' else audit.advisories
                )
                failures, errors = [], []
                with patch.object(
                    scanner,
                    'admission_report' if name == 'alloy-ui-dependencies' else 'report',
                    return_value={
                        'findings': [{'query': {'commit': 'a' * 40}, 'advisories': ['CVE-test']}],
                        'blocking_findings': [{'advisories': ['CVE-test']}],
                    },
                ):
                    audit.dependency_scan([{}], name, destination, failures, errors)

                self.assertEqual(failures, [name])
                self.assertEqual(errors, [])
                failures, errors = [], []
                with patch.object(
                    scanner,
                    'admission_report' if name == 'alloy-ui-dependencies' else 'report',
                    side_effect=ReleaseError('Incomplete advisory coverage'),
                ):
                    audit.dependency_scan([{}], name, destination, failures, errors)

                self.assertEqual(failures, [name])
                self.assertEqual(errors, [name])
