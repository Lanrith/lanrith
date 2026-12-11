"""Exporter dependency fixes must reach the scheduled resolver, reviewer and actual build."""

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from automation.common import MaintenanceError, canonical
from automation.dependencies import embedded_go, inputs, published_go
from automation.review import proposal
from lanrith.build.packages import go_pins
from lanrith.contracts.release.release import ReleaseError
from tests.unit.build.packages import test_embedded_go

ROOT = Path(__file__).resolve().parents[4]
EXPORTERS = ('node-exporter', 'chrony-exporter')
MODULE = 'golang.org/x/net'


class ExporterDependencyTests(unittest.TestCase):
    """Keep exporter pins in the same authenticated update path as embedded Alloy pins."""

    def test_published_findings_require_a_demonstrably_fixed_exporter_pin(self) -> None:
        """The retained-release comparison accepts only a fix confirmed by both OSV queries."""
        identity = 'GO-2026-9999'
        previous = json.loads((ROOT / 'build-inputs.json').read_bytes())
        for component in EXPORTERS:
            observed = [(identity, MODULE, 'v0.60.0')]
            old = {'vulns': [{'id': identity}]}
            for selected, blocked in (({}, False), (old, True)):
                with patch.object(published_go, 'osv_queries', return_value=[old, selected]):
                    result = published_go.covered(
                        'prometheus-' + component, observed, ROOT, previous
                    )
                self.assertEqual(bool(result), blocked)

            with patch.object(published_go, 'osv_queries', return_value=[{}, {}]):
                self.assertTrue(
                    published_go.covered('prometheus-' + component, observed, ROOT, previous)
                )

    def test_build_applies_only_existing_exporter_dependencies(self) -> None:
        """Each exporter uses its own complete pin set and never gains Alloy dependencies."""
        for component in EXPORTERS:
            worker = test_embedded_go.EmbeddedWorkerPinsTests()
            worker.setUp()
            worker.pins = {MODULE: worker.pins[MODULE]}
            worker.manifest['Require'] = [{'Path': MODULE, 'Version': 'v0.60.0'}]
            go_pins.apply(Path('/fixture'), worker.pins, worker.command, profile=component)

            resolution = [args for args, _ in worker.calls if args[1] == 'get']
            self.assertEqual(
                resolution, [('go', 'get', MODULE + '@' + worker.pins[MODULE]['version'])]
            )
            for attack in ('missing', 'replacement', 'downgrade'):
                worker.calls.clear()
                worker.manifest = {'Require': [{'Path': MODULE, 'Version': 'v0.60.0'}]}
                if attack == 'missing':
                    worker.manifest['Require'] = []
                elif attack == 'replacement':
                    worker.manifest['Replace'] = [{'Old': {'Path': MODULE}}]
                else:
                    worker.manifest['Require'][0]['Version'] = 'v99.0.0'
                with (
                    self.subTest(component=component, attack=attack),
                    self.assertRaises(ReleaseError),
                ):
                    go_pins.apply(Path('/fixture'), worker.pins, worker.command, profile=component)
                self.assertFalse(any(args[1] == 'get' for args, _ in worker.calls))

    def test_exporter_profile_cannot_add_other_modules_or_accept_unknown_builders(self) -> None:
        """A candidate cannot expand the trusted dependency coverage through data."""
        alloy = json.loads((ROOT / 'builders/alloy/source.json').read_bytes())['security_modules']
        for profile in (*EXPORTERS, 'unreviewed'):
            with self.subTest(profile=profile), self.assertRaises(ReleaseError):
                go_pins.validate(alloy, profile=profile)

    def test_schedule_discovers_exporter_fixes_and_advances_each_local_revision(self) -> None:
        """The real resolver queries both exporters and retains their independently reviewed fix."""
        advisory = {
            'id': 'GO-2026-9999',
            'affected': [
                {
                    'package': {'ecosystem': 'Go', 'name': MODULE},
                    'ranges': [
                        {'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '0.64.0'}]}
                    ],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            before = {}
            for component in ('alloy', *EXPORTERS):
                value = json.loads((ROOT / 'builders' / component / 'source.json').read_bytes())
                if component in EXPORTERS:
                    value['security_modules'][MODULE]['version'] = 'v0.60.0'
                before[component] = copy.deepcopy(value)
                path = root / 'builders' / component / 'source.json'
                path.parent.mkdir(parents=True)
                path.write_bytes(canonical(value))
            fixed = json.loads((ROOT / 'builders/node-exporter/source.json').read_bytes())[
                'security_modules'
            ][MODULE]
            record = {
                'id': advisory['id'],
                'package': MODULE,
                'installed': 'v0.60.0',
                'fixed': 'v0.64.0',
            }
            reasons = []
            with (
                patch.object(inputs, 'go_security_update', side_effect=lambda v, _b: (v, [])),
                patch.object(
                    embedded_go, 'osv_queries', return_value=[{'vulns': [{'id': advisory['id']}]}]
                ) as query,
                patch.object(embedded_go, 'fetch_json', return_value=advisory),
                patch.object(inputs, 'reason', return_value=record),
                patch.object(
                    embedded_go.go_dependencies,
                    'verified_download',
                    return_value={'Sum': fixed['sum'], 'GoModSum': fixed['go_mod_sum']},
                ),
                patch.object(embedded_go.go_dependencies, 'validate') as validate,
            ):
                proposal.update_builder_go_inputs(
                    root,
                    {'go_branches': ['1.26', '1.27'], 'automatic_minor_security_updates': True},
                    reasons,
                )

            self.assertEqual(query.call_count, len(EXPORTERS))
            self.assertEqual(validate.call_count, len(EXPORTERS))
            self.assertEqual(reasons, [record, record])
            for component in EXPORTERS:
                value = json.loads((root / 'builders' / component / 'source.json').read_bytes())
                prefix, _, revision = before[component]['package_version'].rpartition('+lanrith')
                self.assertEqual(value['security_modules'][MODULE], fixed)
                self.assertEqual(
                    value['package_version'], prefix + '+lanrith' + str(int(revision) + 1)
                )
                self.assertEqual(value['commit'], before[component]['commit'])

    def test_independent_review_requires_fixed_module_evidence_and_one_package_revision(
        self,
    ) -> None:
        """Data-only exporter PRs cannot change source or hide a missing package revision."""
        policy = json.loads((ROOT / 'security/update-policy.json').read_bytes())
        for component in EXPORTERS:
            path = 'builders/' + component + '/source.json'
            before = json.loads((ROOT / path).read_bytes())
            before['security_modules'][MODULE]['version'] = 'v0.60.0'
            after = json.loads((ROOT / path).read_bytes())
            prefix, _, revision = before['package_version'].rpartition('+lanrith')
            after['package_version'] = prefix + '+lanrith' + str(int(revision) + 1)

            def review(value: dict, path: str = path, before: dict = before) -> None:
                inputs.validate_changes(
                    inputs.DependencyRevision(
                        {path: canonical(before)}, lambda _p: canonical(before)
                    ),
                    inputs.DependencyRevision(
                        {path: canonical(value)}, lambda _p: canonical(value)
                    ),
                    [],
                    policy,
                )

            with patch.object(embedded_go, 'validate') as validate:
                review(after)
            validate.assert_called_once_with(
                before['security_modules'],
                after['security_modules'],
                [],
                allow_minor=True,
                profile=component,
            )
            for attack in ('revision', 'source', 'unrelated-revision'):
                changed = copy.deepcopy(after)
                if attack == 'revision':
                    changed['package_version'] = before['package_version']
                elif attack == 'source':
                    changed['commit'] = 'a' * 40
                else:
                    changed['security_modules'] = before['security_modules']
                with (
                    self.subTest(component=component, attack=attack),
                    patch.object(embedded_go, 'validate'),
                    self.assertRaises(MaintenanceError),
                ):
                    review(changed)
