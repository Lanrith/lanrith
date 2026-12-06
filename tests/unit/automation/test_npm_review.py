"""Existing npm security fixes can be proposed without granting automatic approval."""

from __future__ import annotations

import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import patch

from automation.common import MaintenanceError, canonical
from automation.dependencies import inputs
from automation.release import evidence
from automation.review import controller as review
from automation.review import proposal

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Unpack

    from lanrith.contracts.process import RunOptions
    from tests.support.automation import GitHubRequestOptions


ROOT = Path(__file__).resolve().parents[3]
BASE, HEAD, PRODUCER = 'a' * 40, 'b' * 40, 'c' * 40
UI_PATCH = 'builders/alloy/ui-dependencies.patch'


class NpmReviewTests(unittest.TestCase):
    """Exercise human and automatic review of npm security updates."""

    def setUp(self) -> None:
        """Build a pinned package, lockfile and advisory for a transitive undici update."""
        self.policy = json.loads((ROOT / 'security/update-policy.json').read_text())
        self.policy['mode'] = 'enforce'
        self.policy['automatic_minor_security_updates'] = False
        self.package = {'scripts': {'build': 'vite build'}, 'devDependencies': {'jsdom': '29.0.1'}}
        self.old = {
            'lockfileVersion': 3,
            'packages': {
                '': {'devDependencies': self.package['devDependencies']},
                'node_modules/jsdom': {'version': '29.0.1', 'dependencies': {'undici': '^7.25.0'}},
                'node_modules/undici': {
                    'version': '7.29.1',
                    'resolved': 'old',
                    'integrity': 'old',
                    'dev': True,
                    'engines': {'node': '>=20.18.1'},
                },
            },
        }
        self.new = copy.deepcopy(self.old)
        self.new['packages']['node_modules/undici'].update(
            version='7.30.1',
            resolved='https://registry.npmjs.org/undici/-/undici-7.30.1.tgz',
            integrity='sha512-reviewed',
        )
        self.reason = {
            'id': 'GHSA-xjj6-f33q-929c',
            'type': 'security-fix',
            'package': 'undici',
            'ecosystem': 'npm',
            'installed': '7.29.1',
            'fixed': '7.30.1',
            'source': 'https://api.osv.dev/v1/vulns/GHSA-xjj6-f33q-929c',
            'evidence_sha256': 'd' * 64,
        }

    def validate(
        self,
        *,
        package: dict | None = None,
        lock: dict | None = None,
        reasons: list[dict] | None = None,
    ) -> bool:
        """Validate the candidate lockfile against the pinned registry and advisory responses."""
        selected = self.new if lock is None else lock
        dist = {
            k: self.new['packages']['node_modules/undici'][k] for k in ('resolved', 'integrity')
        }
        with patch.object(
            inputs,
            'fetch_json',
            return_value={'dist': {'tarball': dist['resolved'], 'integrity': dist['integrity']}},
        ):
            return inputs.validate_npm_manifests(
                (canonical(self.package), canonical(self.old)),
                (canonical(self.package if package is None else package), canonical(selected)),
                [self.reason] if reasons is None else reasons,
                self.policy,
            )

    def test_transitive_minor_fix_requires_human_without_adding_a_direct_dependency(self) -> None:
        """Require review for an undici minor update and preserve devDependencies."""
        self.assertTrue(self.validate())
        self.assertNotIn('undici', self.package['devDependencies'])

    def test_opted_in_advisory_bound_minor_needs_no_human_and_no_new_dependency(self) -> None:
        """Allow an opted-in advisory fix to keep the same direct dependencies."""
        self.policy['automatic_minor_security_updates'] = True

        self.assertFalse(self.validate())
        self.assertNotIn('undici', self.package['devDependencies'])
        self.assertTrue(self.inspect(requires_human=False)['eligible'])
        self.assertFalse(self.inspect(requires_human=True)['eligible'])

    def test_opted_in_minor_still_rejects_unrelated_or_unverified_changes(self) -> None:
        """An opt-in policy still rejects unrelated edits and unverified registry details."""
        self.policy['automatic_minor_security_updates'] = True

        with self.assertRaises(MaintenanceError):
            self.validate(reasons=[])
        lock = copy.deepcopy(self.new)
        lock['packages']['node_modules/jsdom'].update(version='29.0.2')

        with self.assertRaises(MaintenanceError):
            self.validate(lock=lock)

    def test_automatic_scope_stays_approved_packages_on_the_same_patch_line(self) -> None:
        """Automatic patch updates stay within the approved package and version line."""
        for name, before, after, manual in (
            ('vite', '7.3.5', '7.3.7', False),
            ('vite', '7.3.5', '7.4.1', True),
            ('undici', '7.30.0', '7.30.1', True),
        ):
            with self.subTest(name=name, after=after):
                self.assertIs(inputs.npm_requires_human(name, before, after, self.policy), manual)
        for after in ('7.29.0', '7.29.1', '8.0.0', '7.30.1-rc.1', 'latest'):
            with self.subTest(after=after), self.assertRaises(MaintenanceError):
                inputs.npm_requires_human('undici', '7.29.1', after, self.policy)

    def test_unapproved_package_still_needs_its_own_exact_security_reason(self) -> None:
        """Require an advisory for the exact unapproved package being changed."""
        for reasons in (
            [],
            [dict(self.reason, fixed='7.30.0')],
            [dict(self.reason, package='other')],
        ):
            with self.subTest(reasons=reasons), self.assertRaises(MaintenanceError):
                self.validate(reasons=reasons)

    def test_advisory_key_order_is_stable_but_content_changes_block_review(self) -> None:
        """Bind the evidence digest to advisory values regardless of key order."""
        advisory = {'id': self.reason['id'], 'modified': '2026-10-23T22:30:05Z', 'affected': []}

        raw = json.dumps(advisory).encode()
        reordered = canonical(dict(reversed(list(advisory.items()))))
        changed = canonical(dict(advisory, modified='2026-10-24T06:00:00Z'))

        self.assertNotEqual(raw, reordered)
        with (
            patch.object(inputs, 'fetch', side_effect=[raw, reordered, changed]),
            patch.object(
                inputs, 'osv_queries', return_value=[{'vulns': [{'id': self.reason['id']}]}, {}]
            ),
        ):
            reason = inputs.reason(self.reason['id'], 'npm', 'undici', '7.29.1', '7.30.1')
            inputs.validate_reason(reason)

            with self.assertRaisesRegex(MaintenanceError, 'Advisory evidence changed'):
                inputs.validate_reason(reason)

    def test_resolver_restores_direct_set_and_unrelated_caret_updates(self) -> None:
        """Restore direct dependencies and unrelated versions after the security update."""
        original = copy.deepcopy(self.old)
        original['packages']['node_modules/undici']['version'] = '7.29.0'
        before = canonical(self.package), canonical(self.old)
        upstream = {'package.json': before[0], 'package-lock.json': canonical(original)}
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            ui = fixture / 'internal/web/ui'
            ui.mkdir(parents=True)
            for name, raw in upstream.items():
                (ui / name).write_bytes(raw)
            subprocess.run(['/usr/bin/git', 'init', '-q', str(fixture)], check=True)
            subprocess.run(['/usr/bin/git', 'add', 'internal'], cwd=fixture, check=True)
            (ui / 'package-lock.json').write_bytes(before[1])
            existing_patch = subprocess.check_output(['/usr/bin/git', 'diff'], cwd=fixture)
        calls = []
        expected_package = copy.deepcopy(self.package)
        if 'overrides' in expected_package:
            expected_package['overrides']['undici'] = '7.30.1'

        def run(*args: str, **kwargs: Unpack[RunOptions]) -> subprocess.CompletedProcess:
            if args[0] != 'npm':
                self.assertEqual(args[0], 'git')
                return subprocess.run(['/usr/bin/git', *args[1:]], check=True, **kwargs)
            calls.append(args)
            self.assertIn('--ignore-scripts', args)
            self.assertIn('--package-lock-only', args)
            ui = kwargs['cwd']
            if len(calls) == 1:
                self.assertIn('undici@7.30.1', args)
                package, lock = (
                    json.loads((ui / 'package.json').read_bytes()),
                    copy.deepcopy(self.new),
                )
                self.assertEqual(package, expected_package)
                package['devDependencies']['undici'] = '7.30.1'
                lock['packages']['']['devDependencies'] = package['devDependencies']
                lock['packages']['node_modules/jsdom']['version'] = '29.0.9'
                (ui / 'package.json').write_bytes(canonical(package))
                (ui / 'package-lock.json').write_bytes(canonical(lock))
            else:
                self.assertEqual(json.loads((ui / 'package.json').read_bytes()), expected_package)
                self.assertEqual(json.loads((ui / 'package-lock.json').read_bytes()), self.new)
            return subprocess.CompletedProcess(args, 0, b'', b'')

        advisory = {
            'affected': [
                {
                    'package': {'name': 'undici'},
                    'ranges': [{'events': [{'fixed': '7.30.1'}, {'fixed': '8.12.2'}]}],
                }
            ]
        }
        metadata = {
            'dist': {
                'tarball': self.new['packages']['node_modules/undici']['resolved'],
                'integrity': self.new['packages']['node_modules/undici']['integrity'],
            }
        }
        # Queries are sorted by package identity: jsdom first, then undici.
        with (
            patch.object(inputs, 'ui_manifests', return_value=before),
            patch.object(
                proposal,
                'contents',
                side_effect=lambda _repo, path, _sha: upstream[path.rsplit('/', 1)[-1]],
            ),
            patch.object(
                proposal.npm_advisories,
                'report',
                side_effect=[
                    {
                        'findings': [
                            {
                                'query': {'package': {'name': 'undici'}, 'version': '7.29.1'},
                                'advisories': [self.reason['id']],
                                'source': 'osv',
                            }
                        ]
                    },
                    {'findings': []},
                ],
            ),
            patch.object(proposal, 'fetch_json', return_value=advisory),
            patch.object(inputs, 'reason', return_value=self.reason),
            patch.object(inputs, 'fetch_json', return_value=metadata),
            patch.object(proposal, 'run', side_effect=run),
            patch.object(proposal.npm_toolchain, 'environment', return_value={'PATH': '/reviewed'}),
        ):
            result, reasons = proposal.npm_updates(
                {'commit': PRODUCER}, existing_patch, self.policy
            )

        self.assertEqual(len(calls), 2)
        self.assertEqual(reasons, [self.reason])
        self.assertIn(b'+      "version": "7.30.1"', result)
        self.assertIn(b'-      "version": "7.29.0"', result)

    def test_manual_candidate_cannot_change_scripts_graph_hooks_or_registry_identity(self) -> None:
        """Reject changes to install scripts, dependency edges or the registry."""
        for attack in (
            'script',
            'direct-addition',
            'graph',
            'hook',
            'registry',
            'integrity',
            'unrelated',
        ):
            package, lock = copy.deepcopy(self.package), copy.deepcopy(self.new)
            entry = lock['packages']['node_modules/undici']
            if attack == 'script':
                package['scripts']['build'] = 'unreviewed-command'
            elif attack == 'direct-addition':
                package['devDependencies']['undici'] = '7.30.1'
            elif attack == 'graph':
                lock['packages']['node_modules/new-package'] = {'version': '1.0.0'}
            elif attack == 'hook':
                entry['hasInstallScript'] = True
            elif attack == 'registry':
                entry['resolved'] = 'https://example.test/payload.tgz'
            elif attack == 'integrity':
                entry['integrity'] = 'sha512-tampered'
            else:
                lock['packages']['node_modules/jsdom']['version'] = '29.0.2'
            with self.subTest(attack=attack), self.assertRaises(MaintenanceError):
                self.validate(package=package, lock=lock)

    def inspect(self, *, requires_human: bool) -> dict:
        """Run the reviewer against a candidate with the supplied human-review classification."""
        record = evidence.candidate(
            evidence.ProposalSource('Lanrith/lanrith', BASE, canonical(self.policy)),
            evidence.ChangedInputs({UI_PATCH: b'old'}, {UI_PATCH: b'new'}),
            [self.reason],
            PRODUCER,
            requires_human=requires_human,
        )
        pr = {
            'state': 'open',
            'draft': False,
            'number': 12,
            'html_url': 'https://github.com/Lanrith/lanrith/pull/12',
            'base': {'sha': BASE, 'ref': 'main'},
            'head': {
                'sha': HEAD,
                'ref': self.policy['proposal_branch'],
                'repo': {'full_name': 'Lanrith/lanrith'},
            },
            'user': {
                'login': self.policy['proposer_login'],
                'type': 'Bot',
                'id': self.policy['proposer_user_id'],
            },
        }

        def api(endpoint: str) -> dict:
            if '/pulls/' in endpoint:
                return pr
            if endpoint.endswith('/commits/main'):
                return {'sha': BASE}
            return {'merge_base_commit': {'sha': BASE}}

        def contents(_repo: str, name: str, revision: str) -> bytes:
            if name == 'security/update-policy.json':
                return canonical(self.policy)
            if name == evidence.CANDIDATE:
                return canonical(record)
            if name == UI_PATCH:
                return b'old' if revision == BASE else b'new'
            return b'{}'

        def manifests(_pin: dict, raw: bytes) -> tuple:
            return canonical(self.package), canonical(self.old if raw == b'old' else self.new)

        metadata = {
            'dist': {
                'tarball': self.new['packages']['node_modules/undici']['resolved'],
                'integrity': self.new['packages']['node_modules/undici']['integrity'],
            }
        }
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(review, 'api', side_effect=api),
            patch.object(
                review,
                'pages',
                return_value=[
                    {'filename': UI_PATCH, 'status': 'modified'},
                    {'filename': evidence.CANDIDATE, 'status': 'added'},
                ],
            ),
            patch.object(review, 'contents', side_effect=contents),
            patch.object(review, 'validate_reasons'),
            patch.object(review, 'validation_runs', return_value=[{'run_id': 123}]),
            patch.object(inputs, 'ui_manifests', side_effect=manifests),
            patch.object(inputs, 'fetch_json', return_value=metadata),
        ):
            result, _ = review.inspect(
                'Lanrith/lanrith', 12, PRODUCER, Path(temporary) / 'decision.json'
            )
        return result

    def test_reviewer_derives_human_requirement_and_detects_forged_auto_classification(
        self,
    ) -> None:
        """Derive the reviewer from evidence and reject forged automatic classifications."""
        manual = self.inspect(requires_human=True)

        self.assertFalse(manual['eligible'])
        self.assertEqual(manual['findings'], [inputs.HUMAN_NPM_REVIEW])
        self.assertTrue(manual['input_validation'])

        forged = self.inspect(requires_human=False)

        self.assertFalse(forged['eligible'])
        self.assertIn('misclassified', forged['findings'][0])

    def test_manual_decision_cannot_submit_an_app_approval_even_when_enabled(self) -> None:
        """A decision requiring human review must never submit an approval as the app."""
        record = self.inspect(requires_human=True)
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(review, 'inspect', return_value=(record, self.policy)),
            patch.object(review, 'api') as api,
        ):
            target = Path(temporary) / 'decision.json'
            evidence.write(target, record)

            with self.assertRaises(MaintenanceError):
                review.approve('Lanrith/lanrith', 12, target, PRODUCER, 'true')
            api.assert_not_called()

    def test_manual_admission_requires_qualification_and_rejects_extra_findings(self) -> None:
        """Require qualification and findings to match the reviewed manual change."""

        def check_admission(attack: str) -> None:
            record = self.inspect(requires_human=True)
            if attack == 'extra-finding':
                record['findings'].append('Advisory evidence changed.')
            elif attack == 'forged-classification':
                record['candidate']['requires_human'] = False
            pr = {
                'head': {
                    'ref': self.policy['proposal_branch'],
                    'repo': {'full_name': 'Lanrith/lanrith'},
                },
                'base': {'ref': 'main', 'sha': BASE},
            }
            writes = []

            def api(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict:
                if kwargs.get('method'):
                    writes.append(kwargs['payload'])
                    return {'id': 99, 'app': {'id': self.policy['reviewer_app_id']}}
                if '/check-runs?' in endpoint:
                    return {'total_count': 0, 'check_runs': []}
                return pr

            with (
                self.subTest(attack=attack),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(review, 'inspect', return_value=(record, self.policy)),
                patch.object(review, 'api', side_effect=api),
                patch.object(review, 'pages', return_value=[{'filename': UI_PATCH}]),
                patch.object(
                    review,
                    'validation_runs',
                    side_effect=(
                        MaintenanceError('Qualification failed.')
                        if attack == 'failed-validation'
                        else None
                    ),
                    return_value=[{'run_id': 123}],
                ) as validation,
            ):
                result = review.admission(
                    review.PullRequest(repo='Lanrith/lanrith', number=12),
                    decision_path=Path(temporary) / 'decision.json',
                    reviewer_source=PRODUCER,
                    app_id=self.policy['reviewer_app_id'],
                )

                self.assertEqual(
                    result['admission_check']['conclusion'],
                    'success' if attack == 'none' else 'failure',
                )
                self.assertFalse(any('event' in value for value in writes))
                if attack in ('none', 'failed-validation'):
                    self.assertTrue(validation.call_args.kwargs['manual'])

        for attack in ('none', 'failed-validation', 'extra-finding', 'forged-classification'):
            check_admission(attack)

    def test_resolver_updates_an_existing_override_before_requesting_the_fix(self) -> None:
        """Resolve the approved version through the existing override."""
        self.package['overrides'] = {'undici': '7.29.1'}
        self.test_resolver_restores_direct_set_and_unrelated_caret_updates()

    def test_override_advancement_requires_its_own_advisory_and_exact_lock(self) -> None:
        """Bind the override to its advisory and exact lock entry."""
        self.package['overrides'] = {'undici': '7.29.1'}
        package = copy.deepcopy(self.package)
        package['overrides']['undici'] = '7.30.1'
        self.policy['automatic_minor_security_updates'] = True
        self.assertFalse(self.validate(package=package))
        for override, reasons in (
            ('7.30.2', [self.reason]),
            ('^7.30.1', [self.reason]),
            ({'.': '7.30.1'}, [self.reason]),
            ('7.30.1', []),
        ):
            with self.subTest(override=override):
                package['overrides']['undici'] = override
                with self.assertRaises(MaintenanceError):
                    self.validate(package=package, reasons=reasons)

    def test_override_cannot_add_remove_or_retarget_a_dependency(self) -> None:
        """Preserve the identity and scope of an existing override."""
        self.package['overrides'] = {'undici': '7.29.1'}
        for overrides in ({}, {'other': '7.30.1'}, {'undici': 'npm:other@7.30.1'}):
            package = copy.deepcopy(self.package)
            package['overrides'] = overrides
            with self.subTest(overrides=overrides), self.assertRaises(MaintenanceError):
                self.validate(package=package)

    def test_direct_range_is_bound_to_the_installed_version(self) -> None:
        """Bind direct dependency ranges to their installed versions."""
        self.package['devDependencies']['undici'] = '^7.25.0'
        self.old['packages']['']['devDependencies'] = copy.deepcopy(self.package['devDependencies'])
        package = copy.deepcopy(self.package)
        package['devDependencies']['undici'] = '7.30.1'
        self.new['packages']['']['devDependencies'] = copy.deepcopy(package['devDependencies'])
        self.policy['automatic_minor_security_updates'] = True
        self.assertFalse(self.validate(package=package))
        with self.assertRaises(MaintenanceError):
            self.validate(package=package, reasons=[])

    def test_range_binding_respects_zero_major_tilde_and_exact_versions(self) -> None:
        """Check range semantics for zero-major, tilde and exact versions."""
        for requested, installed, allowed in (
            ('^7.25.0', '7.29.1', True),
            ('~7.29.0', '7.30.1', False),
            ('^0.1.0', '0.2.0', False),
            ('^0.0.1', '0.0.2', False),
            ('7.29.0', '7.29.1', False),
            ('https://example.invalid/package', '7.29.1', False),
        ):
            lock = {'packages': {'node_modules/undici': {'version': installed}}}
            with self.subTest(requested=requested, installed=installed):
                if allowed:
                    self.assertEqual(
                        inputs.npm_direct_version('undici', requested, lock), installed
                    )
                else:
                    with self.assertRaises(MaintenanceError):
                        inputs.npm_direct_version('undici', requested, lock)

    def companion_fixture(self) -> tuple[Callable, dict]:
        """Provide a locked parent and the minimum helper it requires."""
        self.old['packages']['node_modules/helper'] = {
            'version': '1.0.3',
            'resolved': 'old',
            'integrity': 'old',
        }
        self.new['packages']['node_modules/helper'] = {
            'version': '1.1.0',
            'resolved': 'https://registry.npmjs.org/helper/-/helper-1.1.0.tgz',
            'integrity': 'sha512-helper',
        }
        self.old['packages']['node_modules/undici']['dependencies'] = {'helper': '^1.0.1'}
        self.new['packages']['node_modules/undici']['dependencies'] = {'helper': '^1.1.0'}
        self.new['packages']['node_modules/undici']['engines'] = {'node': '>=22'}
        metadata = {
            name: {
                'dist': {'tarball': entry['resolved'], 'integrity': entry['integrity']},
                'dependencies': entry.get('dependencies', {}),
                'engines': entry.get('engines', {}),
            }
            for name in ('undici', 'helper')
            for entry in [self.new['packages']['node_modules/' + name]]
        }

        def fetch(url: str) -> dict:
            return metadata[url.split('/')[-2]]

        with patch.object(inputs, 'fetch_json', side_effect=fetch):
            reason = inputs.npm_dependency_reason(self.reason, 'helper', '1.0.3', '1.1.0')
        self.policy['automatic_minor_security_updates'] = True
        return fetch, reason

    def test_minimum_existing_companion_and_engine_constraints_are_registry_bound(self) -> None:
        """Verify the companion version and engine constraints against registry metadata."""
        fetch, companion = self.companion_fixture()
        with patch.object(inputs, 'fetch_json', side_effect=fetch):
            self.assertFalse(
                inputs.validate_npm_manifests(
                    (canonical(self.package), canonical(self.old)),
                    (canonical(self.package), canonical(self.new)),
                    [self.reason, companion],
                    self.policy,
                )
            )
            inputs.validate_npm_dependency_reason(companion, [self.reason, companion])

    def test_companion_cannot_smuggle_unrelated_or_unverified_changes(self) -> None:
        """Reject unrelated changes to the companion package or its parent."""
        for attack in ('parent', 'minimum', 'digest', 'graph', 'engine', 'hook', 'direct'):
            with self.subTest(attack=attack):
                self.setUp()
                fetch, companion = self.companion_fixture()
                if attack == 'parent':
                    companion['source'] = inputs.npm_registry_source('other', '7.30.1')
                elif attack == 'minimum':
                    companion['fixed'] = '1.2.0'
                    self.new['packages']['node_modules/helper']['version'] = '1.2.0'
                elif attack == 'digest':
                    companion['evidence_sha256'] = 'f' * 64
                elif attack == 'graph':
                    del self.new['packages']['node_modules/undici']['dependencies']['helper']
                elif attack == 'engine':
                    self.new['packages']['node_modules/undici']['engines'] = {'node': '>=1'}
                elif attack == 'direct':
                    self.old['packages']['']['devDependencies']['helper'] = '1.0.3'
                else:
                    self.new['packages']['node_modules/helper']['hasInstallScript'] = True
                with (
                    patch.object(inputs, 'fetch_json', side_effect=fetch),
                    self.assertRaises(MaintenanceError),
                ):
                    inputs.validate_npm_manifests(
                        (canonical(self.package), canonical(self.old)),
                        (canonical(self.package), canonical(self.new)),
                        [self.reason, companion],
                        self.policy,
                    )


if __name__ == '__main__':
    unittest.main()
