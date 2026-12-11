"""Capacity recovery must never mask tests, change source or outrun its audit/budget."""

import copy
import datetime as dt
import io
import json
import os
import unittest
import zipfile
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Unpack
from unittest.mock import patch

from automation.common import MaintenanceError, canonical, digest
from automation.maintenance import capacity, cleanup
from tests.support.automation import GitHubRequestOptions

TOTAL_ATTEMPTS = 3
VALID_REPORT_BYTES = 10


REPO = capacity.REPO
SOURCE, HEAD = 'a' * 40, 'b' * 40
GIB = 1024**3


class CapacityFixture:
    """Provide run records, archived diagnostics and API responses for capacity tests."""

    def setUp(self) -> None:
        """Build a completed workflow event with its pull request, jobs and capacity report."""
        self.run = {
            'id': 10,
            'head_sha': SOURCE,
            'run_attempt': 1,
            'path': '.github/workflows/release.yml',
            'event': 'push',
            'name': 'Release',
            'head_branch': 'main',
            'head_repository': {'full_name': REPO},
            'status': 'completed',
            'conclusion': 'failure',
            'updated_at': '2026-11-01T16:00:00Z',
            'pull_requests': [],
        }
        self.event = {
            'action': 'completed',
            'repository': {'full_name': REPO},
            'workflow_run': self.run.copy(),
        }
        self.pr = {
            'number': 48,
            'state': 'open',
            'draft': False,
            'head': {'sha': HEAD, 'repo': {'full_name': REPO}},
            'base': {'sha': SOURCE, 'ref': 'main'},
        }
        self.jobs = {
            'total_count': 1,
            'jobs': [
                {
                    'id': 20,
                    'name': 'build / packages',
                    'status': 'completed',
                    'conclusion': 'failure',
                    'steps': [
                        {'name': 'Prepare hosted runner disk', 'conclusion': 'failure'},
                        {
                            'name': 'Compile and assess packages without privileged containers',
                            'conclusion': 'skipped',
                        },
                    ],
                }
            ],
        }
        self.artifacts = {
            'total_count': 1,
            'artifacts': [
                {
                    'id': 30,
                    'name': 'runner-disk-packages-1',
                    'expired': False,
                    'size_in_bytes': 721,
                    'workflow_run': {'id': 10},
                }
            ],
        }
        self.report = {
            'schema': 1,
            'kind': 'hosted-runner-disk-preparation',
            'result': 'fail',
            'minimum_free_bytes': 60 * GIB,
            'error': 'Insufficient runner disk: 37.52 GiB free',
            'before': {'total_bytes': 72 * GIB, 'used_bytes': 59 * GIB, 'free_bytes': 12 * GIB},
            'after': {'total_bytes': 72 * GIB, 'used_bytes': 34 * GIB, 'free_bytes': 37 * GIB},
            'runner': {
                'GITHUB_RUN_ID': '10',
                'GITHUB_RUN_ATTEMPT': '1',
                'RUNNER_ENVIRONMENT': 'github-hosted',
                'RUNNER_OS': 'Linux',
            },
        }
        self.main = SOURCE
        self.changed_preparation = False
        self.mutations = []
        self.advance = False
        self.archive = {
            'immutable': True,
            'draft': False,
            'target_commitish': SOURCE,
            'assets': [],
            'html_url': 'https://github.com/' + REPO + '/releases/tag/audit-capacity-plan-100-1',
        }

    def get(self, endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | None:
        """Serve the release and run records and track retry mutations."""
        if kwargs.get('method'):
            self.mutations.append((endpoint, kwargs))
            if endpoint.endswith('/rerun') and self.advance:
                self.run.update(run_attempt=2, status='queued', conclusion=None)
            return None
        if endpoint.endswith('/git/ref/heads/main'):
            return {'object': {'sha': self.main}}
        for route, resource in (('/actions/runs/10', self.run), ('/pulls/48', self.pr)):
            if endpoint.endswith(route):
                return copy.deepcopy(resource)

        fixtures = {
            '/jobs?': self.jobs,
            '/artifacts?': self.artifacts,
            '/releases/tags/': self.archive,
        }
        for route, resource in fixtures.items():
            if route in endpoint:
                return copy.deepcopy(resource)
        raise AssertionError('Unexpected endpoint: ' + endpoint)

    def source(self, _repo: str, _path: str, ref: str) -> bytes:
        """Return the preparation script at the requested revision."""
        return (
            b'changed'
            if self.changed_preparation and ref == HEAD
            else b'reviewed fixed preparation'
        )

    def inspect(self) -> dict:
        """Inspect the event against the fixture source and capacity report."""
        return capacity.inspect(
            REPO,
            self.event,
            SOURCE,
            sources=capacity.CapacitySources(
                get=self.get,
                read_source=self.source,
                load_report=lambda *_args: copy.deepcopy(self.report),
            ),
        )

    def pull_request(self) -> None:
        """Set up the failed run as a pull request package qualification job."""
        self.run.update(
            head_sha=HEAD,
            path='.github/workflows/package-check.yml',
            event='pull_request',
            name='Package qualification',
            head_branch='fix/example',
            pull_requests=[{'number': 48, 'head': {'sha': HEAD}, 'base': {'sha': SOURCE}}],
        )
        self.event['workflow_run'] = self.run.copy()
        self.jobs['jobs'][0]['name'] = 'Verify published packages and build TAYGA'

    def execute(
        self,
        plan: dict,
        verify: Callable[..., str] | None = None,
        progress: Callable[..., None] | None = None,
    ) -> dict:
        """Execute the capacity retry with the fixture verifier and progress callback."""
        return capacity.execute(
            plan,
            SOURCE,
            'audit-capacity-plan-100-1',
            runner=capacity.CapacityRunner(
                sources=capacity.CapacitySources(
                    get=self.get,
                    read_source=self.source,
                    load_report=lambda *_args: copy.deepcopy(self.report),
                ),
                verify=verify
                or (lambda *_args, **_kwargs: 'https://example.invalid/immutable-intent'),
                pause=lambda _: None,
            ),
            progress=progress,
        )


class CapacityTests(CapacityFixture, unittest.TestCase):
    """Exercise the eligibility and retry budget for runner capacity failures."""

    def test_exact_capacity_failure_is_eligible_for_one_job_retry(self) -> None:
        """Exact capacity failure is eligible for one job retry."""
        plan = self.inspect()

        self.assertTrue(plan['eligible'])
        self.assertTrue(plan['archive'])
        self.assertEqual(plan['failed_job']['id'], 20)
        self.assertEqual(plan['maximum_attempts'], 3)
        self.advance = True

        result = self.execute(plan)

        self.assertEqual(result['state'], 'retry-requested')
        self.assertTrue(result['retry_accepted'])
        self.assertEqual(
            self.mutations, [('repos/' + REPO + '/actions/jobs/20/rerun', {'method': 'POST'})]
        )

    def test_retry_budget_is_exactly_two_retries_after_initial_attempt(self) -> None:
        """Retry budget is exactly two retries after initial attempt."""
        for attempt in (1, 2, 3, 4):
            with self.subTest(attempt=attempt):
                self.run['run_attempt'] = attempt
                self.event['workflow_run'] = self.run.copy()
                self.report['runner']['GITHUB_RUN_ATTEMPT'] = str(attempt)
                self.artifacts['artifacts'][0]['name'] = f'runner-disk-packages-{attempt}'

                plan = self.inspect()

                self.assertEqual(plan['eligible'], attempt < TOTAL_ATTEMPTS)
                self.assertEqual(
                    plan['state'], 'ready' if attempt < TOTAL_ATTEMPTS else 'budget-exhausted'
                )
                if attempt >= TOTAL_ATTEMPTS:
                    with self.assertRaises(MaintenanceError):
                        self.execute(plan)
        self.assertEqual(self.mutations, [])

    def test_each_real_build_or_scanner_failure_is_left_blocked(self) -> None:
        """Each real build or scanner failure is left blocked."""
        for step in (
            'Compile and assess packages without privileged containers',
            'Native tests',
            'govulncheck',
            'Install the reviewed scanner',
        ):
            with self.subTest(step=step):
                self.jobs['jobs'][0]['steps'][0]['name'] = step

                self.assertFalse(self.inspect()['eligible'])
        self.assertEqual(self.mutations, [])

    def test_compile_execution_or_another_failed_job_prevents_retry(self) -> None:
        """Compile execution or another failed job prevents retry."""
        self.jobs['jobs'][0]['steps'][1]['conclusion'] = 'success'

        self.assertFalse(self.inspect()['eligible'])
        self.jobs['jobs'][0]['steps'][1]['conclusion'] = 'skipped'
        self.jobs['jobs'].append({'id': 21, 'name': 'Required checks', 'conclusion': 'failure'})
        self.jobs['total_count'] = 2

        self.assertFalse(self.inspect()['eligible'])

    def test_old_events_wrong_repo_forks_and_nonfailed_runs_are_ignored(self) -> None:
        """Old events wrong repo forks and nonfailed runs are ignored."""
        mutations = (
            lambda: self.event.update(action='in_progress'),
            lambda: self.event['repository'].update(full_name='other/repo'),
            lambda: self.run.update(run_attempt=2),
            lambda: self.run.update(head_sha='f' * 40),
            lambda: self.run.update(status='in_progress'),
            lambda: self.run.update(conclusion='success'),
            lambda: self.run.update(head_repository={'full_name': 'other/fork'}),
            lambda: self.run.update(head_branch='feature'),
            lambda: self.run.update(path='.github/workflows/evil.yml'),
            lambda: setattr(self, 'main', 'f' * 40),
        )
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                self.setUp()
                mutate()

                self.assertFalse(self.inspect()['eligible'])
                self.assertEqual(self.mutations, [])

    def test_pull_request_must_bind_current_same_repo_head_and_base(self) -> None:
        """Pull request must bind current same repo head and base."""
        self.pull_request()

        self.assertTrue(self.inspect()['eligible'])
        for field in ('head', 'base', 'fork', 'draft', 'closed', 'association', 'script'):
            with self.subTest(field=field):
                self.setUp()
                self.pull_request()
                if field == 'head':
                    self.pr['head']['sha'] = 'f' * 40
                elif field == 'base':
                    self.pr['base']['sha'] = 'f' * 40
                elif field == 'fork':
                    self.pr['head']['repo']['full_name'] = 'other/fork'
                elif field == 'draft':
                    self.pr['draft'] = True
                elif field == 'closed':
                    self.pr['state'] = 'closed'
                elif field == 'association':
                    self.run['pull_requests'][0]['base']['sha'] = 'f' * 40
                else:
                    self.changed_preparation = True
                self.assertFalse(self.inspect()['eligible'])

    def test_native_recovery_requires_successful_package_handoff(self) -> None:
        """Native recovery requires successful package handoff."""
        self.jobs['jobs'][0]['name'] = 'build / build'
        self.artifacts['artifacts'][0]['name'] = 'runner-disk-native-1'

        self.assertFalse(self.inspect()['eligible'])
        self.artifacts['artifacts'].append(
            {
                'id': 31,
                'name': 'package-stage-1',
                'expired': False,
                'workflow_run': {'id': 10},
                'digest': 'sha256:' + 'd' * 64,
            }
        )
        self.artifacts['total_count'] = 2

        self.assertTrue(self.inspect()['eligible'])
        self.artifacts['artifacts'][1]['expired'] = True

        self.assertFalse(self.inspect()['eligible'])

    def test_unknown_cleanup_errors_or_wrong_attempt_never_become_capacity_failures(self) -> None:
        """Unknown cleanup errors or wrong attempt never become capacity failures."""
        for field in (
            'error',
            'minimum',
            'run',
            'attempt',
            'runner',
            'space',
            'result',
            'missing_after',
        ):
            with self.subTest(field=field):
                self.setUp()
                if field == 'error':
                    self.report['error'] = 'Permission denied while removing SDKs'
                elif field == 'minimum':
                    self.report['minimum_free_bytes'] = 30 * GIB
                elif field == 'run':
                    self.report['runner']['GITHUB_RUN_ID'] = '11'
                elif field == 'attempt':
                    self.report['runner']['GITHUB_RUN_ATTEMPT'] = '2'
                elif field == 'runner':
                    self.report['runner']['RUNNER_ENVIRONMENT'] = 'self-hosted'
                elif field == 'space':
                    self.report['after']['free_bytes'] = 60 * GIB
                    self.report['after']['used_bytes'] = 10 * GIB
                elif field == 'result':
                    self.report['result'] = 'pass'
                else:
                    del self.report['after']

                    self.assertRaises(MaintenanceError, self.inspect)
                    continue
                self.assertFalse(self.inspect()['eligible'])

    def test_incomplete_or_cross_run_report_data_fails_closed(self) -> None:
        """Incomplete or cross run report data fails closed."""
        for field in ('jobs', 'artifacts', 'report_run', 'oversize', 'measurements'):
            with self.subTest(field=field):
                self.setUp()
                if field == 'jobs':
                    self.jobs['total_count'] = 101
                elif field == 'artifacts':
                    self.artifacts['total_count'] = 101
                elif field == 'report_run':
                    self.artifacts['artifacts'][0]['workflow_run']['id'] = 11
                elif field == 'oversize':
                    self.artifacts['artifacts'][0]['size_in_bytes'] = 16385
                else:
                    self.report['after']['free_bytes'] = -1
                with self.assertRaises(MaintenanceError):
                    self.inspect()
                self.assertEqual(self.mutations, [])

    def test_untrusted_strings_and_extra_fields_are_not_republished(self) -> None:
        """Untrusted strings and extra fields are not republished."""
        self.report['unexpected'] = 'PRIVATE-CANARY'
        self.report['after']['path'] = 'PRIVATE-CANARY'
        self.report['runner']['ImageVersion'] = 'PRIVATE-CANARY'
        self.report['error'] += ' PRIVATE-CANARY'
        plan = self.inspect()

        self.assertTrue(plan['eligible'])
        self.assertNotIn('PRIVATE-CANARY', json.dumps(plan))
        self.assertEqual(plan['report_sha256'], digest(canonical(self.report)))

    def test_mutated_or_failed_archive_cannot_reach_the_actions_write(self) -> None:
        """Mutated or failed archive cannot reach the actions write."""
        plan = self.inspect()

        with self.assertRaises(MaintenanceError):
            self.execute(
                plan,
                verify=lambda *_args, **_kwargs: (_ for _ in ()).throw(
                    MaintenanceError('No immutable intent')
                ),
            )
        self.assertEqual(self.mutations, [])
        self.report['after']['free_bytes'] -= 1

        with self.assertRaises(MaintenanceError):
            self.execute(plan)
        self.assertEqual(self.mutations, [])

    def test_changed_source_or_concurrent_retry_prevents_another_mutation(self) -> None:
        """Changed source or concurrent retry prevents another mutation."""
        for field in ('main', 'attempt'):
            with self.subTest(field=field):
                self.setUp()
                plan = self.inspect()
                if field == 'main':
                    self.main = 'f' * 40
                else:
                    self.run['run_attempt'] = 2
                with self.assertRaises(MaintenanceError):
                    self.execute(plan)
                self.assertEqual(self.mutations, [])

    def test_one_ambiguous_transport_error_is_recorded_and_never_retried(self) -> None:
        """One ambiguous transport error is recorded and never retried."""
        plan = self.inspect()
        snapshots = []
        original = self.get

        def broken(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list | None:
            if kwargs.get('method'):
                self.mutations.append((endpoint, kwargs))
                msg = 'connection reset after POST'
                raise OSError(msg)
            return original(endpoint, **kwargs)

        with self.assertRaises(OSError):
            capacity.execute(
                plan,
                SOURCE,
                'audit-capacity-plan-100-1',
                runner=capacity.CapacityRunner(
                    sources=capacity.CapacitySources(
                        get=broken,
                        read_source=self.source,
                        load_report=lambda *_args: self.report,
                    ),
                    verify=lambda *_args, **_kwargs: 'https://example.invalid/immutable',
                    pause=lambda _: None,
                ),
                progress=lambda r: snapshots.append(copy.deepcopy(r)),
            )
        self.assertEqual(len(self.mutations), 1)
        self.assertEqual(snapshots[-1]['state'], 'retry-outcome-unknown')
        self.assertFalse(snapshots[-1]['retry_accepted'])

    def test_pull_request_refresh_uses_only_the_normal_trusted_reviewer(self) -> None:
        """Pull request refresh uses only the normal trusted reviewer."""
        self.pull_request()
        plan = self.inspect()
        self.advance = True

        result = self.execute(plan)

        self.assertEqual(len(self.mutations), 2)
        endpoint, args = self.mutations[1]

        self.assertTrue(endpoint.endswith('/security-review.yml/dispatches'))
        self.assertEqual(args['payload'], {'ref': 'main', 'inputs': {'pr': '48'}})
        self.assertNotIn('/reviews', json.dumps(self.mutations))
        self.assertFalse(result['security_validation_bypassed'])

    def test_build_failure_with_relocated_scripts_does_not_read_capacity_source(self) -> None:
        """Ignore build failures before requesting the historical disk preparation script."""
        self.pull_request()
        self.jobs['jobs'][0]['steps'] = [
            {'name': 'Prepare hosted runner disk', 'conclusion': 'success'},
            {
                'name': 'Compile and assess packages without privileged containers',
                'conclusion': 'failure',
            },
        ]
        with patch.object(
            self, 'source', side_effect=AssertionError('Relocated source must not be read')
        ):
            result = self.inspect()
        self.assertFalse(result['eligible'])
        self.assertEqual(self.mutations, [])


class CapacityArchiveTests(CapacityFixture, unittest.TestCase):
    """Bind a capacity retry to the archived report and the exact source revision."""

    def test_immutable_exact_source_and_digest_are_required_for_intent(self) -> None:
        """Immutable exact source and digest are required for intent."""
        plan = self.inspect()
        for attack in ('mutable', 'draft', 'source', 'digest', 'tag'):
            with self.subTest(attack=attack):
                self.archive.update(
                    immutable=True,
                    draft=False,
                    target_commitish=SOURCE,
                    assets=[
                        {
                            'name': 'capacity-record.json',
                            'digest': 'sha256:' + digest(canonical(plan)),
                        }
                    ],
                )
                tag = 'audit-capacity-plan-100-1'
                if attack == 'mutable':
                    self.archive['immutable'] = False
                elif attack == 'draft':
                    self.archive['draft'] = True
                elif attack == 'source':
                    self.archive['target_commitish'] = 'f' * 40
                elif attack == 'digest':
                    self.archive['assets'][0]['digest'] = 'sha256:' + 'f' * 64
                else:
                    tag = 'audit-capacity-plan-101-1'
                with (
                    patch.dict(os.environ, {'GITHUB_RUN_ID': '100'}),
                    self.assertRaises(MaintenanceError),
                ):
                    capacity.verify_archive(plan, tag, SOURCE, get=self.get)
                self.assertEqual(self.mutations, [])

    def test_exact_intent_uses_offline_bundle_and_pinned_hosted_signer(self) -> None:
        """Exact intent uses offline bundle and pinned hosted signer."""
        plan = self.inspect()
        self.archive['assets'] = [
            {'name': 'capacity-record.json', 'digest': 'sha256:' + digest(canonical(plan))}
        ]
        commands = []

        def command(*args: str | Path, **_kwargs: object) -> SimpleNamespace:
            commands.append(args)
            if args[:3] == ('gh', 'release', 'download'):
                folder = Path(args[args.index('--dir') + 1])
                (folder / 'capacity-record.json').write_bytes(canonical(plan))
                (folder / 'evidence.intoto.jsonl').write_text('bundle fixture')
            return SimpleNamespace(stdout=b'')

        with (
            patch.dict(os.environ, {'GITHUB_RUN_ID': '100'}),
            patch.object(capacity, 'run', side_effect=command),
        ):
            self.assertEqual(
                capacity.verify_archive(plan, 'audit-capacity-plan-100-1', SOURCE, get=self.get),
                self.archive['html_url'],
            )
        verify = commands[-1]

        self.assertEqual(verify[:3], ('gh', 'attestation', 'verify'))
        self.assertEqual(verify[verify.index('--signer-digest') + 1], SOURCE)
        self.assertIn('--deny-self-hosted-runners', verify)

    def test_main_storage_anchor_requires_signed_original_source_and_exact_intent(self) -> None:
        """Main storage anchor requires signed original source and exact intent."""
        plan = self.inspect()
        self.archive.update(
            target_commitish='main',
            assets=[
                {'name': 'capacity-record.json', 'digest': 'sha256:' + digest(canonical(plan))},
                {'name': 'archive-record.json', 'digest': 'sha256:' + 'c' * 64},
            ],
        )
        tag = 'audit-capacity-plan-100-1'

        def command(*args: str | Path, **_kwargs: object) -> SimpleNamespace:
            if args[:3] == ('gh', 'release', 'download'):
                folder = Path(args[args.index('--dir') + 1])
                (folder / 'capacity-record.json').write_bytes(canonical(plan))
                (folder / 'evidence.intoto.jsonl').write_text('bundle fixture')
            return SimpleNamespace(stdout=b'')

        with (
            patch.dict(os.environ, {'GITHUB_RUN_ID': '100'}),
            patch.object(capacity, 'run', side_effect=command),
            patch.object(capacity.audit_archive, 'verified', return_value=tag) as verified,
        ):
            self.assertEqual(
                capacity.verify_archive(plan, tag, SOURCE, get=self.get), self.archive['html_url']
            )
            verified.assert_called_once_with(
                REPO,
                100,
                {'head_sha': SOURCE, 'run_attempt': 1},
                capacity.audit_archive.ArchiveSelection('capacity-plan', 1),
                get=self.get,
            )
        with (
            patch.dict(os.environ, {'GITHUB_RUN_ID': '100'}),
            patch.object(capacity.audit_archive, 'verified', return_value=None),
            self.assertRaises(MaintenanceError),
        ):
            capacity.verify_archive(plan, tag, SOURCE, get=self.get)


class CapacityEnvelopeTests(unittest.TestCase):
    """Check the size, file type and contents of archived capacity reports."""

    def test_only_one_small_regular_json_report_can_be_read(self) -> None:
        """Only one small regular JSON report can be read."""
        for name, extra, mode, size in [
            ('runner-disk.json', False, 0, 10),
            ('../runner-disk.json', False, 0, 10),
            ('runner-disk.json', True, 0, 10),
            ('runner-disk.json', False, 0o120777, 10),
            ('runner-disk.json', False, 0, 20000),
        ]:
            with self.subTest(name=name, extra=extra, mode=mode, size=size):
                data = io.BytesIO()
                with zipfile.ZipFile(data, 'w', zipfile.ZIP_DEFLATED) as packed:
                    info = zipfile.ZipInfo(name)
                    info.external_attr = mode << 16
                    packed.writestr(info, canonical({'schema': 1, 'padding': 'x' * size}))
                    if extra:
                        packed.writestr('extra.json', '{}')
                with patch.object(
                    capacity, 'run', return_value=SimpleNamespace(stdout=data.getvalue())
                ):
                    if (
                        name == 'runner-disk.json'
                        and not extra
                        and not mode
                        and size == VALID_REPORT_BYTES
                    ):
                        self.assertEqual(capacity.artifact_report(REPO, 30)['schema'], 1)
                    else:
                        with self.assertRaises(MaintenanceError):
                            capacity.artifact_report(REPO, 30)


class CapacityCleanupTests(unittest.TestCase):
    """Keep retry handoffs available while their consuming jobs are active."""

    def test_retry_handoffs_are_small_temporary_data_and_active_consumers_survive(self) -> None:
        """Retry handoffs are small temporary data and active consumers survive."""
        clock = dt.datetime(2026, 11, 1, 17, tzinfo=dt.UTC)
        names = [
            'runner-capacity-plan',
            'runner-capacity-result',
            'attested-maintenance-capacity-plan-1',
            'attested-maintenance-capacity-result-1',
            'runner-capacity-plan',
            'private-authority',
        ]
        artifacts = [
            {
                'id': i,
                'name': name,
                'size_in_bytes': 1024,
                'expired': False,
                'workflow_run': {'id': i},
            }
            for i, name in enumerate(names, 1)
        ]

        def get(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list:
            if '/actions/caches?' in endpoint:
                return [{'total_count': 0, 'actions_caches': []}]
            if kwargs.get('paginate'):
                return [{'artifacts': artifacts}]
            return {
                'name': 'Recover insufficient runner capacity',
                'status': 'in_progress' if endpoint.endswith('/5') else 'completed',
                'updated_at': (clock - dt.timedelta(hours=3)).isoformat(),
            }

        with patch.object(cleanup.audit_archive, 'verified', return_value='authenticated-archive'):
            result = cleanup.plan(REPO, get=get, clock=clock)

        self.assertEqual([a['id'] for a in result['artifacts']], [1, 2, 3, 4])
        self.assertEqual(result['bytes'], 4096)


class UnacquiredRunnerTests(CapacityFixture, unittest.TestCase):
    """A cancelled hosted job is recoverable only with authenticated capacity evidence."""

    def setUp(self) -> None:
        """Model the observed macOS abandonment and failed aggregate check."""
        super().setUp()
        self.pull_request()
        self.jobs = {
            'total_count': 2,
            'jobs': [
                {
                    'id': 20,
                    'name': 'preflight / workstation (macos-15, python3.12)',
                    'labels': ['macos-15'],
                    'runner_id': 0,
                    'runner_name': '',
                    'status': 'completed',
                    'conclusion': 'cancelled',
                    'steps': [],
                },
                {
                    'id': 21,
                    'name': 'preflight / Required checks',
                    'status': 'completed',
                    'conclusion': 'failure',
                    'steps': [],
                },
            ],
        }
        self.check = {
            'id': 20,
            'head_sha': HEAD,
            'app': {'id': 15368},
            'conclusion': 'cancelled',
            'output': {'annotations_count': 1},
        }
        self.annotations = [
            {
                'path': '.github',
                'annotation_level': 'failure',
                'message': 'The job was not acquired by Runner of type hosted '
                'even after multiple attempts',
            }
        ]

    def get(self, endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list | None:
        """Serve GitHub-owned annotations separately from untrusted job output."""
        if '/check-runs/20/annotations?' in endpoint:
            return copy.deepcopy(self.annotations)
        if endpoint.endswith('/check-runs/20'):
            return copy.deepcopy(self.check)
        return super().get(endpoint, **kwargs)

    def test_abandoned_runner_retries_only_job_and_dependants_with_archived_evidence(self) -> None:
        """No source, approval or successful build step is replaced by recovery."""
        plan = self.inspect()
        self.assertTrue(plan['eligible'])
        self.assertTrue(plan['runner_evidence']['annotations_sha256'])
        self.advance = True
        result = self.execute(plan)
        self.assertTrue(result['retry_accepted'])
        self.assertEqual(self.mutations[0][0], 'repos/' + REPO + '/actions/jobs/20/rerun')
        self.assertFalse(self.inspect()['eligible'])

    def test_both_reviewed_macos_pools_bind_the_exact_requested_label(self) -> None:
        """The Intel default and historical ARM pool retain the same guarded retry policy."""
        for path, prefix in (
            ('.github/workflows/check.yml', ''),
            ('.github/workflows/package-check.yml', 'preflight / '),
        ):
            for label in ('macos-15', 'macos-15-intel'):
                with self.subTest(path=path, label=label):
                    self.setUp()
                    self.run['path'] = path
                    self.run['name'] = capacity.WORKFLOWS[path]
                    self.event['workflow_run'] = self.run.copy()
                    self.jobs['jobs'][0]['name'] = prefix + f'workstation ({label}, python3.12)'
                    self.jobs['jobs'][0]['labels'] = [label]
                    self.jobs['jobs'][1]['name'] = prefix + 'Required checks'

                    plan = self.inspect()

                    self.assertTrue(plan['eligible'])
                    self.assertEqual(plan['runner_evidence']['requested_label'], label)

    def test_unknown_mismatched_or_assigned_runner_cannot_be_retried_as_unstarted(self) -> None:
        """A matching job name is insufficient without the matching unassigned runner metadata."""
        for mutation in (
            {'labels': ['macos-15-intel']},
            {'labels': ['self-hosted', 'macOS']},
            {'labels': []},
            {'runner_id': 42},
            {'runner_id': None},
            {'runner_name': 'assigned-runner'},
            {'name': 'preflight / workstation (macos-latest, python3.12)'},
        ):
            with self.subTest(mutation=mutation):
                self.setUp()
                self.jobs['jobs'][0].update(mutation)

                self.assertFalse(self.inspect()['eligible'])
                self.assertEqual(self.mutations, [])

    def test_unproven_cancel_test_failure_changed_source_and_exhausted_budget_stay_blocked(
        self,
    ) -> None:
        """Cancellation alone, or a failed real step, never authorizes an automatic rerun."""
        for case in (
            'user-cancel',
            'executed',
            'other-failure',
            'active',
            'foreign-app',
            'changed-head',
            'changed-workflow',
            'budget',
        ):
            with self.subTest(case=case):
                self.setUp()
                if case == 'user-cancel':
                    self.annotations[0]['message'] = 'The operation was canceled.'
                elif case == 'executed':
                    self.jobs['jobs'][0]['steps'] = [{'name': 'Test', 'conclusion': 'failure'}]
                elif case == 'other-failure':
                    self.jobs['jobs'][1]['name'] = 'preflight / source'
                elif case == 'active':
                    self.jobs['jobs'][1]['status'] = 'in_progress'
                elif case == 'foreign-app':
                    self.check['app']['id'] = 123
                elif case == 'changed-head':
                    self.check['head_sha'] = 'c' * 40
                elif case == 'changed-workflow':
                    self.changed_preparation = True
                else:
                    self.run['run_attempt'] = 3
                    self.event['workflow_run'] = self.run.copy()
                self.assertFalse(self.inspect()['eligible'])
                self.assertEqual(self.mutations, [])

    def test_annotation_change_between_archive_and_retry_is_rejected(self) -> None:
        """Execution rechecks the authenticated evidence, not merely the saved plan."""
        plan = self.inspect()
        self.annotations[0]['message'] = 'The operation was canceled.'
        with self.assertRaisesRegex(MaintenanceError, 'stale'):
            self.execute(plan)
        self.assertEqual(self.mutations, [])
