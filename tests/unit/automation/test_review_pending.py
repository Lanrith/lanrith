"""Unfinished qualification blocks admission without claiming a test failure."""

import copy
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from typing import Unpack
from unittest.mock import patch

from automation.common import MaintenanceError, canonical
from automation.dependencies import inputs
from automation.release import evidence
from automation.review import controller as review
from tests.support.automation import GitHubRequestOptions

ROOT = Path(__file__).resolve().parents[3]
REPO = 'Lanrith/lanrith'
BASE, HEAD, PRODUCER = 'a' * 40, 'b' * 40, 'c' * 40
CHECK = '.github/workflows/check.yml'
PACKAGE = '.github/workflows/package-check.yml'


def policy() -> dict:
    """Limit the fixture policy to the workflow and check under test."""
    value = json.loads((ROOT / 'security/update-policy.json').read_text())
    value['required_workflows'] = {CHECK: ['Required checks']}
    return value


class PendingValidationTests(unittest.TestCase):
    """Preserve the identity of qualification runs that have yet to finish."""

    def setUp(self) -> None:
        """Build a pull request with independently controllable workflow and job results."""
        self.clock = dt.datetime(2026, 10, 26, 10, tzinfo=dt.UTC)
        self.policy = policy()
        self.pr = {
            'number': 16,
            'head': {'sha': HEAD, 'repo': {'full_name': REPO}},
            'base': {'sha': BASE},
        }
        self.run = {
            'id': 123,
            'run_attempt': 1,
            'head_sha': HEAD,
            'event': 'pull_request',
            'path': CHECK,
            'head_repository': {'full_name': REPO},
            'status': 'in_progress',
            'conclusion': None,
            'updated_at': self.clock.isoformat(),
            'html_url': 'https://github.com/' + REPO + '/actions/runs/123',
            'pull_requests': [{'number': 16, 'head': {'sha': HEAD}, 'base': {'sha': BASE}}],
        }
        self.runs = {CHECK: [self.run]}
        self.jobs = {
            'total_count': 1,
            'jobs': [
                {
                    'id': 456,
                    'name': 'Required checks',
                    'status': 'completed',
                    'conclusion': 'success',
                }
            ],
        }
        self.job_requests = []

    def get(self, endpoint: str) -> dict:
        """Serve the selected workflow runs and record requests for job details."""
        if '/jobs?' in endpoint:
            self.job_requests.append(endpoint)
            return self.jobs
        name = endpoint.split('/workflows/')[1].split('/runs?', maxsplit=1)[0]
        return {'workflow_runs': self.runs['.github/workflows/' + name]}

    def evaluate(self) -> list[dict]:
        """Evaluate validation results against the fixture pull request and clock."""
        return review.validation_runs(
            REPO,
            self.pr,
            self.policy,
            source=review.ValidationSource(get=self.get, clock=self.clock),
        )

    def test_snapshot_job_allows_human_review_but_never_automatic_approval(self) -> None:
        """The same successful build has separate human and automated admission rules."""
        self.policy = json.loads((ROOT / 'security/update-policy.json').read_text())
        self.policy['required_workflows'] = {PACKAGE: self.policy['required_workflows'][PACKAGE]}
        self.run.update(path=PACKAGE, status='completed', conclusion='success')
        self.runs = {PACKAGE: [self.run]}
        self.jobs = {
            'total_count': 3,
            'jobs': [
                {
                    'id': index,
                    'name': name,
                    'status': 'completed',
                    'conclusion': 'skipped' if name == 'Current security feeds' else 'success',
                }
                for index, name in enumerate(self.policy['required_workflows'][PACKAGE])
            ],
        }
        manual = review.manual_validation_policy(
            REPO, 16, self.policy, files=[{'filename': 'automation/example.py'}]
        )
        source = review.ValidationSource(get=self.get, clock=self.clock)

        with self.assertRaisesRegex(MaintenanceError, 'mandatory validation job did not pass'):
            self.evaluate()
        result = review.validation_runs(REPO, self.pr, manual, source=source, manual=True)
        self.assertEqual(len(result), 1)
        self.assertIn('Current security feeds', self.policy['required_workflows'][PACKAGE])
        self.assertNotIn('Current security feeds', manual['required_workflows'][PACKAGE])
        self.jobs['jobs'][0]['conclusion'] = 'failure'
        with self.assertRaisesRegex(MaintenanceError, 'mandatory validation job did not pass'):
            review.validation_runs(REPO, self.pr, manual, source=source, manual=True)

    def test_validation_finishing_during_a_read_is_compared_with_observation_time(self) -> None:
        """Validation finishing during a read is compared with observation time."""
        current = self.clock

        def get(endpoint: str) -> dict:
            nonlocal current
            if '/workflows/' in endpoint:
                current += dt.timedelta(seconds=30)
                self.run.update(
                    status='completed', conclusion='success', updated_at=current.isoformat()
                )
            return self.get(endpoint)

        class Clock(dt.datetime):
            @classmethod
            def now(cls, tz: dt.tzinfo | None = None) -> dt.datetime:
                return current.astimezone(tz)

        with patch.object(review.dt, 'datetime', Clock):
            result = review.validation_runs(
                REPO, self.pr, self.policy, source=review.ValidationSource(get=get)
            )
        self.assertEqual(result[0]['conclusion'], 'success')

    def assert_failure(self) -> None:
        """Require a terminal validation error for the fixture run."""
        with self.assertRaises(MaintenanceError) as caught:
            self.evaluate()
        self.assertNotIsInstance(caught.exception, review.ValidationPendingError)

    def test_known_unfinished_states_are_pending_with_run_identity(self) -> None:
        """Known unfinished states are pending with run identity."""
        for state in ('queued', 'in_progress', 'requested', 'waiting', 'pending'):
            self.run['status'] = state

            with (
                self.subTest(state=state),
                self.assertRaises(review.ValidationPendingError) as caught,
            ):
                self.evaluate()
            waiting = caught.exception.workflows

            self.assertEqual(
                waiting,
                [
                    {
                        'workflow': CHECK,
                        'status': state,
                        'run_id': 123,
                        'run_attempt': 1,
                        'url': self.run['html_url'],
                    }
                ],
            )
            self.assertEqual(caught.exception.completed, [])
        self.assertEqual(self.job_requests, [])

    def test_not_yet_started_workflow_is_pending_without_fabricated_run(self) -> None:
        """Not yet started workflow is pending without fabricated run."""
        self.runs[CHECK] = []

        with self.assertRaises(review.ValidationPendingError) as caught:
            self.evaluate()
        self.assertEqual(
            caught.exception.workflows,
            [
                {
                    'workflow': CHECK,
                    'status': 'not_started',
                    'url': 'https://github.com/' + REPO + '/actions/workflows/check.yml',
                }
            ],
        )

    def test_completed_non_success_is_a_failure(self) -> None:
        """Completed non success is a failure."""
        self.run['status'] = 'completed'
        for conclusion in (
            'failure',
            'cancelled',
            'skipped',
            'timed_out',
            'action_required',
            'neutral',
            'stale',
            'startup_failure',
            None,
        ):
            self.run['conclusion'] = conclusion
            with self.subTest(conclusion=conclusion):
                self.assert_failure()

    def test_wrong_subject_stale_or_malformed_runs_are_never_pending(self) -> None:
        """Wrong subject stale or malformed runs are never pending."""
        original = copy.deepcopy(self.run)
        mutations = [
            ('head_sha', 'f' * 40),
            ('event', 'push'),
            ('path', PACKAGE),
            ('head_repository', {'full_name': 'other/fork'}),
            ('pull_requests', [{'number': 16, 'head': {'sha': HEAD}, 'base': {'sha': 'f' * 40}}]),
            ('pull_requests', [{'number': 17, 'head': {'sha': HEAD}, 'base': {'sha': BASE}}]),
            ('updated_at', (self.clock - dt.timedelta(hours=13)).isoformat()),
            ('updated_at', (self.clock + dt.timedelta(minutes=1)).isoformat()),
            ('status', 'unknown'),
            ('conclusion', 'failure'),
        ]
        for field, value in mutations:
            self.run = copy.deepcopy(original)
            self.run[field] = value
            self.runs[CHECK] = [self.run]
            with self.subTest(field=field, value=value):
                self.assert_failure()

    def test_new_unfinished_run_cannot_reuse_old_success(self) -> None:
        """New unfinished run cannot reuse old success."""
        old = dict(self.run, id=122, status='completed', conclusion='success')
        self.runs[CHECK] = [self.run, old]

        with self.assertRaises(review.ValidationPendingError) as caught:
            self.evaluate()
        self.assertEqual(caught.exception.workflows[0]['run_id'], 123)

    def test_pending_workflow_does_not_hide_failure_in_another_workflow(self) -> None:
        """Pending workflow does not hide failure in another workflow."""
        self.runs[PACKAGE] = [
            dict(self.run, path=PACKAGE, id=124, status='completed', conclusion='failure')
        ]
        for paths in ((CHECK, PACKAGE), (PACKAGE, CHECK)):
            self.policy['required_workflows'] = {name: ['Required checks'] for name in paths}
            with self.subTest(paths=paths):
                self.assert_failure()

    def test_pending_record_preserves_already_successful_validation(self) -> None:
        """Pending record preserves already successful validation."""
        self.run.update(status='completed', conclusion='success')
        self.runs[PACKAGE] = [
            dict(self.run, path=PACKAGE, id=124, status='queued', conclusion=None)
        ]
        self.policy['required_workflows'][PACKAGE] = ['Verify published packages and build TAYGA']

        with self.assertRaises(review.ValidationPendingError) as caught:
            self.evaluate()
        self.assertEqual(caught.exception.completed[0]['run_id'], 123)
        self.assertEqual(caught.exception.completed[0]['base_sha'], BASE)
        self.assertEqual(caught.exception.workflows[0]['run_id'], 124)

    def test_finished_run_still_requires_each_mandatory_job(self) -> None:
        """Finished run still requires each mandatory job."""
        self.run.update(status='completed', conclusion='success')
        for status, conclusion in (
            ('in_progress', None),
            ('completed', 'skipped'),
            ('completed', 'failure'),
        ):
            self.jobs['jobs'][0].update(status=status, conclusion=conclusion)
            with self.subTest(status=status, conclusion=conclusion):
                self.assert_failure()


class PendingAdmissionTests(unittest.TestCase):
    """Defer automated admission while recording the unfinished qualification."""

    def setUp(self) -> None:
        """Prepare completed and pending validation results for the manual admission check."""
        self.policy = policy()
        self.pr = {
            'head': {'ref': 'security/manual-repair', 'repo': {'full_name': REPO}},
            'base': {'ref': 'main', 'sha': BASE, 'repo': {'full_name': REPO}},
        }
        self.record = evidence.decision(
            {},
            head=HEAD,
            base=BASE,
            policy=canonical(self.policy),
            assessment=evidence.ReviewAssessment(
                checks=[],
                eligible=False,
                findings=['PR is outside the automatic security-update lane.'],
                reviewer_source=PRODUCER,
            ),
        )
        self.waiting = [
            {
                'workflow': PACKAGE,
                'status': 'in_progress',
                'run_id': 123,
                'run_attempt': 1,
                'url': 'https://github.com/' + REPO + '/actions/runs/123',
            }
        ]
        self.completed = [{'workflow': CHECK, 'run_id': 122}]
        self.validation_error = review.ValidationPendingError(self.waiting, self.completed)
        self.checks, self.writes = [], []

    def api(self, endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict:
        """Serve check queries and record the check mutations made by the reviewer."""
        if kwargs.get('method'):
            self.writes.append((endpoint, kwargs))
            payload = kwargs['payload']
            if kwargs['method'] == 'POST':
                check = {
                    'id': 99,
                    'app': {'id': self.policy['reviewer_app_id']},
                    **copy.deepcopy(payload),
                }
                self.checks.append(check)
            else:
                check = next(c for c in self.checks if endpoint.endswith('/' + str(c['id'])))
                check.update(copy.deepcopy(payload))
            return copy.deepcopy(check)
        if '/check-runs?' in endpoint:
            return {'total_count': len(self.checks), 'check_runs': copy.deepcopy(self.checks)}
        return self.pr

    def admit(self) -> tuple:
        """Run admission against the fixture inspection result in a temporary directory."""
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(review, 'inspect', return_value=(copy.deepcopy(self.record), self.policy)),
            patch.object(review, 'api', side_effect=self.api),
            patch.object(
                review, 'pages', return_value=[{'filename': 'automation/review/controller.py'}]
            ),
            patch.object(
                review,
                'validation_runs',
                side_effect=self.validation_error,
                return_value=self.completed,
            ) as validation,
        ):
            path = Path(temporary) / 'decision.json'
            result = review.admission(
                review.PullRequest(repo=REPO, number=16),
                decision_path=path,
                reviewer_source=PRODUCER,
                app_id=self.policy['reviewer_app_id'],
            )
            self.assertEqual(result, evidence.read(path))
            return result, validation

    def automatic(self, mode: str) -> None:
        """Configure the proposal branch and pending checks for automatic review."""
        self.policy['mode'] = mode
        self.pr['head']['ref'] = self.policy['proposal_branch']
        self.record.update(findings=[], validation_pending=self.waiting, validation=self.completed)

    def test_manual_qualification_waits_and_archives_run_identity_without_approval(self) -> None:
        """Manual qualification waits and archives run identity without approval."""
        result, validation = self.admit()

        self.assertIsNone(result['admission_check']['conclusion'])
        self.assertEqual(result['validation_pending'], self.waiting)
        self.assertEqual(result['validation'], self.completed)
        self.assertFalse(result['eligible'])
        self.assertTrue(result['admission_check']['manual_review_required'])
        self.assertTrue(validation.call_args.kwargs['manual'])
        self.assertEqual(self.checks[0]['status'], 'in_progress')
        self.assertEqual(self.checks[0]['details_url'], self.waiting[0]['url'])
        self.assertIn('Waiting', self.checks[0]['output']['title'])
        self.assertIn(str(self.waiting[0]['run_id']), self.checks[0]['output']['summary'])
        self.assertFalse(any(endpoint.endswith('/reviews') for endpoint, _ in self.writes))

    def test_stacked_pr_waits_for_main_without_claiming_qualification_or_approval(self) -> None:
        """A non-main base needs action, without a crashing notification or green admission."""
        self.pr['base']['ref'] = 'feature/parent'
        self.record['findings'] = []

        result, validation = self.admit()

        validation.assert_not_called()
        self.assertEqual(result['admission_check']['conclusion'], 'action_required')
        self.assertEqual(result['admission_state'], 'awaiting-main-base')
        self.assertFalse(result['eligible'])
        self.assertIsNone(result['approval'])
        self.assertIn('fresh qualification', self.checks[0]['output']['summary'])

        self.pr['base']['ref'] = 'main'
        result, validation = self.admit()

        validation.assert_called_once()
        self.assertIsNone(result['admission_check']['conclusion'])
        self.assertEqual(result['validation_pending'], self.waiting)

    def test_snapshot_candidate_can_receive_human_review_without_app_approval(self) -> None:
        """An outage does not prevent a qualified candidate from taking the human path."""
        self.automatic('enforce')
        self.validation_error = None
        self.record.update(
            eligible=False,
            findings=['A mandatory validation job did not pass: Current security feeds'],
            validation_pending=[],
        )

        result, validation = self.admit()

        self.assertEqual(result['admission_check']['conclusion'], 'success')
        self.assertTrue(result['admission_check']['manual_review_required'])
        self.assertFalse(result['eligible'])
        self.assertTrue(validation.call_args.kwargs['manual'])
        self.assertIsNone(result['approval'])
        self.assertFalse(any(endpoint.endswith('/reviews') for endpoint, _ in self.writes))

    def test_automatic_pending_blocks_report_only_and_enforcement_lanes(self) -> None:
        """Automatic pending blocks report only and enforcement lanes."""
        for mode in ('report-only', 'enforce'):
            self.setUp()
            self.automatic(mode)
            with self.subTest(mode=mode):
                result, validation = self.admit()
                validation.assert_not_called()

                self.assertIsNone(result['admission_check']['conclusion'])
                self.assertFalse(result['eligible'])
                self.assertEqual(len(self.writes), 1)
                self.assertEqual(self.checks[0]['status'], 'in_progress')

    def test_finished_success_completes_existing_pending_manual_check(self) -> None:
        """Complete the existing pending manual check after validation succeeds."""
        first, _ = self.admit()
        self.validation_error = None

        second, _ = self.admit()

        self.assertEqual(second['admission_check']['id'], first['admission_check']['id'])
        self.assertEqual(len(self.checks), 1)
        self.assertEqual(self.checks[0]['status'], 'completed')
        self.assertEqual(self.checks[0]['conclusion'], 'success')
        self.assertEqual(second['validation_pending'], [])
        self.assertTrue(second['admission_check']['manual_review_required'])
        self.assertIsNone(second['approval'])

    def test_real_failure_completes_existing_pending_check_as_failure(self) -> None:
        """Complete the existing pending check as failed after a terminal validation error."""
        self.admit()
        self.validation_error = MaintenanceError('Native qualification failed.')

        result, _ = self.admit()

        self.assertEqual(len(self.checks), 1)
        self.assertEqual(self.checks[0]['conclusion'], 'failure')
        self.assertIn('Native qualification failed', self.checks[0]['output']['summary'])
        self.assertEqual(result['validation_pending'], [])

    def test_eligible_automatic_enforcement_still_waits_for_separate_approval(self) -> None:
        """Eligible automatic enforcement still waits for separate approval."""
        self.automatic('enforce')
        self.admit()
        self.record.update(eligible=True, validation_pending=[])
        result, _ = self.admit()

        self.assertEqual(len(self.checks), 1)
        self.assertEqual(self.checks[0]['status'], 'in_progress')
        self.assertIsNone(result['admission_check']['conclusion'])
        self.assertIsNone(result['approval'])

    def test_automatic_failure_is_not_hidden_by_pending_metadata(self) -> None:
        """Automatic failure is not hidden by pending metadata."""
        self.automatic('enforce')
        self.record['findings'] = ['Advisory evidence changed.']

        result, _ = self.admit()

        self.assertEqual(result['admission_check']['conclusion'], 'failure')
        self.assertEqual(self.checks[0]['conclusion'], 'failure')
        self.assertIn('Advisory evidence changed', self.checks[0]['output']['summary'])

    def test_other_apps_or_sources_cannot_supply_the_waiting_check(self) -> None:
        """Other apps or sources cannot supply the waiting check."""
        for mutation in ({'app': {'id': self.policy['proposer_app_id']}}, {'head_sha': 'f' * 40}):
            self.setUp()
            self.checks = [
                {
                    'id': 98,
                    'name': 'Security update admission',
                    'head_sha': HEAD,
                    'app': {'id': self.policy['reviewer_app_id']},
                    'status': 'in_progress',
                    **mutation,
                }
            ]
            with self.subTest(mutation=mutation):
                result, _ = self.admit()

                self.assertEqual(result['admission_check']['id'], 99)
                self.assertEqual(self.checks[0]['status'], 'in_progress')

    def test_pending_inspection_cannot_submit_an_approval(self) -> None:
        """Pending inspection cannot submit an approval."""
        self.automatic('enforce')
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(review, 'inspect', return_value=(self.record, self.policy)),
            patch.object(review, 'api') as api,
        ):
            path = Path(temporary) / 'decision.json'
            evidence.write(path, self.record)

            with self.assertRaises(MaintenanceError):
                review.approve(REPO, 16, path, PRODUCER, 'true')
            api.assert_not_called()


class PendingInspectionTests(unittest.TestCase):
    """Represent pending validation in the inspection report consumed by admission."""

    def test_pending_is_structured_and_never_eligible_even_with_no_source_findings(self) -> None:
        """Pending is structured and never eligible even with no source findings."""
        value = policy()
        candidate = evidence.candidate(
            evidence.ProposalSource(REPO, BASE, canonical(value)),
            evidence.ChangedInputs({'.go-version': b'old'}, {'.go-version': b'new'}),
            [
                {
                    'id': 'test',
                    'type': 'security-fix',
                    'package': 'stdlib',
                    'ecosystem': 'Go',
                    'installed': '1.27.2',
                    'fixed': '1.27.3',
                    'source': 'https://api.osv.dev/v1/vulns/test',
                    'evidence_sha256': 'd' * 64,
                }
            ],
            PRODUCER,
        )
        pr = {
            'state': 'open',
            'draft': False,
            'number': 16,
            'html_url': 'https://github.com/' + REPO + '/pull/16',
            'base': {'sha': BASE, 'ref': 'main'},
            'head': {'sha': HEAD, 'ref': value['proposal_branch'], 'repo': {'full_name': REPO}},
            'user': {
                'login': value['proposer_login'],
                'type': 'Bot',
                'id': value['proposer_user_id'],
            },
        }

        def api(endpoint: str) -> dict:
            if '/pulls/' in endpoint:
                return pr
            return (
                {'sha': BASE}
                if endpoint.endswith('/commits/main')
                else {'merge_base_commit': {'sha': BASE}}
            )

        def contents(_repo: str, name: str, revision: str) -> bytes:
            if name == 'security/update-policy.json':
                return canonical(value)
            if name == evidence.CANDIDATE:
                return canonical(candidate)
            return b'old' if revision == BASE else b'new'

        waiting = [{'workflow': PACKAGE, 'status': 'in_progress', 'url': pr['html_url']}]
        files = [
            {'filename': '.go-version', 'status': 'modified'},
            {'filename': evidence.CANDIDATE, 'status': 'added'},
        ]
        for findings in ([], [inputs.HUMAN_NPM_REVIEW]):
            candidate['requires_human'] = bool(findings)
            with (
                self.subTest(findings=findings),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(review, 'api', side_effect=api),
                patch.object(review, 'contents', side_effect=contents),
                patch.object(review, 'pages', return_value=files),
                patch.object(evidence, 'validate_candidate', side_effect=lambda record: record),
                patch.object(review, 'validate_reasons'),
                patch.object(inputs, 'validate_changes', return_value=findings),
                patch.object(
                    review,
                    'validation_runs',
                    side_effect=review.ValidationPendingError(waiting, []),
                ),
            ):
                path = Path(temporary) / 'decision.json'
                result, _ = review.inspect(REPO, 16, PRODUCER, path)

                self.assertFalse(result['eligible'])
                self.assertEqual(result['findings'], findings)
                self.assertEqual(result['validation_pending'], waiting)
                self.assertEqual(evidence.read(path), result)
