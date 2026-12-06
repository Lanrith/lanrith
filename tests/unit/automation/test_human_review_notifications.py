"""Human-required changes create real, idempotent GitHub review requests."""

import copy
import datetime as dt
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Unpack
from unittest.mock import patch

from automation.common import MaintenanceError, canonical, digest, now
from automation.release import evidence, releases
from automation.review import controller as review
from automation.review import notifications as notify
from tests.support.automation import GitHubRequestOptions

READY_ON_CALL = 2


ROOT = Path(__file__).resolve().parents[3]
REPO, BASE, HEAD, SOURCE = 'Lanrith/lanrith', 'a' * 40, 'b' * 40, 'c' * 40


class HumanNotificationTests(unittest.TestCase):
    """Record the review request sent to the designated human reviewer."""

    def setUp(self) -> None:
        """Build the review candidate and reset the fake GitHub review and assignment records."""
        self.policy = json.loads((ROOT / 'security/update-policy.json').read_bytes())
        self.pr = {
            'number': 12,
            'state': 'open',
            'draft': False,
            'user': {
                'login': self.policy['proposer_login'],
                'id': self.policy['proposer_user_id'],
                'type': 'Bot',
            },
            'head': {'sha': HEAD, 'ref': 'security/source-change', 'repo': {'full_name': REPO}},
            'base': {'sha': BASE, 'ref': 'main', 'repo': {'full_name': REPO}},
        }
        self.permission = 'admin'
        self.review_decision = 'APPROVED'
        self.graphql_head = HEAD
        self.requests, self.reviews, self.writes, self.assignees = [], [], [], []
        self.candidate = evidence.candidate(
            evidence.ProposalSource(REPO, BASE, canonical(self.policy)),
            evidence.ChangedInputs({'.go-version': b'1.27.2\n'}, {'.go-version': b'1.27.3\n'}),
            [
                {
                    'id': 'GO-2026-6809',
                    'type': 'security-fix',
                    'ecosystem': 'Go',
                    'package': 'stdlib',
                    'installed': '1.27.2',
                    'fixed': '1.27.3',
                    'source': 'https://api.osv.dev/v1/vulns/GO-2026-6809',
                    'evidence_sha256': 'd' * 64,
                }
            ],
            SOURCE,
        )
        self.files = [
            {'filename': '.go-version', 'status': 'modified'},
            {'filename': evidence.CANDIDATE, 'status': 'added'},
        ]
        self.main = BASE
        self.runs, self.jobs = {}, {}
        for index, (path, names) in enumerate(self.policy['required_workflows'].items(), 100):
            self.runs[path] = [
                {
                    'id': index,
                    'run_attempt': 1,
                    'head_sha': HEAD,
                    'event': 'pull_request',
                    'path': path,
                    'head_repository': {'full_name': REPO},
                    'status': 'completed',
                    'conclusion': 'success',
                    'updated_at': now(),
                    'html_url': 'https://example.test/run/' + str(index),
                    'pull_requests': [{'number': 12, 'head': {'sha': HEAD}, 'base': {'sha': BASE}}],
                }
            ]
            self.jobs[index] = {
                'total_count': len(names),
                'jobs': [
                    {
                        'id': index * 10 + n,
                        'name': name,
                        'status': 'completed',
                        'conclusion': 'success',
                    }
                    for n, name in enumerate(names)
                ],
            }

    def _apply_request(self, endpoint: str, kwargs: GitHubRequestOptions) -> dict | None:
        self.writes.append((endpoint, kwargs))
        if endpoint.endswith('/requested_reviewers'):
            if kwargs['method'] == 'DELETE':
                self.requests.clear()
                return None
            self.requests.append({'login': notify.HUMAN_REVIEWER})
            return {'requested_reviewers': self.requests}
        self.assignees.append({'login': notify.HUMAN_REVIEWER})
        return {'assignees': self.assignees}

    def _workflow_response(self, endpoint: str) -> dict:
        if '/jobs?' in endpoint:
            return self.jobs[int(endpoint.split('/runs/')[1].split('/', maxsplit=1)[0])]
        path = (
            '.github/workflows/' + endpoint.split('/workflows/')[1].split('/runs?', maxsplit=1)[0]
        )
        return {'workflow_runs': self.runs[path]}

    def _review_subject(self, endpoint: str) -> dict:
        if endpoint.endswith('/requested_reviewers'):
            return {'users': self.requests}
        if '/issues/' in endpoint:
            return {'number': 12, 'state': 'open', 'assignees': self.assignees}
        return copy.deepcopy(self.pr)

    def api(self, endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | None:
        """Record review mutations and serve the pull request and issue details."""
        if endpoint == 'graphql':
            return {
                'data': {
                    'repository': {
                        'pullRequest': {
                            'number': 12,
                            'headRefOid': self.graphql_head,
                            'baseRefOid': BASE,
                            'reviewDecision': self.review_decision,
                        }
                    }
                }
            }
        if kwargs.get('method'):
            return self._apply_request(endpoint, kwargs)
        if '/collaborators/' in endpoint:
            return {
                'permission': self.permission,
                'user': {'login': notify.HUMAN_REVIEWER, 'type': 'User', 'id': 7},
            }
        if endpoint.endswith('/commits/main'):
            return {'sha': self.main}
        if '/jobs?' in endpoint or '/workflows/' in endpoint:
            return self._workflow_response(endpoint)
        return self._review_subject(endpoint)

    def pages(self, endpoint: str) -> list:
        """Supply the fixture files, reviews or pull requests for a paginated query."""
        if '/files?' in endpoint:
            return self.files
        if '/reviews?' in endpoint:
            return self.reviews
        return [self.pr]

    def contents(self, _repo: str, name: str, _source: str) -> bytes:
        """Encode the requested update policy or candidate record."""
        return canonical(self.policy if name == 'security/update-policy.json' else self.candidate)

    def request(self) -> dict:
        """Request human review using the fixture API and policy."""
        with (
            patch.object(notify, 'api', side_effect=self.api),
            patch.object(notify, 'pages', side_effect=self.pages),
            patch.object(notify, 'contents', side_effect=self.contents),
        ):
            return notify.request_review(REPO, 12, HEAD, 'Human-required source change.')

    def route(self, enabled: str = 'true') -> dict:
        """Route the current proposal using the selected approval setting."""
        with (
            patch.object(notify, 'api', side_effect=self.api),
            patch.object(notify, 'pages', side_effect=self.pages),
            patch.object(notify, 'contents', side_effect=self.contents),
        ):
            return notify.route(REPO, 12, SOURCE, enabled)

    def test_stacked_pr_defers_without_requesting_review_or_crashing(self) -> None:
        """A feature base cannot inherit main qualification or trigger premature review."""
        self.pr['base']['ref'] = 'feature/parent'

        record = self.request()

        self.assertEqual(record['state'], 'deferred-non-main-base')
        self.assertEqual(record['base_sha'], BASE)
        self.assertEqual(self.writes, [])

        self.pr['base']['ref'] = 'main'
        self.jobs[100]['jobs'][0]['conclusion'] = 'failure'

        self.assertEqual(self.request()['state'], 'deferred-ci-unqualified')
        self.assertEqual(self.requests, [])

    def test_request_posts_only_the_configured_human_and_never_an_approval(self) -> None:
        """Request posts only the configured human and never an approval."""
        self.assertEqual(self.request()['state'], 'requested')
        self.assertEqual(
            self.writes,
            [
                (
                    'repos/' + REPO + '/pulls/12/requested_reviewers',
                    {'method': 'POST', 'payload': {'reviewers': ['mikenorgate']}},
                )
            ],
        )

    def test_pending_requests_are_not_repeated_on_each_ci_completion(self) -> None:
        """Pending requests are not repeated on each CI completion."""
        self.request()

        self.assertEqual(self.request()['state'], 'already-requested')
        self.assertEqual(len(self.writes), 1)

    def test_current_human_review_is_respected_and_new_heads_get_a_new_request(self) -> None:
        """Current human review is respected and new heads get a new request."""
        self.reviews = [
            {'id': 9, 'state': 'APPROVED', 'commit_id': HEAD, 'user': {'login': 'mikenorgate'}}
        ]

        self.assertEqual(self.request()['state'], 'already-reviewed-current-head')
        self.assertEqual(self.writes, [])
        self.reviews[0]['commit_id'] = 'd' * 40

        self.assertEqual(self.request()['state'], 'requested')

    def test_drafts_and_closed_prs_do_not_notify_until_ready(self) -> None:
        """Drafts and closed PRs do not notify until ready."""
        self.pr['draft'] = True

        self.assertEqual(self.route()['state'], 'deferred-draft-or-closed')
        self.assertEqual(self.writes, [])
        self.pr['draft'] = False

        self.assertEqual(self.route()['state'], 'requested')

    def test_invalid_role_or_changed_subject_cannot_claim_notification_success(self) -> None:
        """Invalid role or changed subject cannot claim notification success."""
        self.permission = 'read'

        with self.assertRaises(MaintenanceError):
            self.request()
        self.assertEqual(self.writes, [])
        self.permission = 'admin'
        self.review_decision = 'APPROVED'
        self.graphql_head = HEAD
        self.pr['head']['sha'] = 'e' * 40

        with self.assertRaises(MaintenanceError):
            self.request()
        self.assertEqual(self.writes, [])

    def test_human_authored_pr_assigns_attention_instead_of_self_review(self) -> None:
        """Assign attention to a human-authored proposal without requesting self-review."""
        self.pr['user']['login'] = 'mikenorgate'

        self.assertEqual(self.route()['attention_assignment']['state'], 'assigned')
        self.assertTrue(self.writes[0][0].endswith('/issues/12/assignees'))
        self.route()

        self.assertEqual(len(self.writes), 1)

    def test_valid_automatic_candidate_waits_for_app_validation_without_human_noise(self) -> None:
        """Valid automatic candidate waits for app validation without human noise."""
        self.pr['head']['ref'] = self.policy['proposal_branch']

        self.assertEqual(self.route()['state'], 'awaiting-independent-automatic-validation')
        self.assertEqual(self.writes, [])

    def test_human_flag_report_only_or_disabled_approval_requests_review(self) -> None:
        """Request human review when policy or the proposal flags require it."""
        for mode in ('human', 'pilot', 'disabled'):
            self.setUp()
            self.pr['head']['ref'] = self.policy['proposal_branch']
            if mode == 'human':
                self.candidate['requires_human'] = True
                subject = {
                    k: self.candidate[k]
                    for k in (
                        'repository',
                        'base_sha',
                        'changes',
                        'reasons',
                        'policy_sha256',
                        'producer_sha',
                        'requires_human',
                    )
                }
                self.candidate['candidate_id'] = digest(canonical(subject))
            elif mode == 'pilot':
                self.policy['mode'] = 'report-only'
            with self.subTest(mode=mode):
                self.assertEqual(
                    self.route('false' if mode == 'disabled' else 'true')['state'], 'requested'
                )

    def test_forged_author_policy_producer_or_file_scope_cannot_suppress_review(self) -> None:
        """Forged author policy producer or file scope cannot suppress review."""
        for attack in ('author', 'policy', 'producer', 'files'):
            self.setUp()
            self.pr['head']['ref'] = self.policy['proposal_branch']
            if attack == 'author':
                self.pr['user']['login'] = 'attacker'
            elif attack == 'policy':
                self.candidate['policy_sha256'] = 'f' * 64
            elif attack == 'producer':
                self.candidate['producer_sha'] = 'f' * 40
            else:
                self.files.append(
                    {'filename': 'automation/review/controller.py', 'status': 'modified'}
                )
            with self.subTest(attack=attack):
                self.assertEqual(self.route()['state'], 'requested')

    def test_untrusted_event_cannot_choose_a_review_target(self) -> None:
        """Untrusted event cannot choose a review target."""
        event = {
            'repository': {'full_name': REPO},
            'workflow_run': {
                'event': 'push',
                'head_sha': HEAD,
                'path': '.github/workflows/review-routing.yml',
            },
        }

        with self.assertRaises(MaintenanceError):
            notify.event_requests(REPO, event, SOURCE, 'true')

    def test_missing_api_confirmation_cannot_be_recorded_as_a_sent_request(self) -> None:
        """Missing API confirmation cannot be recorded as a sent request."""

        def api(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list | None:
            if kwargs.get('method'):
                return {'requested_reviewers': []}
            return self.api(endpoint, **kwargs)

        with (
            patch.object(notify, 'api', side_effect=api),
            patch.object(notify, 'pages', side_effect=self.pages),
            patch.object(notify, 'contents', side_effect=self.contents),
            self.assertRaises(MaintenanceError),
        ):
            notify.request_review(REPO, 12, HEAD, 'Human required.')

    def test_blocked_resolver_assigns_the_attention_issue_when_no_pr_can_be_formed(self) -> None:
        """Blocked resolver assigns the attention issue when no PR can be formed."""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'blocked.json'
            evidence.write(
                path,
                {
                    'error': 'A new module requires human review.',
                    'run_url': 'https://example.test/run',
                },
            )
            with (
                patch.dict(os.environ, {'GITHUB_RUN_ID': '123'}),
                patch.object(releases, 'pages', return_value=[]),
                patch.object(releases, 'api', return_value={'number': 42}),
                patch.object(
                    notify, 'assign_attention', return_value={'state': 'assigned'}
                ) as assign,
            ):
                releases.blocked_issue(REPO, path)
                assign.assert_called_once_with(REPO, 42)

    def test_admission_defers_manual_review_until_ci_passes(self) -> None:
        """Admission defers manual review until CI passes."""
        for state in ('completed', 'pending', 'failed'):
            self.setUp()
            record = {
                'candidate': {},
                'head_sha': HEAD,
                'base_sha': BASE,
                'findings': ['Outside automatic source inputs.'],
                'eligible': False,
                'validation_pending': [],
            }

            def api(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict:
                if '/check-runs?' in endpoint:
                    return {'total_count': 0, 'check_runs': []}
                if kwargs.get('method'):
                    return {'id': 99, 'app': {'id': self.policy['reviewer_app_id']}}
                return self.pr

            waiting = review.ValidationPendingError(
                [{'workflow': 'CI', 'status': 'in_progress', 'url': 'https://example.test/run'}], []
            )
            with (
                self.subTest(state=state),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(review, 'inspect', return_value=(record, self.policy)),
                patch.object(review, 'api', side_effect=api),
                patch.object(review, 'pages', return_value=[]),
                patch.object(
                    review,
                    'validation_runs',
                    side_effect=None
                    if state == 'completed'
                    else waiting
                    if state == 'pending'
                    else MaintenanceError('CI failed'),
                    return_value=[],
                ),
                patch.object(notify, 'api', side_effect=self.api),
                patch.object(notify, 'pages', side_effect=self.pages),
                patch.object(notify, 'contents', side_effect=self.contents),
            ):
                result = review.admission(
                    review.PullRequest(repo=REPO, number=12),
                    decision_path=Path(temporary) / 'record.json',
                    reviewer_source=SOURCE,
                    app_id=self.policy['reviewer_app_id'],
                    notify=True,
                )
                expected = {
                    'completed': 'requested',
                    'pending': 'deferred-ci-pending',
                    'failed': 'deferred-ci-unqualified',
                }

                self.assertEqual(result['human_review_request']['state'], expected[state])
                self.assertEqual(len(self.writes), 1 if state == 'completed' else 0)

    def test_every_missing_running_or_unsuccessful_build_defers_the_request(self) -> None:
        """Defer review while any required build is missing, running or unsuccessful."""
        for path in self.policy['required_workflows']:
            for state in (
                'missing',
                'queued',
                'in_progress',
                'failure',
                'cancelled',
                'skipped',
                'timed_out',
            ):
                self.setUp()
                if state == 'missing':
                    self.runs[path] = []
                elif state in ('queued', 'in_progress'):
                    self.runs[path][0].update(status=state, conclusion=None)
                else:
                    self.runs[path][0]['conclusion'] = state
                with self.subTest(path=path, state=state):
                    self.assertTrue(self.request()['state'].startswith('deferred-ci-'))
                    self.assertEqual(self.writes, [])

    def test_stale_other_pr_base_head_or_skipped_mandatory_job_cannot_notify(self) -> None:
        """Stale other PR base head or skipped mandatory job cannot notify."""
        for mutation in ('stale', 'head', 'base', 'pr', 'job', 'advanced-main'):
            self.setUp()
            path = '.github/workflows/package-check.yml'
            run = self.runs[path][0]
            if mutation == 'stale':
                run['updated_at'] = (dt.datetime.now(dt.UTC) - dt.timedelta(hours=13)).isoformat()
            elif mutation == 'head':
                run['head_sha'] = 'd' * 40
            elif mutation == 'base':
                run['pull_requests'][0]['base']['sha'] = 'd' * 40
            elif mutation == 'pr':
                run['pull_requests'][0]['number'] = 99
            elif mutation == 'job':
                self.jobs[run['id']]['jobs'][0]['conclusion'] = 'skipped'
            else:
                self.main = 'd' * 40
            with self.subTest(mutation=mutation):
                self.assertEqual(self.request()['state'], 'deferred-ci-unqualified')
                self.assertEqual(self.writes, [])

    def test_last_successful_build_event_releases_one_idempotent_review_request(self) -> None:
        """Send a single review request after the last required build succeeds."""
        path = '.github/workflows/package-check.yml'
        self.runs[path][0].update(status='in_progress', conclusion=None)
        event = {
            'repository': {'full_name': REPO},
            'workflow_run': {'event': 'pull_request', 'head_sha': HEAD, 'path': path},
        }
        with (
            patch.object(notify, 'api', side_effect=self.api),
            patch.object(notify, 'pages', side_effect=self.pages),
            patch.object(notify, 'contents', side_effect=self.contents),
        ):
            self.assertEqual(
                notify.event_requests(REPO, event, SOURCE, 'true')['requests'][0]['state'],
                'deferred-ci-pending',
            )
            self.assertEqual(self.writes, [])
            self.runs[path][0].update(status='completed', conclusion='success')

            self.assertEqual(
                notify.event_requests(REPO, event, SOURCE, 'true')['requests'][0]['state'],
                'requested',
            )
            self.assertEqual(
                notify.event_requests(REPO, event, SOURCE, 'true')['requests'][0]['state'],
                'already-requested',
            )

        self.assertEqual(len(self.writes), 1)

    def test_a_new_rerun_withdraws_the_pending_request_and_only_success_reissues_it(self) -> None:
        """Withdraw the request during a rerun and reissue it only after success."""
        self.request()
        run = self.runs['.github/workflows/package-check.yml'][0]
        run.update(run_attempt=2, status='in_progress', conclusion=None)
        deferred = self.request()

        self.assertEqual(deferred['state'], 'deferred-ci-pending')
        self.assertEqual(deferred['previous_request'], 'withdrawn-until-ci-passes')
        self.assertEqual(self.requests, [])
        run.update(status='completed', conclusion='failure')

        self.assertEqual(self.request()['state'], 'deferred-ci-unqualified')
        self.assertEqual(len(self.writes), 2)
        run.update(run_attempt=3, conclusion='success')

        self.assertEqual(self.request()['state'], 'requested')
        self.assertEqual(len(self.writes), 3)

    def test_a_rerun_started_during_readiness_check_cannot_use_the_previous_success(self) -> None:
        """A rerun started during readiness check cannot use the previous success."""
        previous = notify.qualification
        calls = []

        def readiness(repo: str, pr: dict) -> dict:
            calls.append(True)
            if len(calls) == READY_ON_CALL:
                self.runs['.github/workflows/package-check.yml'][0].update(
                    status='queued', conclusion=None, run_attempt=2
                )
            return previous(repo, pr)

        with patch.object(notify, 'qualification', side_effect=readiness):
            self.assertEqual(self.request()['state'], 'deferred-ci-pending')

        self.assertEqual(self.writes, [])

    def test_a_new_head_is_notified_only_after_its_own_builds_pass(self) -> None:
        """A new head is notified only after its own builds pass."""
        self.request()
        self.pr['head']['sha'] = 'e' * 40
        for path in self.runs:
            self.runs[path] = []
        with (
            patch.object(notify, 'api', side_effect=self.api),
            patch.object(notify, 'pages', side_effect=self.pages),
            patch.object(notify, 'contents', side_effect=self.contents),
        ):
            result = notify.request_review(REPO, 12, 'e' * 40, 'Changed source needs review.')

        self.assertEqual(result['state'], 'deferred-ci-pending')
        self.assertEqual(self.requests, [])

    def test_docs_only_pr_uses_the_existing_source_only_qualification_rule(self) -> None:
        """Docs only PR uses the existing source only qualification rule."""
        self.files = [{'filename': 'docs/security-maintenance.md', 'status': 'modified'}]
        self.runs['.github/workflows/package-check.yml'] = []

        self.assertEqual(self.request()['state'], 'requested')

    def test_automatic_candidates_do_not_keep_a_premature_human_request(self) -> None:
        """Automatic candidates do not keep a premature human request."""
        self.pr['head']['ref'] = self.policy['proposal_branch']
        self.requests = [{'login': 'mikenorgate'}]
        self.runs['.github/workflows/package-check.yml'][0].update(
            status='in_progress', conclusion=None
        )

        self.assertEqual(self.route()['state'], 'deferred-ci-pending')
        self.assertEqual(self.requests, [])
        self.assertEqual(self.writes[0][1]['method'], 'DELETE')

    def test_forged_candidate_cannot_turn_failed_ci_into_a_human_review_request(self) -> None:
        """Forged candidate cannot turn failed CI into a human review request."""
        self.pr['head']['ref'] = self.policy['proposal_branch']
        self.candidate['producer_sha'] = 'f' * 40
        self.runs['.github/workflows/check.yml'][0]['conclusion'] = 'failure'

        self.assertEqual(self.route()['state'], 'deferred-ci-unqualified')
        self.assertEqual(self.writes, [])

    def test_head_or_base_change_before_post_cannot_request_review(self) -> None:
        """Head or base change before post cannot request review."""

        def check_changed_revision(subject: str) -> None:
            self.setUp()
            reads = []

            def api(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list | None:
                value = self.api(endpoint, **kwargs)
                if endpoint == 'repos/' + REPO + '/pulls/12' and not kwargs.get('method'):
                    reads.append(True)
                    if len(reads) > 1:
                        value[subject]['sha'] = 'e' * 40
                return value

            with (
                self.subTest(subject=subject),
                patch.object(notify, 'api', side_effect=api),
                patch.object(notify, 'pages', side_effect=self.pages),
                patch.object(notify, 'contents', side_effect=self.contents),
                self.assertRaises(MaintenanceError),
            ):
                notify.request_review(REPO, 12, HEAD, 'Source review.')
            self.assertEqual(self.writes, [])

        for subject in ('head', 'base'):
            check_changed_revision(subject)

    def test_last_push_gate_requests_fresh_review_despite_a_displayed_approval(self) -> None:
        """Request review when the previous approval no longer satisfies GitHub."""
        self.reviews = [
            {'id': 9, 'state': 'APPROVED', 'commit_id': HEAD, 'user': {'login': 'mikenorgate'}}
        ]
        self.review_decision = 'REVIEW_REQUIRED'
        result = self.request()
        self.assertEqual(result['state'], 'requested')
        self.assertEqual(result['previous_review_id'], 9)
        self.assertIn('latest push', result['reason'])
        self.assertEqual(self.request()['state'], 'already-requested')
        self.assertEqual(len(self.writes), 1)

    def test_displayed_approval_cannot_notify_while_ci_is_pending_or_failed(self) -> None:
        """Defer review requests until the current head passes validation."""
        self.reviews = [
            {'id': 9, 'state': 'APPROVED', 'commit_id': HEAD, 'user': {'login': 'mikenorgate'}}
        ]
        self.review_decision = 'REVIEW_REQUIRED'
        for status, conclusion in (('in_progress', None), ('completed', 'failure')):
            self.runs['.github/workflows/check.yml'][0].update(status=status, conclusion=conclusion)
            with self.subTest(status=status):
                self.assertTrue(self.request()['state'].startswith('deferred-ci-'))
                self.assertEqual(self.writes, [])

    def test_review_decision_cannot_be_used_for_another_head_or_unknown_state(self) -> None:
        """Reject stale or unrecognized protected-branch review decisions."""
        self.reviews = [
            {'id': 9, 'state': 'APPROVED', 'commit_id': HEAD, 'user': {'login': 'mikenorgate'}}
        ]
        for head, decision in (('d' * 40, 'APPROVED'), (HEAD, None)):
            self.graphql_head, self.review_decision = head, decision
            with self.subTest(head=head, decision=decision), self.assertRaises(MaintenanceError):
                self.request()
            self.assertEqual(self.writes, [])

    def test_changes_requested_remains_a_reviewed_state(self) -> None:
        """Respect an outstanding request for changes."""
        self.reviews = [
            {
                'id': 9,
                'state': 'CHANGES_REQUESTED',
                'commit_id': HEAD,
                'user': {'login': 'mikenorgate'},
            }
        ]
        self.review_decision = 'CHANGES_REQUESTED'
        self.assertEqual(self.request()['state'], 'already-reviewed-current-head')
        self.assertEqual(self.writes, [])


class ApprovalFailureCliEvidenceTests(unittest.TestCase):
    """Check the evidence left when automatic approval requires human intervention."""

    def test_an_automatic_approval_failure_requests_and_records_human_attention(self) -> None:
        """An automatic approval failure requests and records human attention."""
        spec = importlib.util.spec_from_file_location(
            'maintenance_failed_approval_entry', ROOT / 'scripts/maintenance/security_updates.py'
        )
        entry = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(entry)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'update-record.json'

            def blocked(*_args: object) -> None:
                evidence.write(
                    path,
                    {
                        'eligible': False,
                        'findings': [],
                        'approval': {'review_id': 21},
                        'head_sha': HEAD,
                    },
                )
                msg = 'Repository write authority was revoked'
                raise MaintenanceError(msg)

            with (
                patch(
                    'sys.argv',
                    [
                        'security_updates.py',
                        'approve',
                        '--repository',
                        REPO,
                        '--source',
                        SOURCE,
                        '--pr',
                        '12',
                        '--output',
                        str(path),
                    ],
                ),
                patch.object(entry.review, 'approve', side_effect=blocked),
                patch.object(
                    entry.notifications, 'request_review', return_value={'state': 'requested'}
                ) as request,
                self.assertRaises(MaintenanceError),
            ):
                entry.main()
            self.assertEqual(request.call_args.args[:3], (REPO, 12, HEAD))
            self.assertEqual(evidence.read(path)['human_review_request']['state'], 'requested')

    def test_actual_submitted_review_survives_cli_error_handling(self) -> None:
        """Actual submitted review survives cli error handling."""
        spec = importlib.util.spec_from_file_location(
            'maintenance_entry', ROOT / 'scripts/maintenance/security_updates.py'
        )
        entry = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(entry)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'update-record.json'

            def blocked(*_args: object) -> None:
                evidence.write(
                    path, {'eligible': False, 'findings': [], 'approval': {'review_id': 21}}
                )
                evidence.write(
                    path.with_name('approval-recheck.json'),
                    {'eligible': True, 'findings': [], 'approval': None},
                )
                msg = 'Authority check failed'
                raise MaintenanceError(msg)

            with (
                patch(
                    'sys.argv',
                    [
                        'security_updates.py',
                        'approve',
                        '--repository',
                        REPO,
                        '--source',
                        SOURCE,
                        '--pr',
                        '12',
                        '--output',
                        str(path),
                    ],
                ),
                patch.object(entry.review, 'approve', side_effect=blocked),
                self.assertRaises(MaintenanceError),
            ):
                entry.main()
            self.assertEqual(evidence.read(path)['approval']['review_id'], 21)
