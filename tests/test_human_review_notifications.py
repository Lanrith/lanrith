"""Human-required changes create real, idempotent GitHub review requests."""
import copy
import datetime
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from automation import evidence, notifications as notify, releases, review
from automation.common import MaintenanceError, canonical, digest, now

ROOT = Path(__file__).resolve().parents[1]
REPO, BASE, HEAD, SOURCE = 'Lanrith/lanrith', 'a'*40, 'b'*40, 'c'*40


class HumanNotificationTests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((ROOT/'security/update-policy.json').read_bytes())
        self.pr = {'number': 12, 'state': 'open', 'draft': False,
            'user': {'login': self.policy['proposer_login'], 'id': self.policy['proposer_user_id'], 'type': 'Bot'},
            'head': {'sha': HEAD, 'ref': 'security/source-change', 'repo': {'full_name': REPO}},
            'base': {'sha': BASE, 'ref': 'main', 'repo': {'full_name': REPO}}}
        self.permission = 'admin'
        self.review_decision = 'APPROVED'
        self.graphql_head = HEAD
        self.requests, self.reviews, self.writes, self.assignees = [], [], [], []
        self.candidate = evidence.candidate(REPO, BASE, canonical(self.policy), {'.go-version': b'1.27.2\n'},
            {'.go-version': b'1.27.3\n'}, [{'id': 'GO-2026-6809', 'type': 'security-fix', 'ecosystem': 'Go',
                'package': 'stdlib', 'installed': '1.27.2', 'fixed': '1.27.3',
                'source': 'https://api.osv.dev/v1/vulns/GO-2026-6809', 'evidence_sha256': 'd'*64}], SOURCE)
        self.files = [{'filename': '.go-version', 'status': 'modified'}, {'filename': evidence.CANDIDATE, 'status': 'added'}]
        self.main = BASE
        self.runs, self.jobs = {}, {}
        for index, (path, names) in enumerate(self.policy['required_workflows'].items(), 100):
            self.runs[path] = [{'id': index, 'run_attempt': 1, 'head_sha': HEAD, 'event': 'pull_request',
                'path': path, 'head_repository': {'full_name': REPO}, 'status': 'completed',
                'conclusion': 'success', 'updated_at': now(), 'html_url': 'https://example.test/run/'+str(index),
                'pull_requests': [{'number': 12, 'head': {'sha': HEAD}, 'base': {'sha': BASE}}]}]
            self.jobs[index] = {'total_count': len(names), 'jobs': [{'id': index*10+n, 'name': name,
                'status': 'completed', 'conclusion': 'success'} for n, name in enumerate(names)]}

    def api(self, endpoint, **kwargs):
        if endpoint == 'graphql':
            return {'data': {'repository': {'pullRequest': {'number': 12, 'headRefOid': self.graphql_head,
                'baseRefOid': BASE, 'reviewDecision': self.review_decision}}}}
        if kwargs.get('method'):
            self.writes.append((endpoint, kwargs))
            if endpoint.endswith('/requested_reviewers'):
                if kwargs['method'] == 'DELETE':
                    self.requests.clear()
                    return None
                self.requests.append({'login': notify.HUMAN_REVIEWER})
                return {'requested_reviewers': self.requests}
            self.assignees.append({'login': notify.HUMAN_REVIEWER})
            return {'assignees': self.assignees}
        if '/collaborators/' in endpoint:
            return {'permission': self.permission, 'user': {'login': notify.HUMAN_REVIEWER, 'type': 'User', 'id': 7}}
        if endpoint.endswith('/commits/main'):
            return {'sha': self.main}
        if '/jobs?' in endpoint:
            return self.jobs[int(endpoint.split('/runs/')[1].split('/')[0])]
        if '/workflows/' in endpoint:
            path = '.github/workflows/'+endpoint.split('/workflows/')[1].split('/runs?')[0]
            return {'workflow_runs': self.runs[path]}
        if endpoint.endswith('/requested_reviewers'):
            return {'users': self.requests}
        if '/issues/' in endpoint:
            return {'number': 12, 'state': 'open', 'assignees': self.assignees}
        return copy.deepcopy(self.pr)

    def pages(self, endpoint):
        if '/files?' in endpoint:
            return self.files
        if '/reviews?' in endpoint:
            return self.reviews
        return [self.pr]

    def contents(self, repo, name, source):
        return canonical(self.policy if name == 'security/update-policy.json' else self.candidate)

    def request(self):
        with patch.object(notify, 'api', side_effect=self.api), patch.object(notify, 'pages', side_effect=self.pages), \
                patch.object(notify, 'contents', side_effect=self.contents):
            return notify.request_review(REPO, 12, HEAD, 'Human-required source change.')

    def route(self, enabled='true'):
        with patch.object(notify, 'api', side_effect=self.api), patch.object(notify, 'pages', side_effect=self.pages), \
                patch.object(notify, 'contents', side_effect=self.contents):
            return notify.route(REPO, 12, SOURCE, enabled)

    def test_request_posts_only_the_configured_human_and_never_an_approval(self):
        self.assertEqual(self.request()['state'], 'requested')
        self.assertEqual(self.writes, [('repos/'+REPO+'/pulls/12/requested_reviewers',
            {'method': 'POST', 'payload': {'reviewers': ['mikenorgate']}})])

    def test_pending_requests_are_not_repeated_on_each_ci_completion(self):
        self.request()
        self.assertEqual(self.request()['state'], 'already-requested')
        self.assertEqual(len(self.writes), 1)

    def test_current_human_review_is_respected_and_new_heads_get_a_new_request(self):
        self.reviews = [{'id': 9, 'state': 'APPROVED', 'commit_id': HEAD, 'user': {'login': 'mikenorgate'}}]
        self.assertEqual(self.request()['state'], 'already-reviewed-current-head')
        self.assertEqual(self.writes, [])
        self.reviews[0]['commit_id'] = 'd'*40
        self.assertEqual(self.request()['state'], 'requested')

    def test_last_push_gate_requests_fresh_review_despite_a_displayed_approval(self):
        self.reviews = [{'id': 9, 'state': 'APPROVED', 'commit_id': HEAD, 'user': {'login': 'mikenorgate'}}]
        self.review_decision = 'REVIEW_REQUIRED'
        result = self.request()
        self.assertEqual(result['state'], 'requested')
        self.assertEqual(result['previous_review_id'], 9)
        self.assertIn('latest push', result['reason'])
        self.assertEqual(self.request()['state'], 'already-requested')
        self.assertEqual(len(self.writes), 1)

    def test_displayed_approval_cannot_notify_while_ci_is_pending_or_failed(self):
        self.reviews = [{'id': 9, 'state': 'APPROVED', 'commit_id': HEAD, 'user': {'login': 'mikenorgate'}}]
        self.review_decision = 'REVIEW_REQUIRED'
        for status, conclusion in (('in_progress', None), ('completed', 'failure')):
            self.runs['.github/workflows/check.yml'][0].update(status=status, conclusion=conclusion)
            with self.subTest(status=status):
                self.assertTrue(self.request()['state'].startswith('deferred-ci-'))
                self.assertEqual(self.writes, [])

    def test_review_decision_cannot_be_used_for_another_head_or_unknown_state(self):
        self.reviews = [{'id': 9, 'state': 'APPROVED', 'commit_id': HEAD, 'user': {'login': 'mikenorgate'}}]
        for head, decision in (('d'*40, 'APPROVED'), (HEAD, None)):
            self.graphql_head, self.review_decision = head, decision
            with self.subTest(head=head, decision=decision), self.assertRaises(MaintenanceError):
                self.request()
            self.assertEqual(self.writes, [])

    def test_changes_requested_remains_a_reviewed_state(self):
        self.reviews = [{'id': 9, 'state': 'CHANGES_REQUESTED', 'commit_id': HEAD, 'user': {'login': 'mikenorgate'}}]
        self.review_decision = 'CHANGES_REQUESTED'
        self.assertEqual(self.request()['state'], 'already-reviewed-current-head')
        self.assertEqual(self.writes, [])

    def test_drafts_and_closed_prs_do_not_notify_until_ready(self):
        self.pr['draft'] = True
        self.assertEqual(self.route()['state'], 'deferred-draft-or-closed')
        self.assertEqual(self.writes, [])
        self.pr['draft'] = False
        self.assertEqual(self.route()['state'], 'requested')

    def test_invalid_role_or_changed_subject_cannot_claim_notification_success(self):
        self.permission = 'read'
        with self.assertRaises(MaintenanceError):
            self.request()
        self.assertEqual(self.writes, [])
        self.permission = 'admin'
        self.pr['head']['sha'] = 'e'*40
        with self.assertRaises(MaintenanceError):
            self.request()
        self.assertEqual(self.writes, [])

    def test_human_authored_pr_assigns_attention_instead_of_self_review(self):
        self.pr['user']['login'] = 'mikenorgate'
        self.assertEqual(self.route()['attention_assignment']['state'], 'assigned')
        self.assertTrue(self.writes[0][0].endswith('/issues/12/assignees'))
        self.route()
        self.assertEqual(len(self.writes), 1)

    def test_valid_automatic_candidate_waits_for_app_validation_without_human_noise(self):
        self.pr['head']['ref'] = self.policy['proposal_branch']
        self.assertEqual(self.route()['state'], 'awaiting-independent-automatic-validation')
        self.assertEqual(self.writes, [])

    def test_human_flag_report_only_or_disabled_approval_requests_review(self):
        for mode in ('human', 'pilot', 'disabled'):
            self.setUp()
            self.pr['head']['ref'] = self.policy['proposal_branch']
            if mode == 'human':
                self.candidate['requires_human'] = True
                subject = {k: self.candidate[k] for k in ('repository', 'base_sha', 'changes', 'reasons', 'policy_sha256', 'producer_sha', 'requires_human')}
                self.candidate['candidate_id'] = digest(canonical(subject))
            elif mode == 'pilot':
                self.policy['mode'] = 'report-only'
            with self.subTest(mode=mode):
                self.assertEqual(self.route('false' if mode == 'disabled' else 'true')['state'], 'requested')

    def test_forged_author_policy_producer_or_file_scope_cannot_suppress_review(self):
        for attack in ('author', 'policy', 'producer', 'files'):
            self.setUp()
            self.pr['head']['ref'] = self.policy['proposal_branch']
            if attack == 'author': self.pr['user']['login'] = 'attacker'
            elif attack == 'policy': self.candidate['policy_sha256'] = 'f'*64
            elif attack == 'producer': self.candidate['producer_sha'] = 'f'*40
            else: self.files.append({'filename': 'automation/review.py', 'status': 'modified'})
            with self.subTest(attack=attack):
                self.assertEqual(self.route()['state'], 'requested')

    def test_untrusted_event_cannot_choose_a_review_target(self):
        event = {'repository': {'full_name': REPO}, 'workflow_run': {'event': 'push', 'head_sha': HEAD, 'path': '.github/workflows/review-routing.yml'}}
        with self.assertRaises(MaintenanceError):
            notify.event_requests(REPO, event, SOURCE, 'true')

    def test_missing_api_confirmation_cannot_be_recorded_as_a_sent_request(self):
        def api(endpoint, **kwargs):
            if kwargs.get('method'):
                return {'requested_reviewers': []}
            return self.api(endpoint, **kwargs)
        with patch.object(notify, 'api', side_effect=api), patch.object(notify, 'pages', side_effect=self.pages), \
                patch.object(notify, 'contents', side_effect=self.contents), \
                self.assertRaises(MaintenanceError):
            notify.request_review(REPO, 12, HEAD, 'Human required.')

    def test_blocked_resolver_assigns_the_attention_issue_when_no_pr_can_be_formed(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'blocked.json'
            evidence.write(path, {'error': 'A new module requires human review.', 'run_url': 'https://example.test/run'})
            with patch.dict(os.environ, {'GITHUB_RUN_ID': '123'}), \
                    patch.object(releases, 'pages', return_value=[]), patch.object(releases, 'api', return_value={'number': 42}), \
                    patch.object(notify, 'assign_attention', return_value={'state': 'assigned'}) as assign:
                releases.blocked_issue(REPO, path)
                assign.assert_called_once_with(REPO, 42)

    def test_admission_defers_manual_review_until_ci_passes(self):
        for state in ('completed', 'pending', 'failed'):
            self.setUp()
            record = {'candidate': {}, 'head_sha': HEAD, 'base_sha': BASE, 'findings': ['Outside automatic source inputs.'],
                      'eligible': False, 'validation_pending': []}
            def api(endpoint, **kwargs):
                if '/check-runs?' in endpoint:
                    return {'total_count': 0, 'check_runs': []}
                if kwargs.get('method'):
                    return {'id': 99, 'app': {'id': self.policy['reviewer_app_id']}}
                return self.pr
            waiting = review.ValidationPending([{'workflow': 'CI', 'status': 'in_progress', 'url': 'https://example.test/run'}], [])
            with self.subTest(state=state), tempfile.TemporaryDirectory() as temporary, \
                    patch.object(review, 'inspect', return_value=(record, self.policy)), patch.object(review, 'api', side_effect=api), \
                    patch.object(review, 'pages', return_value=[]), patch.object(review, 'validation_runs',
                        side_effect=None if state == 'completed' else waiting if state == 'pending' else MaintenanceError('CI failed'), return_value=[]), \
                    patch.object(notify, 'api', side_effect=self.api), patch.object(notify, 'pages', side_effect=self.pages), \
                    patch.object(notify, 'contents', side_effect=self.contents):
                result = review.admission(REPO, 12, Path(temporary)/'record.json', SOURCE,
                    self.policy['reviewer_app_id'], notify=True)
                expected = {'completed': 'requested', 'pending': 'deferred-ci-pending', 'failed': 'deferred-ci-unqualified'}
                self.assertEqual(result['human_review_request']['state'], expected[state])
                self.assertEqual(len(self.writes), 1 if state == 'completed' else 0)

    def test_every_missing_running_or_unsuccessful_build_defers_the_request(self):
        for path in self.policy['required_workflows']:
            for state in ('missing', 'queued', 'in_progress', 'failure', 'cancelled', 'skipped', 'timed_out'):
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

    def test_stale_other_pr_base_head_or_skipped_mandatory_job_cannot_notify(self):
        for mutation in ('stale', 'head', 'base', 'pr', 'job', 'advanced-main'):
            self.setUp()
            path = '.github/workflows/package-check.yml'
            run = self.runs[path][0]
            if mutation == 'stale': run['updated_at'] = (datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(hours=13)).isoformat()
            elif mutation == 'head': run['head_sha'] = 'd'*40
            elif mutation == 'base': run['pull_requests'][0]['base']['sha'] = 'd'*40
            elif mutation == 'pr': run['pull_requests'][0]['number'] = 99
            elif mutation == 'job': self.jobs[run['id']]['jobs'][0]['conclusion'] = 'skipped'
            else: self.main = 'd'*40
            with self.subTest(mutation=mutation):
                self.assertEqual(self.request()['state'], 'deferred-ci-unqualified')
                self.assertEqual(self.writes, [])

    def test_last_successful_build_event_releases_one_idempotent_review_request(self):
        path = '.github/workflows/package-check.yml'
        self.runs[path][0].update(status='in_progress', conclusion=None)
        event = {'repository': {'full_name': REPO}, 'workflow_run': {'event': 'pull_request', 'head_sha': HEAD, 'path': path}}
        with patch.object(notify, 'api', side_effect=self.api), patch.object(notify, 'pages', side_effect=self.pages), \
                patch.object(notify, 'contents', side_effect=self.contents):
            self.assertEqual(notify.event_requests(REPO, event, SOURCE, 'true')['requests'][0]['state'], 'deferred-ci-pending')
            self.assertEqual(self.writes, [])
            self.runs[path][0].update(status='completed', conclusion='success')
            self.assertEqual(notify.event_requests(REPO, event, SOURCE, 'true')['requests'][0]['state'], 'requested')
            self.assertEqual(notify.event_requests(REPO, event, SOURCE, 'true')['requests'][0]['state'], 'already-requested')
        self.assertEqual(len(self.writes), 1)

    def test_a_new_rerun_withdraws_the_pending_request_and_only_success_reissues_it(self):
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

    def test_a_rerun_started_during_readiness_check_cannot_use_the_previous_success(self):
        previous = notify.qualification
        calls = []
        def readiness(repo, pr):
            calls.append(True)
            if len(calls) == 2:
                self.runs['.github/workflows/package-check.yml'][0].update(status='queued', conclusion=None, run_attempt=2)
            return previous(repo, pr)
        with patch.object(notify, 'qualification', side_effect=readiness):
            self.assertEqual(self.request()['state'], 'deferred-ci-pending')
        self.assertEqual(self.writes, [])

    def test_a_new_head_is_notified_only_after_its_own_builds_pass(self):
        self.request()
        self.pr['head']['sha'] = 'e'*40
        for path in self.runs:
            self.runs[path] = []
        with patch.object(notify, 'api', side_effect=self.api), patch.object(notify, 'pages', side_effect=self.pages), \
                patch.object(notify, 'contents', side_effect=self.contents):
            result = notify.request_review(REPO, 12, 'e'*40, 'Changed source needs review.')
        self.assertEqual(result['state'], 'deferred-ci-pending')
        self.assertEqual(self.requests, [])

    def test_docs_only_pr_uses_the_existing_source_only_qualification_rule(self):
        self.files = [{'filename': 'docs/security-maintenance.md', 'status': 'modified'}]
        self.runs['.github/workflows/package-check.yml'] = []
        self.assertEqual(self.request()['state'], 'requested')

    def test_automatic_candidates_do_not_keep_a_premature_human_request(self):
        self.pr['head']['ref'] = self.policy['proposal_branch']
        self.requests = [{'login': 'mikenorgate'}]
        self.runs['.github/workflows/package-check.yml'][0].update(status='in_progress', conclusion=None)
        self.assertEqual(self.route()['state'], 'deferred-ci-pending')
        self.assertEqual(self.requests, [])
        self.assertEqual(self.writes[0][1]['method'], 'DELETE')

    def test_forged_candidate_cannot_turn_failed_ci_into_a_human_review_request(self):
        self.pr['head']['ref'] = self.policy['proposal_branch']
        self.candidate['producer_sha'] = 'f'*40
        self.runs['.github/workflows/check.yml'][0]['conclusion'] = 'failure'
        self.assertEqual(self.route()['state'], 'deferred-ci-unqualified')
        self.assertEqual(self.writes, [])

    def test_head_or_base_change_before_post_cannot_request_review(self):
        for subject in ('head', 'base'):
            self.setUp()
            reads = []
            def api(endpoint, **kwargs):
                value = self.api(endpoint, **kwargs)
                if endpoint == 'repos/'+REPO+'/pulls/12' and not kwargs.get('method'):
                    reads.append(True)
                    if len(reads) > 1:
                        value[subject]['sha'] = 'e'*40
                return value
            with self.subTest(subject=subject), patch.object(notify, 'api', side_effect=api), \
                    patch.object(notify, 'pages', side_effect=self.pages), patch.object(notify, 'contents', side_effect=self.contents), \
                    self.assertRaises(MaintenanceError):
                notify.request_review(REPO, 12, HEAD, 'Source review.')
            self.assertEqual(self.writes, [])


class ApprovalFailureCliEvidenceTests(unittest.TestCase):
    def test_an_automatic_approval_failure_requests_and_records_human_attention(self):
        spec = importlib.util.spec_from_file_location('maintenance_failed_approval_entry', ROOT/'scripts/security-updates.py')
        entry = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(entry)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'update-record.json'
            def blocked(*args):
                evidence.write(path, {'eligible': False, 'findings': [], 'approval': {'review_id': 21}, 'head_sha': HEAD})
                raise MaintenanceError('Repository write authority was revoked')
            with patch('sys.argv', ['security-updates.py', 'approve', '--repository', REPO,
                    '--source', SOURCE, '--pr', '12', '--output', str(path)]), \
                    patch.object(entry.review, 'approve', side_effect=blocked), \
                    patch.object(entry.notifications, 'request_review', return_value={'state': 'requested'}) as request, \
                    self.assertRaises(MaintenanceError):
                entry.main()
            self.assertEqual(request.call_args.args[:3], (REPO, 12, HEAD))
            self.assertEqual(evidence.read(path)['human_review_request']['state'], 'requested')

    def test_actual_submitted_review_survives_cli_error_handling(self):
        spec = importlib.util.spec_from_file_location('maintenance_entry', ROOT/'scripts/security-updates.py')
        entry = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(entry)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'update-record.json'
            def blocked(*args):
                evidence.write(path, {'eligible': False, 'findings': [], 'approval': {'review_id': 21}})
                evidence.write(path.with_name('approval-recheck.json'), {'eligible': True, 'findings': [], 'approval': None})
                raise MaintenanceError('Authority check failed')
            with patch('sys.argv', ['security-updates.py', 'approve', '--repository', REPO,
                    '--source', SOURCE, '--pr', '12', '--output', str(path)]), \
                    patch.object(entry.review, 'approve', side_effect=blocked), self.assertRaises(MaintenanceError):
                entry.main()
            self.assertEqual(evidence.read(path)['approval']['review_id'], 21)
