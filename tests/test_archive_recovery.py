"""Recovery retries retained archive publishers, never builds or changed jobs."""
import copy
import datetime
import unittest
from unittest.mock import patch

from automation import archive_recovery as recovery
from automation.common import MaintenanceError


class ArchiveRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.clock = datetime.datetime(2026, 11, 29, 8, tzinfo=datetime.timezone.utc)
        self.run = {'id': 123, 'run_attempt': 1, 'head_sha': 'a'*40, 'head_branch': 'main',
                    'head_repository': {'full_name': 'Lanrith/lanrith'},
                    'path': '.github/workflows/security-review.yml', 'event': 'workflow_run',
                    'status': 'completed', 'conclusion': 'failure',
                    'updated_at': (self.clock-datetime.timedelta(hours=1)).isoformat()}
        self.jobs = [{'id': 456, 'run_id': 123, 'name': 'archive / publish', 'status': 'completed', 'conclusion': 'failure'}]
        self.artifacts = [{'id': 789, 'name': 'attested-maintenance-decision-1', 'expired': False}]
        self.writes = []

    def get(self, endpoint, **kwargs):
        if kwargs.get('method') == 'POST':
            self.writes.append(endpoint)
            return None
        if '/jobs?' in endpoint:
            return {'total_count': len(self.jobs), 'jobs': self.jobs}
        if '/artifacts?' in endpoint:
            return {'total_count': len(self.artifacts), 'artifacts': self.artifacts}
        if '/runs?' in endpoint:
            return [{'total_count': 1, 'workflow_runs': [self.run]}]
        if '/releases/tags/' in endpoint:
            return None
        return self.jobs[0] if '/jobs/' in endpoint else self.run

    def decisions(self, reservations=None):
        return recovery.decisions('Lanrith/lanrith', reservations or {}, get=self.get, clock=self.clock)

    def test_only_the_failed_publisher_is_retried_with_its_original_evidence(self):
        actions, blockers, subjects = self.decisions()
        self.assertEqual(blockers, [])
        self.assertEqual(actions[0]['evidence'], [789])
        self.assertEqual(subjects, {'archive:123:1:456'})
        recovery.dispatch('Lanrith/lanrith', actions[0], request=self.get)
        self.assertEqual(self.writes, ['repos/Lanrith/lanrith/actions/jobs/456/rerun'])

    def test_actual_nested_release_publisher_name_is_recoverable(self):
        self.run.update(path='.github/workflows/release.yml', event='push')
        self.jobs[0]['name'] = 'build / publish / archive / publish'
        self.artifacts[0]['name'] = 'attested-maintenance-publication-1'
        actions, blockers, _ = self.decisions()
        self.assertEqual(blockers, [])
        self.assertEqual(actions[0]['topic'], 'publication')

    def test_component_publication_trigger_can_recover_its_proposal_archive(self):
        self.run.update(path='.github/workflows/update-inputs.yml', event='repository_dispatch')
        self.jobs[0]['name'] = 'propose / archive / publish'
        self.artifacts[0]['name'] = 'attested-maintenance-proposal-1'
        actions, blockers, _ = self.decisions()
        self.assertEqual(blockers, [])
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]['topic'], 'proposal')
        recovery.dispatch('Lanrith/lanrith', actions[0], request=self.get)
        self.assertEqual(self.writes, ['repos/Lanrith/lanrith/actions/jobs/456/rerun'])

    def test_repository_dispatch_cannot_recover_an_unrelated_workflow(self):
        action = copy.deepcopy(self.decisions()[0][0])
        self.run['event'] = 'repository_dispatch'
        self.assertEqual(self.decisions(), ([], [], set()))
        with self.assertRaises(MaintenanceError):
            recovery.dispatch('Lanrith/lanrith', action, request=self.get)
        self.assertEqual(self.writes, [])

    def test_archive_recovered_by_current_code_does_not_rerun_the_old_job(self):
        with patch.object(recovery, 'archived', return_value=True):
            self.assertEqual(self.decisions(), ([], [], set()))
        self.assertEqual(self.writes, [])

    def test_complete_paginated_inventory_can_exceed_one_page(self):
        runs = [dict(self.run, id=number, path='.github/workflows/check.yml') for number in range(101)]
        def get(endpoint, **kwargs):
            if '/runs?' in endpoint:
                self.assertTrue(kwargs['paginate'])
                return [{'total_count': 101, 'workflow_runs': runs[:100]},
                        {'total_count': 101, 'workflow_runs': runs[100:]}]
            raise AssertionError(endpoint)
        self.assertEqual(recovery.decisions('Lanrith/lanrith', {}, get=get, clock=self.clock), ([], [], set()))

    def test_missing_evidence_does_not_recreate_or_rerun_the_decision(self):
        self.artifacts = []
        actions, blockers, _ = self.decisions()
        self.assertEqual(actions, [])
        self.assertIn('no longer available', blockers[0])

    def test_failed_compilation_or_pr_workflow_cannot_be_retried(self):
        self.jobs.append({'id': 999, 'name': 'Unsigned package compilation', 'conclusion': 'failure'})
        self.assertEqual(self.decisions()[0], [])
        self.run['event'] = 'pull_request'
        self.assertEqual(self.decisions()[:2], ([], []))

    def test_retry_budget_and_reserved_dispatch_block_repeat_requests(self):
        self.assertEqual(self.decisions({'archive:123:1:456': ['archive']})[0], [])
        self.run['run_attempt'] = 3
        actions, blockers, _ = self.decisions()
        self.assertEqual(actions, [])
        self.assertIn('budget exhausted', blockers[0])

    def test_fork_or_unexpected_event_cannot_be_retried(self):
        self.run['head_repository']['full_name'] = 'someone/lanrith'
        self.assertEqual(self.decisions()[0], [])
        self.run['head_repository']['full_name'] = 'Lanrith/lanrith'
        self.run['event'] = 'pull_request_target'
        self.assertEqual(self.decisions()[0], [])

    def test_partial_inventories_cannot_hide_other_failures_or_missing_evidence(self):
        for target in ('/runs?', '/jobs?', '/artifacts?'):
            def incomplete(endpoint,**kwargs):
                result=copy.deepcopy(self.get(endpoint,**kwargs))
                if target in endpoint:
                    (result[0] if isinstance(result, list) else result)['total_count']+=1
                return result
            with self.subTest(target=target),self.assertRaises(MaintenanceError):
                recovery.decisions('Lanrith/lanrith',{},get=incomplete,clock=self.clock)
        self.assertEqual(self.writes,[])

    def test_changed_attempt_or_job_cannot_be_dispatched(self):
        action = copy.deepcopy(self.decisions()[0][0])
        self.run['run_attempt'] = 2
        with self.assertRaises(MaintenanceError):
            recovery.dispatch('Lanrith/lanrith', action, request=self.get)
        self.run['run_attempt'] = 1
        self.jobs[0]['conclusion'] = 'success'
        with self.assertRaises(MaintenanceError):
            recovery.dispatch('Lanrith/lanrith', action, request=self.get)
        self.assertEqual(self.writes, [])
