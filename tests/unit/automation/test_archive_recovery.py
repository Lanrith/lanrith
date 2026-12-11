"""Recovery retries retained archive publishers, never builds or changed jobs."""

import copy
import datetime as dt
import unittest
from typing import Unpack
from unittest.mock import patch

from automation.common import MaintenanceError
from automation.maintenance import archive_recovery as recovery
from tests.support.automation import GitHubRequestOptions


class ArchiveRecoveryTests(unittest.TestCase):
    """Exercise publisher selection and bounded retry dispatch."""

    def setUp(self) -> None:
        """Prepare a failed archive publisher and its retained evidence."""
        self.clock = dt.datetime(2026, 11, 29, 8, tzinfo=dt.UTC)
        self.run = {
            'id': 123,
            'run_attempt': 1,
            'head_sha': 'a' * 40,
            'head_branch': 'main',
            'head_repository': {'full_name': 'Lanrith/lanrith'},
            'path': '.github/workflows/security-review.yml',
            'event': 'workflow_run',
            'status': 'completed',
            'conclusion': 'failure',
            'updated_at': (self.clock - dt.timedelta(hours=1)).isoformat(),
        }
        self.jobs = [
            {
                'id': 456,
                'run_id': 123,
                'name': 'archive / publish',
                'status': 'completed',
                'conclusion': 'failure',
            }
        ]
        self.artifacts = [{'id': 789, 'name': 'attested-maintenance-decision-1', 'expired': False}]
        self.writes = []

    def get(self, endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list | None:
        """Serve the requested run, job or artifact from the fixture."""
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

    def decisions(self, reservations: dict | None = None) -> tuple[list, list, set]:
        """Evaluate recovery against the fixture clock and reservations."""
        return recovery.decisions(
            'Lanrith/lanrith', reservations or {}, get=self.get, clock=self.clock
        )

    def test_only_the_failed_publisher_is_retried_with_its_original_evidence(self) -> None:
        """Only the failed publisher is retried with its original evidence."""
        actions, blockers, subjects = self.decisions()
        self.assertEqual(blockers, [])
        self.assertEqual(actions[0]['evidence'], [789])
        self.assertEqual(subjects, {'archive:123:1:456'})
        recovery.dispatch('Lanrith/lanrith', actions[0], request=self.get)
        self.assertEqual(self.writes, ['repos/Lanrith/lanrith/actions/jobs/456/rerun'])

    def test_missing_evidence_does_not_recreate_or_rerun_the_decision(self) -> None:
        """Missing evidence does not recreate or rerun the decision."""
        self.artifacts = []
        actions, blockers, _ = self.decisions()
        self.assertEqual(actions, [])
        self.assertIn('no longer available', blockers[0])

    def test_failed_compilation_or_pr_workflow_cannot_be_retried(self) -> None:
        """Failed compilation or pr workflow cannot be retried."""
        self.jobs.append(
            {
                'id': 999,
                'name': 'Verify published packages and build TAYGA',
                'conclusion': 'failure',
            }
        )
        self.assertEqual(self.decisions()[0], [])
        self.run['event'] = 'pull_request'
        self.assertEqual(self.decisions()[:2], ([], []))

    def test_retry_budget_and_reserved_dispatch_block_repeat_requests(self) -> None:
        """Retry budget and reserved dispatch block repeat requests."""
        self.assertEqual(self.decisions({'archive:123:1:456': ['archive']})[0], [])
        self.run['run_attempt'] = 3
        actions, blockers, _ = self.decisions()
        self.assertEqual(actions, [])
        self.assertIn('budget exhausted', blockers[0])

    def test_fork_or_unexpected_event_cannot_be_retried(self) -> None:
        """Fork or unexpected event cannot be retried."""
        self.run['head_repository']['full_name'] = 'someone/lanrith'
        self.assertEqual(self.decisions()[0], [])
        self.run['head_repository']['full_name'] = 'Lanrith/lanrith'
        self.run['event'] = 'pull_request_target'
        self.assertEqual(self.decisions()[0], [])

    def test_partial_inventories_cannot_hide_other_failures_or_missing_evidence(self) -> None:
        """Partial inventories cannot hide other failures or missing evidence."""
        for target in ('/runs?', '/jobs?', '/artifacts?'):

            def incomplete(
                endpoint: str, *, segment: str = target, **kwargs: Unpack[GitHubRequestOptions]
            ) -> dict:
                result = copy.deepcopy(self.get(endpoint, **kwargs))
                if segment in endpoint:
                    (result[0] if isinstance(result, list) else result)['total_count'] += 1
                return result

            with self.subTest(target=target), self.assertRaises(MaintenanceError):
                recovery.decisions('Lanrith/lanrith', {}, get=incomplete, clock=self.clock)
        self.assertEqual(self.writes, [])

    def test_changed_attempt_or_job_cannot_be_dispatched(self) -> None:
        """Changed attempt or job cannot be dispatched."""
        action = copy.deepcopy(self.decisions()[0][0])
        self.run['run_attempt'] = 2
        with self.assertRaises(MaintenanceError):
            recovery.dispatch('Lanrith/lanrith', action, request=self.get)
        self.run['run_attempt'] = 1
        self.jobs[0]['conclusion'] = 'success'
        with self.assertRaises(MaintenanceError):
            recovery.dispatch('Lanrith/lanrith', action, request=self.get)
        self.assertEqual(self.writes, [])

    def test_actual_nested_release_publisher_name_is_recoverable(self) -> None:
        """Recognize the publication job inside the reusable release workflow."""
        self.run.update(path='.github/workflows/release.yml', event='push')
        self.jobs[0]['name'] = 'build / publish / archive / publish'
        self.artifacts[0]['name'] = 'attested-maintenance-publication-1'
        actions, blockers, _ = self.decisions()
        self.assertEqual(blockers, [])
        self.assertEqual(actions[0]['topic'], 'publication')

    def test_archive_recovered_by_current_code_does_not_rerun_the_old_job(self) -> None:
        """Leave the original job alone after its evidence has been archived."""
        with patch.object(recovery, 'archived', return_value=True):
            self.assertEqual(self.decisions(), ([], [], set()))
        self.assertEqual(self.writes, [])

    def test_complete_paginated_inventory_can_exceed_one_page(self) -> None:
        """Inspect every page of a complete failed-run inventory."""
        runs = [
            dict(self.run, id=number, path='.github/workflows/check.yml') for number in range(101)
        ]

        def get(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> list[dict]:
            if '/runs?' in endpoint:
                self.assertTrue(kwargs['paginate'])
                return [
                    {'total_count': 101, 'workflow_runs': runs[:100]},
                    {'total_count': 101, 'workflow_runs': runs[100:]},
                ]
            raise AssertionError(endpoint)

        self.assertEqual(
            recovery.decisions('Lanrith/lanrith', {}, get=get, clock=self.clock), ([], [], set())
        )

    def test_component_publication_trigger_can_recover_its_proposal_archive(self) -> None:
        """Component publication trigger can recover its proposal archive."""
        self.run.update(path='.github/workflows/update-inputs.yml', event='repository_dispatch')
        self.jobs[0]['name'] = 'propose / archive / publish'
        self.artifacts[0]['name'] = 'attested-maintenance-proposal-1'
        actions, blockers, _ = self.decisions()
        self.assertEqual(blockers, [])
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]['topic'], 'proposal')
        recovery.dispatch('Lanrith/lanrith', actions[0], request=self.get)
        self.assertEqual(self.writes, ['repos/Lanrith/lanrith/actions/jobs/456/rerun'])

    def test_repository_dispatch_cannot_recover_an_unrelated_workflow(self) -> None:
        """Repository dispatch cannot recover an unrelated workflow."""
        action = copy.deepcopy(self.decisions()[0][0])
        self.run['event'] = 'repository_dispatch'
        self.assertEqual(self.decisions(), ([], [], set()))
        with self.assertRaises(MaintenanceError):
            recovery.dispatch('Lanrith/lanrith', action, request=self.get)
        self.assertEqual(self.writes, [])
