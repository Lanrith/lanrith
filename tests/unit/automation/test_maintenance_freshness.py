"""Missed schedules recover without rerunning failed builds or dispatch loops."""

import datetime as dt
import unittest

from automation.maintenance.reconcile import maintenance_decisions


class MaintenanceFreshnessTests(unittest.TestCase):
    """Exercise dispatch and deduplication of overdue maintenance runs."""

    def setUp(self) -> None:
        """Prepare a stale evaluation on the protected main branch."""
        self.clock = dt.datetime(2026, 12, 3, 9, tzinfo=dt.UTC)
        self.main = 'a' * 40
        self.rows = [
            {
                'id': 123,
                'status': 'completed',
                'conclusion': 'success',
                'event': 'schedule',
                'updated_at': (self.clock - dt.timedelta(hours=19)).isoformat(),
            }
        ]
        self.reads = []

    def get(self, endpoint: str) -> dict:
        """Serve the recent main-branch workflow runs to the reconciler."""
        self.reads.append(endpoint)
        self.assertIn('/actions/workflows/', endpoint)
        self.assertIn('?branch=main&per_page=100', endpoint)
        return {'workflow_runs': self.rows}

    def decide(
        self, attempts: dict | None = None, repo: str = 'Lanrith/lanrith'
    ) -> tuple[list, list, set]:
        """Evaluate the fixture at its fixed observation time."""
        return maintenance_decisions(
            repo, self.main, attempts or {}, get=self.get, clock=self.clock
        )

    def test_missed_scans_and_proposals_dispatch_current_main_once(self) -> None:
        """Recover stale evaluations once per main revision and previous run."""
        actions, blockers, subjects = self.decide()
        self.assertEqual(blockers, [])
        self.assertEqual(
            {a['workflow'] for a in actions}, {'security-audit.yml', 'update-inputs.yml'}
        )
        self.assertTrue(
            all(a['head'] == self.main and a['previous_run'] == self.rows[0]['id'] for a in actions)
        )
        again, blocked, _ = self.decide({subject: ['maintenance'] for subject in subjects})
        self.assertEqual(again, [])
        self.assertEqual(len(blocked), 2)

    def test_active_queued_or_recent_failed_evaluations_are_not_duplicated(self) -> None:
        """Leave active or recently completed evaluations alone."""
        for status in ('queued', 'in_progress', 'waiting'):
            with self.subTest(status=status):
                self.rows[0]['status'] = status
                self.assertEqual(self.decide(), ([], [], set()))
        self.rows[0].update(
            status='completed', conclusion='failure', updated_at=self.clock.isoformat()
        )
        self.assertEqual(self.decide(), ([], [], set()))

    def test_skipped_callbacks_do_not_hide_a_missed_real_evaluation(self) -> None:
        """Ignore skipped callbacks when determining evaluation freshness."""
        self.rows.append(
            {
                'id': 456,
                'status': 'completed',
                'conclusion': 'skipped',
                'event': 'workflow_run',
                'updated_at': self.clock.isoformat(),
            }
        )
        self.assertEqual(len(self.decide()[0]), 2)

    def test_reservation_advances_only_when_a_different_real_run_is_observed(self) -> None:
        """Open a new reservation when the latest evaluation changes."""
        _, _, subjects = self.decide()
        self.rows[0]['id'] = 124
        self.assertEqual(len(self.decide({subject: ['maintenance'] for subject in subjects})[0]), 2)

    def test_first_evaluation_is_recovered_and_other_repositories_are_not_dispatched(self) -> None:
        """Recover a first evaluation only for the platform repository."""
        self.rows = []
        self.assertEqual(len(self.decide()[0]), 3)
        self.reads = []
        self.assertEqual(self.decide(repo='Lanrith/unrelated-repository'), ([], [], set()))
        self.assertEqual(self.reads, [])

    def test_clock_anomaly_is_reported_without_dispatch(self) -> None:
        """Report future timestamps without scheduling duplicate work."""
        self.rows[0]['updated_at'] = (self.clock + dt.timedelta(hours=1)).isoformat()
        actions, blockers, _ = self.decide()
        self.assertEqual(actions, [])
        self.assertEqual(
            {item.split(':', 1)[0] for item in blockers},
            {'security-audit.yml', 'update-inputs.yml', 'automation-canary.yml'},
        )
