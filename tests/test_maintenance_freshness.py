"""Missed schedules recover without rerunning failed builds or dispatch loops."""
import datetime
import unittest

from automation.reconcile import maintenance_decisions


class MaintenanceFreshnessTests(unittest.TestCase):
    def setUp(self):
        self.clock = datetime.datetime(2026, 12, 3, 9, tzinfo=datetime.timezone.utc)
        self.main = 'a'*40
        self.rows = [{'id': 123, 'status': 'completed', 'conclusion': 'success', 'event': 'schedule',
                      'updated_at': (self.clock-datetime.timedelta(hours=19)).isoformat()}]
        self.reads = []

    def get(self, endpoint):
        self.reads.append(endpoint)
        self.assertIn('/actions/workflows/', endpoint)
        self.assertIn('?branch=main&per_page=100', endpoint)
        return {'workflow_runs': self.rows}

    def decide(self, attempts=None, repo='Lanrith/lanrith'):
        return maintenance_decisions(repo, self.main, attempts or {}, get=self.get, clock=self.clock)

    def test_missed_scans_and_proposals_dispatch_current_main_once(self):
        actions, blockers, subjects = self.decide()
        self.assertEqual(blockers, [])
        self.assertEqual({a['workflow'] for a in actions}, {'security-audit.yml', 'update-inputs.yml'})
        self.assertTrue(all(a['head'] == self.main and a['previous_run'] == 123 for a in actions))
        again, blocked, _ = self.decide({subject: ['maintenance'] for subject in subjects})
        self.assertEqual(again, [])
        self.assertEqual(len(blocked), 2)

    def test_active_queued_or_recent_failed_evaluations_are_not_duplicated(self):
        for status in ('queued', 'in_progress', 'waiting'):
            with self.subTest(status=status):
                self.rows[0]['status'] = status
                self.assertEqual(self.decide(), ([], [], set()))
        self.rows[0].update(status='completed', conclusion='failure', updated_at=self.clock.isoformat())
        self.assertEqual(self.decide(), ([], [], set()))

    def test_skipped_callbacks_do_not_hide_a_missed_real_evaluation(self):
        self.rows.append({'id': 456, 'status': 'completed', 'conclusion': 'skipped', 'event': 'workflow_run',
                          'updated_at': self.clock.isoformat()})
        self.assertEqual(len(self.decide()[0]), 2)

    def test_reservation_advances_only_when_a_different_real_run_is_observed(self):
        _, _, subjects = self.decide()
        self.rows[0]['id'] = 124
        self.assertEqual(len(self.decide({subject: ['maintenance'] for subject in subjects})[0]), 2)

    def test_first_evaluation_is_recovered_and_other_repositories_are_not_dispatched(self):
        self.rows = []
        self.assertEqual(len(self.decide()[0]), 2)
        self.reads = []
        self.assertEqual(self.decide(repo='Lanrith/discovery-bridge'), ([], [], set()))
        self.assertEqual(self.reads, [])

    def test_clock_anomaly_is_reported_without_dispatch(self):
        self.rows[0]['updated_at'] = (self.clock+datetime.timedelta(hours=1)).isoformat()
        actions, blockers, _ = self.decide()
        self.assertEqual(actions, [])
        self.assertEqual(len(blockers), 2)
