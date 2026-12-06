"""Failed builds trigger a bounded reassessment of protected main, never PR execution."""

import datetime as dt
import unittest

from automation.maintenance.reconcile import build_failure_decisions


class BuildFailureRecoveryTests(unittest.TestCase):
    """Bind recovery to current main and persist one attempt per protected revision."""

    def setUp(self) -> None:
        """Prepare an unrelated PR head with a failed qualification against main."""
        self.main = 'a' * 40
        self.clock = dt.datetime(2026, 12, 5, 10, tzinfo=dt.UTC)
        self.failed = {
            'id': 123,
            'head_sha': 'b' * 40,
            'path': '.github/workflows/package-check.yml',
            'status': 'completed',
            'conclusion': 'failure',
            'updated_at': (self.clock - dt.timedelta(minutes=5)).isoformat(),
            'pull_requests': [{'base': {'sha': self.main}}],
        }
        self.proposals = []

    def get(self, endpoint: str) -> dict:
        """Return only the public control-plane run metadata needed for a signal."""
        if 'update-inputs.yml' in endpoint:
            return {'workflow_runs': self.proposals}
        if 'package-check.yml' in endpoint:
            return {'workflow_runs': [self.failed]}
        self.assertIn('release.yml', endpoint)
        return {'workflow_runs': []}

    def decide(self, attempts: dict | None = None) -> tuple:
        """Inspect the fixture using the recorded current-main identity."""
        return build_failure_decisions(
            'Lanrith/lanrith', self.main, attempts or {}, get=self.get, clock=self.clock
        )

    def test_pr_failure_scans_current_main_once_and_retains_the_reservation(self) -> None:
        """A failed PR cannot select code, inputs or an unbounded retry count."""
        actions, subjects = self.decide()

        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]['head'], self.main)
        self.assertEqual(actions[0]['workflow'], 'update-inputs.yml')
        self.assertNotIn('inputs', actions[0])
        self.assertNotIn('pr', actions[0])
        self.assertEqual(self.decide({actions[0]['subject']: ['security-scan']}), ([], subjects))

    def test_success_cancellation_other_revision_wrong_path_and_old_failure_do_not_trigger(
        self,
    ) -> None:
        """Only a recent actual failed build against this main revision is a signal."""
        original = self.failed.copy()
        for change in (
            {'conclusion': 'success'},
            {'conclusion': 'cancelled'},
            {'pull_requests': []},
            {'path': '.github/workflows/untrusted.yml'},
            {'updated_at': (self.clock - dt.timedelta(days=2)).isoformat()},
            {'updated_at': (self.clock + dt.timedelta(hours=1)).isoformat()},
        ):
            with self.subTest(change=change):
                self.failed = dict(original, **change)
                self.assertEqual(self.decide()[0], [])

    def test_running_or_newer_proposal_prevents_duplicate_dispatch(self) -> None:
        """Do not duplicate active work or a scan already performed after the failure."""
        for status in ('in_progress', 'queued', 'completed'):
            with self.subTest(status=status):
                self.proposals = [
                    {
                        'status': status,
                        'conclusion': 'success',
                        'created_at': self.clock.isoformat(),
                    }
                ]
                self.assertEqual(self.decide()[0], [])
        self.proposals = [{'status': 'completed', 'conclusion': 'skipped'}]

        self.assertEqual(len(self.decide()[0]), 1)

    def test_other_repositories_do_not_invoke_the_platform_resolver(self) -> None:
        """Component maintenance retains its own reviewed controller boundary."""
        self.assertEqual(
            build_failure_decisions(
                'Lanrith/discovery-bridge', self.main, {}, get=self.get, clock=self.clock
            ),
            ([], set()),
        )


if __name__ == '__main__':
    unittest.main()
