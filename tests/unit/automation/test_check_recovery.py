"""Transient check publication failures never change the approved subject or owner."""

import unittest
from unittest.mock import patch

from automation.common import MaintenanceError
from automation.review import controller as review


class CheckRecoveryTests(unittest.TestCase):
    """Retry transient check-publication failures with the original subject and payload."""

    def setUp(self) -> None:
        """Set up an open pull request and a retryable failure on its admission check."""
        self.pr = {'state': 'open', 'head': {'sha': 'a' * 40}, 'base': {'sha': 'b' * 40}}
        self.check = {
            'id': 9,
            'name': 'Security update admission',
            'head_sha': 'a' * 40,
            'app': {'id': 123},
            'status': 'in_progress',
        }
        self.failures = 1
        self.writes = []

    def api(self, endpoint: str, *, method: str = 'GET', payload: dict | None = None) -> dict:
        """Serve pull request checks and inject failures into check updates."""
        if method == 'PATCH':
            self.writes.append((endpoint, payload))
            if len(self.writes) <= self.failures:
                msg = 'GitHub API operation failed: HTTP 404'
                raise MaintenanceError(msg)
            return {**self.check, **payload}
        if '/pulls/' in endpoint:
            return self.pr
        return {'total_count': 1, 'check_runs': [self.check]}

    def update(self) -> dict:
        """Update the fixture check through the simulated GitHub API."""
        with patch.object(review, 'api', side_effect=self.api):
            return review.update_check(
                review.PullRequestRevision(
                    repo='Lanrith/lanrith', number=97, head='a' * 40, base='b' * 40
                ),
                check_id=9,
                app_id=123,
                payload={'status': 'completed', 'conclusion': 'success'},
                sleep=lambda _: None,
            )

    def test_transient_failure_retries_same_check_and_payload(self) -> None:
        """Transient failure retries same check and payload."""
        self.assertEqual(self.update()['conclusion'], 'success')
        self.assertEqual(len(self.writes), 2)
        self.assertEqual(*self.writes)

    def test_persistent_failure_is_bounded_and_propagated(self) -> None:
        """Persistent failure is bounded and propagated."""
        self.failures = 10

        with self.assertRaises(MaintenanceError):
            self.update()
        self.assertEqual(len(self.writes), 3)

    def test_changed_head_base_or_owner_stops_recovery(self) -> None:
        """Changed head base or owner stops recovery."""
        for field in ('head', 'base', 'owner', 'check', 'closed'):
            self.setUp()
            if field in ('head', 'base'):
                self.pr[field]['sha'] = 'f' * 40
            elif field == 'owner':
                self.check['app']['id'] = 456
            elif field == 'check':
                self.check['id'] = 10
            else:
                self.pr['state'] = 'closed'
            with self.subTest(field=field), self.assertRaises(MaintenanceError):
                self.update()
            self.assertEqual(len(self.writes), 1)

    def test_permission_failure_is_not_retried(self) -> None:
        """Permission failure is not retried."""
        with patch.object(review, 'api', side_effect=MaintenanceError('HTTP 403')) as api:
            with self.assertRaises(MaintenanceError):
                review.update_check(
                    review.PullRequestRevision(
                        repo='Lanrith/lanrith', number=97, head='a' * 40, base='b' * 40
                    ),
                    check_id=9,
                    app_id=123,
                    payload={},
                    sleep=lambda _: None,
                )
            self.assertEqual(api.call_count, 1)
