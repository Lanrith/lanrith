"""Conditional event skips cannot hide or falsely report maintenance failures."""

import datetime as dt
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

from automation.common import canonical

spec = importlib.util.spec_from_file_location(
    'maintenance_watchdog', Path(__file__).parents[3] / 'scripts/maintenance/watchdog.py'
)
watchdog = importlib.util.module_from_spec(spec)
spec.loader.exec_module(watchdog)


class MaintenanceWatchdogTests(unittest.TestCase):
    """Reconcile scheduled watchdog checks with skipped and concurrently finishing jobs."""

    def setUp(self) -> None:
        """Pin the watchdog clock so run ages and retry windows are reproducible."""
        self.clock = dt.datetime(2026, 11, 26, 10, tzinfo=dt.UTC)

    def test_duplicate_incident_alerts_are_suppressed_but_new_conditions_and_reminders_are_not(
        self,
    ) -> None:
        """Changing run IDs cannot generate another email for the same unresolved incident."""
        findings = ['security-audit.yml: failure — https://example.test/runs/1']
        state, changed = watchdog.notification_state(findings, [], None, clock=self.clock)
        self.assertTrue(changed)
        issue = {
            'body': '<!-- watchdog-notification\n'
            + canonical(state).decode().replace('\n', '')
            + '\n-->'
        }

        _, changed = watchdog.notification_state(
            ['security-audit.yml: failure — https://example.test/runs/2'],
            [issue],
            None,
            clock=self.clock + dt.timedelta(hours=1),
        )
        self.assertFalse(changed)
        for selected, stable, clock in (
            ([*findings, 'update-inputs.yml: failure'], None, self.clock),
            (findings, {'tag_name': 'v0.1.47'}, self.clock),
            (findings, None, self.clock + dt.timedelta(hours=24)),
            (findings, None, self.clock - dt.timedelta(hours=1)),
        ):
            with self.subTest(findings=selected, stable=stable, clock=clock):
                self.assertTrue(
                    watchdog.notification_state(selected, [issue], stable, clock=clock)[1]
                )

    def test_missing_or_invalid_notification_state_cannot_suppress_attention(self) -> None:
        """Legacy and malformed issue records require a fresh notification."""
        for body in ('legacy issue', '<!-- watchdog-notification\n{"bad":true}\n-->'):
            with self.subTest(body=body):
                self.assertTrue(watchdog.notification_state(['failure'], [{'body': body}], None)[1])

    def row(
        self, identity: int = 1, conclusion: str = 'success', event: str = 'schedule', age: int = 1
    ) -> dict:
        """Build a completed workflow record with a selectable conclusion, event and age."""
        return {
            'id': identity,
            'status': 'completed',
            'conclusion': conclusion,
            'event': event,
            'updated_at': (self.clock - dt.timedelta(hours=age)).isoformat(),
            'html_url': 'https://github.com/Lanrith/lanrith/actions/runs/' + str(identity),
        }

    def findings(self, proposer: list[dict], other: list[dict] | None = None) -> list:
        """Inspect the supplied workflow histories using the fixture clock."""

        def api(endpoint: str) -> dict:
            return {
                'workflow_runs': proposer
                if '/update-inputs.yml/' in endpoint
                else (other or [self.row()])
            }

        with patch.object(watchdog, 'api', side_effect=api):
            return watchdog.assess('Lanrith/lanrith', [], clock=lambda: self.clock)[0]

    def test_completion_during_each_api_read_is_not_future_dated(self) -> None:
        """Completion during each API read is not future dated."""
        observation = self.clock
        stable = [{'draft': False, 'prerelease': False, 'tag_name': 'v0.1.36'}]

        def api(_endpoint: str) -> dict:
            nonlocal observation
            # Reproduce the overnight race: completion is seven seconds after
            # the request starts and visible by the time its response arrives.
            completed = observation + dt.timedelta(seconds=7)
            observation += dt.timedelta(seconds=12)
            return {'workflow_runs': [{**self.row(), 'updated_at': completed.isoformat()}]}

        with patch.object(watchdog, 'api', side_effect=api):
            findings, latest = watchdog.assess('Lanrith/lanrith', stable, clock=lambda: observation)

        self.assertEqual(findings, [])
        self.assertEqual(latest, stable[0])

    def test_security_freshness_still_rejects_missing_stale_and_future_runs(self) -> None:
        """Security freshness still rejects missing stale and future runs."""
        stable = [{'draft': False, 'prerelease': False, 'tag_name': 'v0.1.36'}]

        def check_run_age(runs: list[dict]) -> None:
            with self.subTest(runs=runs):

                def api(endpoint: str) -> dict:
                    return {
                        'workflow_runs': runs
                        if '/security-audit.yml/' in endpoint
                        else [self.row()]
                    }

                with patch.object(watchdog, 'api', side_effect=api):
                    findings, _ = watchdog.assess(
                        'Lanrith/lanrith', stable, clock=lambda: self.clock
                    )

                self.assertTrue(any('within 18 hours' in item for item in findings))

        for runs in ([], [self.row(age=19)], [self.row(age=-1)]):
            check_run_age(runs)

    def test_healthy_scan_skip_preserves_recent_actual_success(self) -> None:
        """Healthy scan skip preserves recent actual success."""
        self.assertEqual(self.findings([self.row(2, 'skipped', 'workflow_run'), self.row()]), [])

    def test_conditional_skip_cannot_mask_a_failed_actual_evaluation(self) -> None:
        """Conditional skip cannot mask a failed actual evaluation."""
        result = self.findings(
            [self.row(2, 'skipped', 'workflow_run'), self.row(conclusion='failure')]
        )

        self.assertTrue(any('update-inputs.yml: failure' in item for item in result))

    def test_skipped_scheduled_or_manual_evaluation_still_requires_attention(self) -> None:
        """Skipped scheduled or manual evaluation still requires attention."""
        for event in ('schedule', 'workflow_dispatch', 'repository_dispatch'):
            with self.subTest(event=event):
                result = self.findings([self.row(2, 'skipped', event), self.row()])

                self.assertTrue(any('update-inputs.yml: skipped' in item for item in result))

    def test_skips_do_not_reset_freshness_or_hide_a_stopped_schedule(self) -> None:
        """Skips do not reset freshness or hide a stopped schedule."""
        for previous in ([], [self.row(age=9)], [self.row(age=-1)]):
            with self.subTest(previous=previous):
                result = self.findings([self.row(2, 'skipped', 'workflow_run'), *previous])

                self.assertTrue(any('within 8 hours' in item for item in result))

    def test_skip_in_another_workflow_is_not_ignored(self) -> None:
        """Skip in another workflow is not ignored."""
        result = self.findings([self.row()], [self.row(2, 'skipped', 'workflow_run')])

        self.assertTrue(any('release.yml: skipped' in item for item in result))

    def assessment_findings(self, rows: list[dict]) -> list[str]:
        """Evaluate assessment history with every other workflow healthy."""
        stable = [{'draft': False, 'prerelease': False, 'tag_name': 'v0.1.44'}]

        def api(endpoint: str) -> dict:
            return {'workflow_runs': rows if '/security-audit.yml/' in endpoint else [self.row()]}

        with patch.object(watchdog, 'api', side_effect=api):
            return watchdog.assess('Lanrith/lanrith', stable, clock=lambda: self.clock)[0]

    def test_failed_release_skip_preserves_the_actual_security_scan(self) -> None:
        """A skipped release-triggered scan neither fails nor refreshes an assessment."""
        skipped = self.row(2, 'skipped', 'workflow_run')

        self.assertEqual(self.assessment_findings([skipped, self.row()]), [])
        findings = self.assessment_findings([skipped, self.row(conclusion='failure')])

        self.assertTrue(any('security-audit.yml: failure' in item for item in findings))
        self.assertFalse(any('security-audit.yml: skipped' in item for item in findings))

    def test_conditional_assessment_skip_cannot_hide_missing_or_expired_security(self) -> None:
        """Only completed scans supply freshness; unexpected scheduled skips still fail."""
        for previous in ([], [self.row(age=19)], [self.row(age=-1)]):
            with self.subTest(previous=previous):
                findings = self.assessment_findings(
                    [self.row(2, 'skipped', 'workflow_run'), *previous]
                )

                self.assertTrue(any('within 18 hours' in item for item in findings))

        for event in ('schedule', 'workflow_dispatch'):
            with self.subTest(event=event):
                findings = self.assessment_findings([self.row(2, 'skipped', event), self.row()])

                self.assertTrue(any('security-audit.yml: skipped' in item for item in findings))

    def test_reconciliation_event_skip_neither_alerts_nor_hides_real_failure(self) -> None:
        """A successful upstream build can intentionally skip failure reconciliation."""
        for previous in ('success', 'failure'):

            def get(endpoint: str, selected: str = previous) -> dict:
                rows = [self.row()]
                if '/maintenance-reconcile.yml/' in endpoint:
                    rows = [self.row(2, 'skipped', 'workflow_run'), self.row(conclusion=selected)]
                return {'workflow_runs': rows}

            with patch.object(watchdog, 'api', side_effect=get):
                findings, _ = watchdog.assess('Lanrith/lanrith', [], clock=lambda: self.clock)
            self.assertEqual(bool(findings), previous == 'failure')

    def test_cleanup_cancel_needs_same_source_replacement_with_a_deadline(self) -> None:
        """An unrelated, failed or indefinitely queued run cannot excuse cancellation."""
        workflow = 'cleanup-artifacts.yml'
        cancelled = {
            **self.row(2, 'cancelled'),
            'head_sha': 'a' * 40,
            'path': '.github/workflows/' + workflow,
            'head_branch': 'main',
        }
        active = {
            **cancelled,
            'id': 3,
            'status': 'queued',
            'conclusion': None,
            'created_at': self.clock.isoformat(),
        }
        self.assertTrue(watchdog.replaced_cancellation(workflow, cancelled, [active], self.clock))
        for change in (
            {'head_sha': 'b' * 40},
            {'status': 'completed', 'conclusion': 'failure'},
            {'created_at': (self.clock - dt.timedelta(hours=2)).isoformat()},
        ):
            self.assertFalse(
                watchdog.replaced_cancellation(
                    workflow, cancelled, [{**active, **change}], self.clock
                )
            )

    def test_direct_finalizer_observes_failure_before_parent_finishes(self) -> None:
        """The final job reports its own run without waiting for a workflow_run callback."""
        final = {**self.row(5, 'failure'), 'path': '.github/workflows/update-inputs.yml'}
        with patch.object(watchdog, 'api', return_value={'workflow_runs': [self.row()]}):
            findings, _ = watchdog.assess(
                'Lanrith/lanrith', [], clock=lambda: self.clock, final=final
            )
        self.assertTrue(any('update-inputs.yml: failure' in item for item in findings))
