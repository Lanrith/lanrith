"""Controller propagation waits for health, then resumes within a bounded recovery budget."""

import base64
import datetime as dt
import unittest

from automation.common import MaintenanceError, canonical
from automation.maintenance import control_updates, controller_recovery


class ControllerRecoveryTests(unittest.TestCase):
    """A fresh passing scan enables preparation, never approval or publication."""

    def setUp(self) -> None:
        """Prepare a release, its assessment run and the earlier blocked component run."""
        self.clock = dt.datetime(2026, 12, 6, 12, tzinfo=dt.UTC)
        self.locked_version = 'v0.1.46'
        self.release = {
            'id': 99,
            'tag_name': 'v0.1.47',
            'immutable': True,
            'draft': False,
            'prerelease': False,
            'published_at': '2026-12-06T10:00:00Z',
            'html_url': 'https://github.com/Lanrith/lanrith/releases/tag/v0.1.47',
        }
        self.scan = {
            'id': 123,
            'status': 'completed',
            'conclusion': 'success',
            'created_at': '2026-12-06T10:01:00Z',
            'updated_at': '2026-12-06T10:04:00Z',
            'html_url': 'https://github.com/Lanrith/lanrith/actions/runs/123',
        }
        self.preparation = {'id': 122, 'status': 'completed', 'created_at': '2026-12-06T09:00:00Z'}

    def get(self, endpoint: str, **_kwargs: object) -> dict:
        """Supply only the controller release, assessment and component preparation runs."""
        if endpoint.endswith('/releases/latest'):
            return self.release
        if '/contents/' in endpoint:
            return {
                'encoding': 'base64',
                'content': base64.b64encode(canonical({'version': self.locked_version})).decode(),
            }
        return {
            'workflow_runs': [self.scan if 'security-audit.yml' in endpoint else self.preparation]
        }

    def decide(self, attempts: dict | None = None) -> tuple:
        """Evaluate recovery at a fixed observation time."""
        return controller_recovery.decisions(
            'Lanrith/discovery-bridge', 'a' * 40, attempts or {}, get=self.get, clock=self.clock
        )

    def test_healthy_release_recovers_the_waiting_component_once(self) -> None:
        """Bind a single preparation dispatch to the release and protected component head."""
        actions, blockers, subjects = self.decide()

        self.assertEqual(blockers, [])
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]['workflow'], 'prepare-workflow-updates.yml')
        self.assertEqual(actions[0]['controller_release'], self.release['html_url'])
        again, blockers, _ = self.decide({subject: ['maintenance'] for subject in subjects})

        self.assertEqual(again, [])
        self.assertEqual(len(blockers), 1)

    def test_failed_stale_or_prepublication_scans_do_not_dispatch(self) -> None:
        """Earlier health cannot qualify a newer release, nor can failed or stale scans."""
        for change in (
            {'conclusion': 'failure'},
            {'created_at': '2026-12-06T09:00:00Z'},
            {'updated_at': '2026-12-05T10:04:00Z'},
            {'updated_at': '2026-12-07T10:04:00Z'},
        ):
            self.setUp()
            self.scan.update(change)
            with self.subTest(change=change):
                self.assertEqual(self.decide()[:2], ([], []))

    def test_queued_or_already_attempted_preparation_is_not_duplicated(self) -> None:
        """A queued preparation or one started after health recovered owns its retry budget."""
        self.preparation['status'] = 'queued'
        self.assertEqual(self.decide()[:2], ([], []))

        self.preparation.update(status='completed', created_at='2026-12-06T10:05:00Z')
        self.assertEqual(self.decide()[:2], ([], []))

    def test_reservation_survives_active_preparation_and_changing_scan_health(self) -> None:
        """Reconciliation must retain its reservation until the release or main changes."""
        _, _, subjects = self.decide()
        attempts = {subject: ['maintenance'] for subject in subjects}

        self.preparation.update(status='queued', created_at='2026-12-06T10:05:00Z')
        for preparation, conclusion in (
            ('queued', 'success'),
            ('completed', 'failure'),
            ('completed', 'success'),
        ):
            self.preparation['status'] = preparation
            self.scan.update(conclusion=conclusion, updated_at='2026-12-06T11:00:00Z')
            with self.subTest(preparation=preparation, conclusion=conclusion):
                actions, _, retained = self.decide(attempts)
                attempts = {key: value for key, value in attempts.items() if key in retained}

                self.assertEqual(actions, [])
                self.assertEqual(set(attempts), subjects)

    def test_an_adopted_controller_needs_no_redundant_preparation(self) -> None:
        """A new component main commit must not restart preparation for an adopted release."""
        self.locked_version = self.release['tag_name']

        self.assertEqual(self.decide(), ([], [], set()))


class ControllerAssessmentTests(unittest.TestCase):
    """Known waiting conditions never waive provenance, revocation or scanner requirements."""

    def setUp(self) -> None:
        """Prepare an already authenticated matching assessment."""
        self.selection = {'version': 'v0.1.47', 'files': {'inventory.json': 'a' * 64}}
        self.report = {
            'platform_version': 'v0.1.47',
            'inventory_sha256': 'a' * 64,
            'result': 'pass',
            'failures': [],
            'scanner_errors': [],
            'revoked_sha256': [],
            'assessed_at': dt.datetime.now(dt.UTC).isoformat(),
        }

    def test_known_vulnerable_or_stale_controller_waits_without_admission(self) -> None:
        """An explicit waiting result is different from a passing assessment."""
        for change in (
            {'result': 'fail', 'failures': ['alloy-ui-dependencies']},
            {'assessed_at': (dt.datetime.now(dt.UTC) - dt.timedelta(hours=19)).isoformat()},
        ):
            with (
                self.subTest(change=change),
                self.assertRaises(control_updates.ControllerAssessmentPendingError),
            ):
                control_updates.assessment_ready(self.report | change, self.selection)

        control_updates.assessment_ready(self.report, self.selection)

    def test_invalid_evidence_never_becomes_benign_waiting(self) -> None:
        """Mismatches, revocations, scanner failures and clock anomalies remain errors."""
        for change in (
            {'inventory_sha256': 'b' * 64},
            {'platform_version': 'v0.1.46'},
            {'revoked_sha256': ['a' * 64]},
            {'scanner_errors': ['debian']},
            {'failures': ['alloy-ui-dependencies']},
            {'result': 'fail'},
            {'assessed_at': (dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)).isoformat()},
        ):
            with self.subTest(change=change), self.assertRaises(MaintenanceError) as caught:
                control_updates.assessment_ready(self.report | change, self.selection)

            self.assertNotIsInstance(
                caught.exception, control_updates.ControllerAssessmentPendingError
            )
