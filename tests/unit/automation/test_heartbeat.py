"""Independent recovery cannot dispatch releases, approvals, branches or duplicate work."""

import datetime as dt
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    'heartbeat', Path(__file__).parents[3] / 'scripts/maintenance/heartbeat.py'
)
heartbeat = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(heartbeat)
ROOT = heartbeat.ROOT
MAIN = 'a' * 40


class HeartbeatTests(unittest.TestCase):
    """Inject missed schedules, API outages, duplicate polls and changed protected source."""

    def setUp(self) -> None:
        """Create one overdue main-only workflow with its server-owned identity."""
        self.clock = dt.datetime(2026, 12, 10, 19, tzinfo=dt.UTC)
        self.workflow = 'maintenance-reconcile.yml'
        self.row = {
            'id': 10,
            'run_attempt': 1,
            'head_branch': 'main',
            'path': '.github/workflows/' + self.workflow,
            'head_repository': {'full_name': ROOT},
            'event': 'schedule',
            'status': 'completed',
            'conclusion': 'success',
            'updated_at': (self.clock - dt.timedelta(hours=2)).isoformat(),
        }

    def test_missed_schedule_is_due_but_active_or_fresh_work_never_duplicates(self) -> None:
        """Overdue detection requests main maintenance once and preserves active work."""
        value = heartbeat.decide((ROOT, self.workflow), MAIN, [self.row], {}, clock=self.clock)
        self.assertEqual(value['state'], 'dispatch-needed')
        self.assertEqual(
            heartbeat.decide((ROOT, self.workflow), MAIN, [self.row], value, clock=self.clock)[
                'state'
            ],
            'blocked-reserved',
        )
        fresh = {**self.row, 'updated_at': self.clock.isoformat()}
        self.assertEqual(
            heartbeat.decide((ROOT, self.workflow), MAIN, [fresh], {}, clock=self.clock)['state'],
            'current',
        )
        active = {**self.row, 'status': 'queued', 'created_at': self.clock.isoformat()}
        self.assertEqual(
            heartbeat.decide((ROOT, self.workflow), MAIN, [active], {}, clock=self.clock)['state'],
            'active',
        )
        active['created_at'] = (self.clock - dt.timedelta(hours=2)).isoformat()
        self.assertEqual(
            heartbeat.decide((ROOT, self.workflow), MAIN, [active], {}, clock=self.clock)['state'],
            'blocked-active-run',
        )

    def test_foreign_run_and_nonmaintenance_workflow_are_rejected(self) -> None:
        """No caller can select approval, release or arbitrary workflow dispatch."""
        for name in ('release.yml', 'security-review.yml', '../../release.yml'):
            with self.assertRaises(KeyError):
                heartbeat.decide((ROOT, name), MAIN, [], {}, clock=self.clock)
        with self.assertRaisesRegex(ValueError, 'foreign'):
            heartbeat.decide(
                (ROOT, self.workflow),
                MAIN,
                [{**self.row, 'head_branch': 'feature'}],
                {},
                clock=self.clock,
            )

    def test_lost_dispatch_response_consumes_persistent_reservation(self) -> None:
        """A restart cannot blindly repeat a POST that GitHub may have accepted."""
        state, writes, posts = {}, [], []

        def get(endpoint: str, **kwargs: object) -> dict | None:
            if kwargs.get('payload'):
                self.assertTrue(writes)
                self.assertEqual(kwargs['payload'], {'ref': 'main'})
                posts.append(endpoint)
                msg = 'transport outcome unknown'
                raise RuntimeError(msg)
            if endpoint == f'repos/{ROOT}':
                return {'default_branch': 'main'}
            if endpoint.endswith('/git/ref/heads/main'):
                return {'object': {'sha': MAIN}}
            if '/runs?' in endpoint:
                return {'workflow_runs': [self.row]}
            return {'state': 'active'}

        with (
            patch.object(heartbeat, 'TARGETS', {ROOT: {self.workflow: 3600}}),
            tempfile.TemporaryDirectory() as temporary,
        ):
            path = Path(temporary) / 'state.json'

            def persist(value: dict) -> None:
                writes.append(True)
                heartbeat.save(path, value)

            first = heartbeat.evaluate(
                state, get=get, persist=persist, clock=self.clock, apply=True
            )
            self.assertEqual(
                first[ROOT + '/' + self.workflow]['state'], 'blocked-dispatch-outcome-unknown'
            )
            restored = heartbeat.json.loads(path.read_bytes())
            second = heartbeat.evaluate(
                restored, get=get, persist=persist, clock=self.clock, apply=True
            )
            self.assertEqual(second[ROOT + '/' + self.workflow]['state'], 'blocked-reserved')
            self.assertEqual(len(posts), 1)

    def test_conditional_skips_do_not_refresh_the_heartbeat(self) -> None:
        """A failure-only reconciler can skip without hiding missed hourly evaluations."""
        skipped = {
            **self.row,
            'id': 11,
            'event': 'workflow_run',
            'conclusion': 'skipped',
            'updated_at': self.clock.isoformat(),
        }
        self.assertEqual(
            heartbeat.decide(
                (ROOT, self.workflow), MAIN, [skipped, self.row], {}, clock=self.clock
            )['state'],
            'dispatch-needed',
        )

    def test_dispatch_rechecks_main_and_persists_intent_before_post(self) -> None:
        """Only unchanged main can consume a reservation and request maintenance."""
        for current in (MAIN, 'b' * 40):
            with self.subTest(current=current):
                self._check_dispatch(current)

    def _check_dispatch(self, current: str) -> None:
        state, writes, posts, reads = {}, [], [], []

        def get(endpoint: str, **kwargs: object) -> dict | None:
            if kwargs.get('payload'):
                self.assertTrue(writes)
                self.assertEqual(writes[0]['state'], 'requesting')
                self.assertEqual(kwargs['payload'], {'ref': 'main'})
                posts.append(endpoint)
                return None
            if endpoint == f'repos/{ROOT}':
                return {'default_branch': 'main'}
            if endpoint.endswith('/git/ref/heads/main'):
                reads.append(True)
                return {'object': {'sha': MAIN if len(reads) == 1 else current}}
            if '/runs?' in endpoint:
                return {'workflow_runs': [self.row]}
            return {'state': 'active'}

        key = ROOT + '/' + self.workflow
        with patch.object(heartbeat, 'TARGETS', {ROOT: {self.workflow: 3600}}):
            result = heartbeat.evaluate(
                state,
                get=get,
                persist=lambda value: writes.append(dict(value[key])),
                clock=self.clock,
                apply=True,
            )

        if current == MAIN:
            self.assertEqual(result[key]['state'], 'dispatch-requested')
            self.assertEqual(state[key]['state'], 'requested')
            self.assertEqual(posts, [f'repos/{ROOT}/actions/workflows/{self.workflow}/dispatches'])
        else:
            self.assertEqual(result[key]['state'], 'blocked-main-advanced')
            self.assertFalse(posts or writes or state)

    def test_dedicated_app_rejects_source_write_or_review_authority(self) -> None:
        """An updater or reviewer key cannot be repurposed for the independent monitor."""
        permissions = {'actions': 'write', 'contents': 'read', 'metadata': 'read'}
        for change in ({}, {'contents': 'write'}, {'pull_requests': 'write'}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                key = Path(temporary) / 'key.pem'
                key.write_bytes(b'synthetic fixture key')
                app = {'id': 123, 'permissions': {**permissions, **change}}
                token = {
                    'token': 'synthetic-token',
                    'permissions': permissions,
                    'repositories': [{'full_name': name} for name in heartbeat.TARGETS],
                }
                signed = heartbeat.subprocess.CompletedProcess([], 0, stdout=b'synthetic-signature')
                with (
                    patch.object(heartbeat.subprocess, 'run', return_value=signed) as signer,
                    patch.object(heartbeat, 'request', side_effect=[app, token]) as api,
                ):
                    if change:
                        with self.assertRaisesRegex(ValueError, 'dedicated App'):
                            heartbeat.app_token('123', '456', key)
                        self.assertEqual(api.call_count, 1)
                    else:
                        self.assertEqual(heartbeat.app_token('123', '456', key), 'synthetic-token')
                        self.assertEqual(
                            api.call_args.kwargs['payload']['permissions'],
                            {'actions': 'write', 'contents': 'read'},
                        )
                self.assertNotIn(str(key), signer.call_args.args[0])
                self.assertEqual(signer.call_args.kwargs['input'], key.read_bytes())

    def test_notification_is_reserved_before_delivery_and_not_repeated_each_poll(self) -> None:
        """A lost webhook response cannot cause an alert storm after a restart."""
        state = {}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            endpoint = root / 'notify'
            endpoint.write_text('https://assistant.ourhouse.norgate.xyz/api/webhook/fixture')
            state_path = root / 'state.json'
            with patch.object(heartbeat, 'request', side_effect=RuntimeError('unknown')) as send:
                self.assertFalse(
                    heartbeat.notify(
                        endpoint, ['GitHub outage'], state, state_path, clock=self.clock
                    )
                )
                saved = heartbeat.json.loads(state_path.read_bytes())
                self.assertIsNone(
                    heartbeat.notify(
                        endpoint, ['GitHub outage'], saved, state_path, clock=self.clock
                    )
                )
            send.assert_called_once()

    def test_credentials_never_follow_an_external_origin_or_redirect(self) -> None:
        """Reject a token-bearing request before opening an unreviewed endpoint."""
        with patch.object(heartbeat.http.client, 'HTTPSConnection') as connection:
            for url in (
                'http://api.github.com/repos/Lanrith/lanrith',
                'https://foreign.invalid/repos/Lanrith/lanrith',
                'https://assistant.ourhouse.norgate.xyz/api/webhook/fixture',
            ):
                with self.assertRaises(ValueError):
                    heartbeat.request(url, token=__name__)
            connection.assert_not_called()
