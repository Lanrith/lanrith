"""Atomic binding publication, enrollment recheck and status boundaries."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from lanrith.runtime.policy import policy_runtime as runtime


class BindingPublicationTests(unittest.TestCase):
    """Publish binding status atomically across collection failures and retries."""

    def setUp(self) -> None:
        """Redirect binding publication and collection to a private temporary directory."""
        self.space = tempfile.TemporaryDirectory()
        self.addCleanup(self.space.cleanup)
        root = Path(self.space.name)
        for key in ('BINDINGS', 'COLLECTOR'):
            directory = root / key
            directory.mkdir(mode=0o700)
            self.enterContext(patch.object(runtime, key, directory))
        self.path = runtime.BINDINGS / 'bindings.json'
        permissions = runtime.FilePermissions(owner=os.getuid(), group=os.getgid())
        original = runtime.atomic
        self.enterContext(
            patch.object(
                runtime,
                'atomic',
                side_effect=lambda path, value, **kw: original(
                    path, value, permissions=permissions, **kw
                ),
            )
        )
        self.log = self.enterContext(redirect_stdout(io.StringIO()))

    def test_collection_cadence_includes_work_and_backs_off_after_overrun(self) -> None:
        """An expensive pass cannot spin or delay every subsequent renewal."""
        refresh = self.enterContext(patch.object(runtime, 'refresh_bindings'))
        self.enterContext(patch.object(runtime, 'private_directory'))
        self.enterContext(patch.object(runtime, 'load_contract', return_value={}))
        self.enterContext(patch.object(runtime.os, 'geteuid', return_value=0))
        self.enterContext(
            patch.object(runtime.time, 'monotonic', side_effect=[0, 2, 8, 40, 41, 42])
        )
        sleep = self.enterContext(
            patch.object(runtime.time, 'sleep', side_effect=[None, None, StopIteration])
        )

        with self.assertRaises(StopIteration):
            runtime.bindings_loop(worker=True)

        self.assertEqual([call.args[0] for call in sleep.call_args_list], [6, 1, 7])
        self.assertEqual(refresh.call_count, 3)
        refresh.assert_called_with({}, worker=True)

    def test_interim_renewal_precedes_kernel_expiry_at_all_poll_offsets(self) -> None:
        """Allow two seconds each for late evidence, publication and helper work."""
        period = runtime.BINDING_REFRESH_SECONDS
        for phase in range(period):
            for poll in range(10):
                for previous in range(0, 600, 60):
                    evidence = previous + 60 + 2
                    published = evidence + (phase - evidence) % period + 2
                    applied = published + (poll - published) % 10 + 2
                    expiry = previous + runtime.BINDING_LIFETIME_SECONDS - 2.25

                    self.assertLess(applied, expiry)

    def test_atomic_status_during_collection_failure_and_recovery(self) -> None:
        """Publish status atomically as collection fails and recovers."""

        def status() -> dict:
            return json.loads(os.getxattr(self.path, runtime.STATUS_ATTRIBUTE))

        contract = {'binding_collector': None}
        runtime.refresh_bindings(contract)
        first = self.path.read_bytes()
        success = status()['last_success']

        self.assertIsNotNone(success)

        def stopped(_contract: dict, *, worker: bool) -> None:
            self.assertFalse(worker)
            self.assertEqual(self.path.read_bytes(), first)
            self.assertEqual(status()['outcome'], 'complete')
            msg = 'lease'
            raise runtime.BindingError(msg)

        with patch.object(runtime, 'collect_bindings', side_effect=stopped):
            runtime.refresh_bindings(contract)

        self.assertFalse(json.loads(self.path.read_bytes())['complete'])
        self.assertEqual(status()['last_success'], success)
        self.assertEqual(status()['outcome'], 'lease')
        with patch.object(
            runtime, 'collect_bindings', side_effect=ValueError('private-session-example')
        ):
            runtime.refresh_bindings(contract)

        self.assertEqual(status()['last_success'], success)
        self.assertEqual(status()['outcome'], 'collector')
        self.assertNotIn('private-session-example', self.log.getvalue())
        runtime.refresh_bindings(contract)

        self.assertTrue(json.loads(self.path.read_bytes())['complete'])
        self.assertEqual(status()['outcome'], 'complete')
        self.assertGreater(status()['last_success'], success)

    def test_concurrent_call_cannot_overwrite_an_inflight_generation(self) -> None:
        """Concurrent call cannot overwrite an inflight generation."""
        runtime.refresh_bindings({'binding_collector': None})
        first = self.path.read_bytes()

        def concurrent(_contract: dict, *, worker: bool) -> dict:
            self.assertFalse(worker)
            with self.assertRaises(BlockingIOError):
                runtime.refresh_bindings({'binding_collector': None})
            self.assertEqual(self.path.read_bytes(), first)
            return runtime.binding_envelope(complete=True)

        with patch.object(runtime, 'collect_bindings', side_effect=concurrent):
            runtime.refresh_bindings({})

        self.assertTrue(json.loads(self.path.read_bytes())['complete'])

    def test_changed_cohort_cannot_receive_worker_result(self) -> None:
        """Changed cohort cannot receive worker result."""
        contract = {
            'binding_collector': {
                'radius_user': 'freerad',
                'nas_prefixes': ['192.0.2.1/32'],
                'kea_user': '_kea',
                'kea_socket': '/run/lanrith-kea-leases/leases.sock',
                'subnet_id': 22,
                'vlan': 22,
                'ipv4_prefix': '198.51.100.0/24',
                'maximum_devices': 2,
                'interface': 'lan.22',
                'parent': 'lan',
            }
        }
        with (
            patch.object(runtime, 'cohort', side_effect=[['02:00:00:00:00:01'], []]),
            patch.object(runtime, 'private_directory'),
            patch.object(
                runtime, 'worker_snapshot', return_value=runtime.binding_envelope(complete=True)
            ),
        ):
            runtime.refresh_bindings(contract, worker=True)

        self.assertFalse(json.loads(self.path.read_bytes())['complete'])
        self.assertEqual(
            json.loads(os.getxattr(self.path, runtime.STATUS_ATTRIBUTE))['outcome'], 'cohort'
        )
