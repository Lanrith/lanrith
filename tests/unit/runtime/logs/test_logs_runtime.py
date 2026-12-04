"""An alive exporter with an exited graph component must not bless a boot."""

import json
import os
import signal
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from lanrith.runtime.logs import logs_runtime as runtime
from lanrith.runtime.observations import log_health


def metrics(healthy: str | int = 9, evaluating: str = '0', **states: float) -> str:
    """Format component state counts as Alloy controller metrics."""
    prefix = 'alloy_component_controller_'
    lines = [prefix + 'evaluating{controller_id="",controller_path="/"} ' + evaluating]
    for name, number in {'healthy': healthy, **states}.items():
        lines.append(
            prefix
            + 'running_components{controller_id="",controller_path="/",health_type="'
            + name
            + '"} '
            + str(number)
        )
    return '\n'.join(lines)


def exporter_metrics() -> str:
    """Return the OTLP exporter metrics for the fixture router component."""
    return '\n'.join(
        name + '{component_id="otelcol.exporter.otlphttp.router",data_type="logs"} ' + str(number)
        for name, number in (
            ('otelcol_exporter_queue_capacity', 67108864),
            ('otelcol_exporter_queue_size', 1234),
            ('otelcol_exporter_enqueue_failed_log_records_total', 42),
            ('otelcol_exporter_send_failed_log_records_total', 21),
        )
    )


class LogSupervisorTests(unittest.TestCase):
    """Require the active exporter components and their protected credentials for boot."""

    def test_complete_root_graph_is_required(self) -> None:
        """Complete root graph is required."""
        for value in (metrics(), metrics(12), metrics(exited=0, unknown=0)):
            self.assertTrue(runtime.pipeline_healthy(value))
        for value in (
            metrics(8),
            metrics(8, exited=1),
            metrics(exited=1),
            metrics(unhealthy=1),
            metrics(unknown=1),
            metrics(evaluating='1'),
            metrics(evaluating='NaN'),
            metrics(healthy='inf'),
            metrics(healthy='9.5'),
            metrics(healthy=5000),
            metrics() + '\n' + metrics(),
            metrics().replace('controller_path="/"', 'controller_path="/nested"'),
            '',
            'HTTP/1.1 200 OK',
        ):
            with self.subTest(value=value):
                self.assertFalse(runtime.pipeline_healthy(value))

    def test_credential_free_graph_requires_all_seven_components(self) -> None:
        """Credential free graph requires all seven components."""
        self.assertTrue(runtime.pipeline_healthy(metrics(7), minimum_components=7))
        self.assertFalse(runtime.pipeline_healthy(metrics(6), minimum_components=7))
        self.assertFalse(runtime.pipeline_healthy(metrics(7, exited=1), minimum_components=7))
        self.assertFalse(runtime.pipeline_healthy(metrics(7)))

    def test_unhealthy_graph_exhausts_startup_deadline(self) -> None:
        """Readiness remains withheld when the component graph never starts."""
        with (
            mock.patch.object(runtime, 'health', side_effect=runtime.LogsRuntimeError),
            mock.patch.object(runtime.time, 'monotonic', side_effect=[0, 2]),
            mock.patch.object(runtime, 'notify') as notify,
            self.assertRaises(runtime.LogsRuntimeError),
        ):
            runtime.observe(startup_seconds=1)
        notify.assert_not_called()

    def test_transient_scrape_timeout_retries_without_bypassing_validation(self) -> None:
        """Transient scrape timeout retries without bypassing validation."""
        first, second = mock.Mock(), mock.Mock()
        first.getresponse.side_effect = TimeoutError('synthetic local scrape timeout')
        second.getresponse.return_value.status = 200
        second.getresponse.return_value.read.return_value = (
            metrics() + '\n' + exporter_metrics()
        ).encode()
        with mock.patch.object(
            runtime.http.client, 'HTTPConnection', side_effect=[first, second]
        ) as connect:
            value = runtime.health()

        self.assertEqual(value['queue_capacity_bytes'], 67108864)
        self.assertEqual(connect.call_args_list, [mock.call('127.0.0.1', 12345, timeout=5)] * 2)
        first.close.assert_called_once()
        second.close.assert_called_once()

    def test_unavailable_scrape_is_bounded_to_two_attempts(self) -> None:
        """Unavailable scrape is bounded to two attempts."""
        connections = [mock.Mock(), mock.Mock()]
        for connection in connections:
            connection.getresponse.side_effect = TimeoutError('synthetic timeout')
        with (
            mock.patch.object(
                runtime.http.client, 'HTTPConnection', side_effect=connections
            ) as connect,
            self.assertRaisesRegex(runtime.LogsRuntimeError, 'unavailable'),
        ):
            runtime.health()
        self.assertEqual(connect.call_count, 2)
        for connection in connections:
            connection.close.assert_called_once()

    def test_invalid_graph_queue_or_payload_is_never_retried(self) -> None:
        """Invalid graph queue or payload is never retried."""
        valid = (metrics() + '\n' + exporter_metrics()).encode()
        for status, data in (
            (500, valid),
            (200, b'\xff'),
            (200, b'x' * (1024 * 1024 + 1)),
            (200, (metrics(exited=1) + '\n' + exporter_metrics()).encode()),
            (200, valid.replace(b' 67108864', b' 1')),
        ):
            connection = mock.Mock()
            connection.getresponse.return_value.status = status
            connection.getresponse.return_value.read.return_value = data
            with (
                self.subTest(status=status, size=len(data)),
                mock.patch.object(
                    runtime.http.client, 'HTTPConnection', return_value=connection
                ) as connect,
            ):
                with self.assertRaises(runtime.LogsRuntimeError):
                    runtime.health()
                connect.assert_called_once()
                connection.close.assert_called_once()

    def test_failed_component_after_readiness_exits_for_service_restart(self) -> None:
        """Exit after a previously ready component fails so the service can restart it."""
        previous = {name: signal.getsignal(name) for name in (signal.SIGTERM, signal.SIGINT)}
        with (
            mock.patch.object(runtime, 'health', side_effect=[None, runtime.LogsRuntimeError]),
            mock.patch.object(runtime, 'publish_observation'),
            mock.patch.object(runtime.time, 'sleep'),
            mock.patch.object(runtime, 'notify') as notify,
        ):
            with self.assertRaises(runtime.LogsRuntimeError):
                runtime.observe()
            self.assertEqual(notify.call_args_list, [mock.call('READY=1'), mock.call('WATCHDOG=1')])

        self.assertEqual({name: signal.getsignal(name) for name in previous}, previous)

    def test_exporter_observation_selects_only_its_log_series_and_bounds_values(self) -> None:
        """Exporter observation selects only its log series and bounds values."""
        text = exporter_metrics()
        value = runtime.observation(
            text + '\n' + text.replace('data_type="logs"', 'data_type="traces"')
        )

        self.assertEqual(
            {name: value[name] for name in runtime.COUNTERS},
            {
                'queue_capacity_bytes': 67108864,
                'queue_size_bytes': 1234,
                'enqueue_failed_records': 42,
                'send_failed_records': 21,
            },
        )
        for changed in (
            text + '\n' + text,
            text.replace(' 42', ' NaN'),
            text.replace(' 42', ' inf'),
            text.replace(' 42', ' -1'),
            text.replace(' 42', ' 0.5'),
            text.replace(' 67108864', ' 1'),
            text.replace(' 1234', ' 67108865'),
            text.replace('otelcol_exporter_queue_size', 'unrelated_metric'),
        ):
            with self.subTest(changed=changed), self.assertRaises(runtime.LogsRuntimeError):
                runtime.observation(changed)
        zero = runtime.observation('\n'.join(text.splitlines()[:2]))

        self.assertEqual((zero['enqueue_failed_records'], zero['send_failed_records']), (0, 0))

    def test_observation_is_atomic_fresh_same_boot_and_contains_no_unrecognized_fields(
        self,
    ) -> None:
        """Observation is atomic fresh same boot and contains no unrecognized fields."""
        value = runtime.observation(exporter_metrics())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'health.json'
            runtime.publish_observation(value, path)

            self.assertEqual(path.stat().st_mode & 0o777, 0o640)
            self.assertEqual(runtime.read_observation(path, owner=os.getuid()), value)
            for changed in (
                {'boot_id': 'previous-boot'},
                {'observed_monotonic_ns': 0},
                {'observed_monotonic_ns': value['observed_monotonic_ns'] + 10**12},
                {'schema': True},
                {'queue_size_bytes': 67108865},
                {'enqueue_failed_records': True},
                {'configuration': 'owner.yaml'},
            ):
                path.write_text(json.dumps({**value, **changed}))

                with self.subTest(changed=changed), self.assertRaises(ValueError):
                    runtime.read_observation(path, owner=os.getuid())
            path.write_text(json.dumps(value))
            path.chmod(0o660)

            with self.assertRaises(ValueError):
                runtime.read_observation(path, owner=os.getuid())
            path.chmod(0o640)
            linked = Path(directory) / 'alias.json'
            linked.symlink_to(path)

            with self.assertRaises(OSError):
                runtime.read_observation(linked, owner=os.getuid())

    def test_freshness_clock_is_sampled_after_a_concurrent_publication(self) -> None:
        """Freshness clock is sampled after a concurrent publication."""
        value = {**runtime.observation(exporter_metrics()), 'observed_monotonic_ns': 200}
        clock = [100]

        def published(*_args: object, **_kwargs: object) -> bytes:
            clock[0] = 300
            return json.dumps(value).encode()

        with (
            mock.patch.object(log_health, 'read', side_effect=published),
            mock.patch.object(runtime.time, 'monotonic_ns', side_effect=lambda: clock[0]),
        ):
            self.assertEqual(runtime.read_observation(owner=os.getuid()), value)

    def test_local_loss_counters_are_separate_strict_and_optional(self) -> None:
        """Local loss counters are separate strict and optional."""
        remote = exporter_metrics()
        local = '\n'.join(
            name + '{component_id="otelcol.exporter.file.router_observations"} ' + str(number)
            for name, number in (
                (runtime.LOCAL_COUNTERS['local_sent_records'], 100),
                (runtime.LOCAL_COUNTERS['local_failed_records'], 7),
            )
        )

        self.assertNotIn('local_sent_records', runtime.observation(remote + local))

        value = runtime.observation(remote + '\n' + local, local=True)

        self.assertEqual((value['local_sent_records'], value['local_failed_records']), (100, 7))
        for text in (
            local + '\n' + local,
            local.replace(' 7', ' NaN'),
            local.replace(' 7', ' -1'),
            local.replace(' 7', ' 0.5'),
        ):
            with self.subTest(text=text), self.assertRaises(runtime.LogsRuntimeError):
                runtime.observation(remote + '\n' + text, local=True)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'health.json'
            runtime.publish_observation(value, path)

            self.assertEqual(runtime.read_observation(path, owner=os.getuid()), value)
            for change in ({'local_failed_records': True}, {'local_sent_records': -1}):
                path.write_text(json.dumps({**value, **change}))

                with self.subTest(change=change), self.assertRaises(ValueError):
                    runtime.read_observation(path, owner=os.getuid())
            del value['local_sent_records']
            path.write_text(json.dumps(value))

            with self.assertRaises(ValueError):
                runtime.read_observation(path, owner=os.getuid())

    def test_optional_local_health_write_failure_keeps_remote_watchdog(self) -> None:
        """Optional local health write failure keeps remote watchdog."""
        state = runtime.observation(exporter_metrics(), local=True)

        def publish(_value: dict, path: Path) -> None:
            if path == runtime.LOCAL / 'health.json':
                msg = 'synthetic local volume failure'
                raise PermissionError(msg)

        with (
            mock.patch.object(runtime, 'health', return_value=state) as health,
            mock.patch.object(runtime, 'publish_observation', side_effect=publish) as output,
            mock.patch.object(runtime.time, 'sleep', side_effect=InterruptedError),
            mock.patch.object(runtime, 'notify') as notify,
            mock.patch.object(runtime.uuid, 'uuid4', return_value=SimpleNamespace(hex='a' * 32)),
        ):
            with self.assertRaises(InterruptedError):
                runtime.observe(local=True)
            health.assert_called_once_with(local=True, minimum_components=12)

            self.assertEqual(
                output.call_args_list,
                [
                    mock.call(state, runtime.OBSERVATION),
                    mock.call({**state, 'producer_epoch': 'a' * 32}, runtime.LOCAL / 'health.json'),
                ],
            )
            self.assertEqual(notify.call_args_list, [mock.call('READY=1'), mock.call('WATCHDOG=1')])


if __name__ == '__main__':
    unittest.main()
