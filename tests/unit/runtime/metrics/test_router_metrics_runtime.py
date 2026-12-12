"""Router observations distinguish unavailable data and enforce resource bounds."""

import copy
import io
import json
import os
import re
import stat
import struct
import sys
import tempfile
import time
import unittest
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from lanrith.build.finalize_image import directory_metrics
from lanrith.compiler import render as config
from lanrith.compiler.metrics import metrics
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.metrics import router_metrics_runtime as runtime
from lanrith.runtime.observations import directory_health, ids_health, log_health
from tests.support.directory.declarations import fixture as directory
from tests.support.metrics.declarations import fixture


class RouterHealthTests(unittest.TestCase):
    """Distinguish missing router observations from measured values in each scrape."""

    def test_manifest_is_compiled_for_arbitrary_owner_names_and_rejects_overrides(self) -> None:
        """Manifest is compiled for arbitrary owner names and rejects overrides."""
        value = fixture()
        name = 'owner-lan'
        value['networks'][name] = value['networks'].pop('home')
        value['observability']['metrics']['clients'] = [{'network': name}]
        value['administration']['networks'] = [name]
        value['access'] = {'default': 'deny', 'rules': []}

        policy = metrics.router_manifest(config.normalize(value))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'metrics.json'
            path.write_text(json.dumps(policy))

            self.assertEqual(runtime.load(path), policy)
            for change in (
                {'command': 'anything'},
                {'interfaces': ['../interface']},
                {'units': ['anything.service\nother.service']},
                {'ntp': 1},
                {'logs': 1},
                {'directory': 1},
                {'clients': [{'network': name, 'interface': 'undeclared'}]},
            ):
                with self.subTest(change=change), self.assertRaises(ReleaseError):
                    metrics.validate_router_manifest({**policy, **change})

    def test_command_output_and_lifetime_are_bounded_and_diagnostics_are_not_consumed(self) -> None:
        """Command output and lifetime are bounded and diagnostics are not consumed."""
        self.assertEqual(
            runtime.command([sys.executable, '-c', 'print("synthetic")'], time.monotonic() + 2),
            'synthetic\n',
        )
        for script in (
            'print("x"*4096)',
            'import time;time.sleep(10)',
            'import sys;print("private",file=sys.stderr);sys.exit(1)',
        ):
            started = time.monotonic()

            with self.subTest(script=script), self.assertRaises(runtime.QueryError):
                runtime.command([sys.executable, '-c', script], started + 0.15, limit=1024)
            self.assertLess(time.monotonic() - started, 2)

    def test_neighbor_validation_excludes_failed_entries_and_preserves_family(self) -> None:
        """Neighbor validation excludes failed entries and preserves family."""
        entries = [
            {'dst': '192.0.2.10', 'lladdr': '02:00:00:00:00:10', 'state': ['REACHABLE']},
            {'dst': 'fd42::10', 'lladdr': '02:00:00:00:00:10', 'state': ['STALE']},
            {'dst': '192.0.2.11', 'state': ['FAILED']},
        ]

        observed = runtime.neighbors(json.dumps(entries + entries))

        self.assertEqual(len(observed), 2)
        self.assertEqual({entry[2] for entry in observed}, {'ipv4', 'ipv6'})
        for change in (
            {'dst': '224.0.0.1'},
            {'lladdr': '01:00:00:00:00:10'},
            {'state': 'REACHABLE'},
            {'dst': 'fe80::1%lan'},
            {'lladdr': '00:00:00:00:00:00'},
        ):
            with self.subTest(change=change), self.assertRaises((runtime.QueryError, ValueError)):
                runtime.neighbors(json.dumps([{**entries[0], **change}]))

    def test_exporter_recording_rules_are_scoped_to_the_image_selection(self) -> None:
        """The signed selector includes each declared unit and interface in the recording rules."""
        observed = metrics.selected_series({'units': ['example.timer'], 'interfaces': ['lan']})
        self.assertEqual(
            observed,
            'lanrith_router_expected_unit{unit="example.timer"} 1\n'
            'lanrith_router_expected_interface{interface="lan"} 1\n',
        )

    def test_failed_queries_are_not_healthy_empty_inventory_and_do_not_advance_timestamp(
        self,
    ) -> None:
        """Failed queries are not healthy empty inventory and do not advance timestamp."""
        policy = metrics.router_manifest(config.normalize(fixture()))
        with (
            mock.patch.object(runtime, 'command', side_effect=runtime.QueryError),
            mock.patch.object(runtime, 'read', side_effect=runtime.QueryError),
        ):
            output = runtime.collect(policy, previous_inventory=1234567890)

        self.assertIn('lanrith_router_metrics_collection_success 0\n', output)
        self.assertIn('lanrith_router_client_inventory_complete 0\n', output)
        self.assertIn(
            'lanrith_router_client_inventory_collection_timestamp_seconds 1234567890\n', output
        )
        self.assertNotIn('lanrith_router_client_neighbor_count', output)
        self.assertNotIn('chrony_synchronised', output)
        self.assertNotIn('alloy_', output)

    def test_export_loss_observations_are_optional_and_unavailable_is_not_zero(self) -> None:
        """Export loss observations are optional and unavailable is not zero."""
        policy = metrics.router_manifest(config.normalize(fixture()))
        policy['logs'] = True
        observed = {
            'queue_capacity_bytes': 67108864,
            'queue_size_bytes': 1234,
            'enqueue_failed_records': 42,
            'send_failed_records': 21,
        }
        with (
            mock.patch.object(runtime, 'command', side_effect=runtime.QueryError),
            mock.patch.object(runtime, 'read', side_effect=runtime.QueryError),
            mock.patch.object(log_health, 'read_observation', return_value=observed),
        ):
            output = runtime.collect(policy)

        self.assertIn('lanrith_router_alloy_enqueue_failed_records_total 42\n', output)
        self.assertIn('lanrith_router_alloy_send_failed_records_total 21\n', output)
        self.assertIn('lanrith_router_metrics_query_success{collector="alloy"} 1\n', output)
        with (
            mock.patch.object(runtime, 'command', side_effect=runtime.QueryError),
            mock.patch.object(runtime, 'read', side_effect=runtime.QueryError),
            mock.patch.object(log_health, 'read_observation', side_effect=ValueError),
        ):
            output = runtime.collect(policy)

        self.assertNotIn('lanrith_router_alloy_enqueue_failed_records_total', output)
        self.assertIn('lanrith_router_metrics_query_success{collector="alloy"} 0\n', output)

    def test_firewall_inventory_checks_device_priority_policy_and_dormant_tables(self) -> None:
        """Firewall inventory checks device priority policy and dormant tables."""
        policy = metrics.router_manifest(config.normalize(directory()))
        expected = policy['hooks']['host']
        tables = {(h['family'], h['table']): True for h in expected}
        index = next(i for i, h in enumerate(expected) if 'dev' in h)

        self.assertTrue(policy['startup_set'])
        for key, bad in (
            ('dev', 'other0'),
            ('prio', 1),
            ('policy', 'drop'),
            ('type', 'nat'),
            ('hook', 'input'),
        ):
            observed = copy.deepcopy(expected)
            observed[index][key] = bad
            with (
                self.subTest(key=key),
                mock.patch.object(runtime, 'nft_objects', return_value=observed),
            ):
                result = runtime.hook_states(expected, tables, 0)

                self.assertFalse(result[index])
                self.assertTrue(all(result[:index] + result[index + 1 :]))
        tables['netdev', 'lanrith_identity'] = False
        with mock.patch.object(runtime, 'nft_objects', return_value=expected):
            self.assertFalse(runtime.hook_states(expected, tables, 0)[index])

    def test_dhcp_requires_complete_declared_integer_counters_and_uses_no_lease_socket(
        self,
    ) -> None:
        """DHCP requires complete declared integer counters and uses no lease socket."""
        value = fixture()
        value['services']['dhcp4'] = {'enabled': True}

        files = config.render(value)
        policy = json.loads(files['usr/share/lanrith/router-metrics.json'])
        subnet, pools = next(iter(policy['dhcp4'].items()))
        pool = {'subnet_id': int(subnet), 'pool': pools[0], 'total': 51, 'assigned': 0}
        counters = {'subnet_id': int(subnet), 'declined': 1, 'allocation_failures': 4}
        response = {'pools': [pool], 'subnets': [counters]}

        self.assertEqual(runtime.dhcp_capacity(policy['dhcp4'], response), response)
        for bad in (
            {'pools': [], 'subnets': [counters]},
            {'pools': [pool, pool], 'subnets': [counters]},
            {'pools': [dict(pool, assigned=52)], 'subnets': [counters]},
            {'pools': [dict(pool, assigned=True)], 'subnets': [counters]},
            {'pools': [dict(pool, pool=pools[0] + 1)], 'subnets': [counters]},
            {'pools': [pool], 'subnets': [dict(counters, declined=-1)]},
        ):
            with self.subTest(bad=bad), self.assertRaises(runtime.QueryError):
                runtime.dhcp_capacity(policy['dhcp4'], bad)
        with (
            mock.patch.object(runtime, 'command', side_effect=ValueError),
            mock.patch.object(runtime, 'socket_observation', side_effect=ValueError) as query,
        ):
            text = runtime.collect(policy)

            self.assertIn('lanrith_router_metrics_query_success{collector="dhcp4"} 0\n', text)
            self.assertNotIn('lanrith_router_dhcp4_pool_', text)
            self.assertIn('lanrith-kea-statistics', [call.args[0] for call in query.call_args_list])

        self.assertNotIn(
            'lanrith-kea-lease-readers',
            files['usr/lib/systemd/system/lanrith-router-metrics.service'],
        )
        value['services']['dhcp4']['enabled'] = False

        policy = metrics.router_manifest(config.normalize(value))
        with mock.patch.object(runtime, 'command', side_effect=ValueError):
            self.assertNotIn('collector="dhcp4"', runtime.collect(policy))

    def test_cold_activation_can_exceed_four_seconds_but_never_the_scrape_budget(self) -> None:
        """Account for service dispatch before receiving the worker's first bytes."""
        info = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=0, st_gid=0)
        with (
            mock.patch.object(Path, 'lstat', return_value=info),
            mock.patch.object(runtime.socket, 'socket') as create,
            mock.patch.object(runtime.time, 'monotonic', side_effect=[0, 0, 5, 5, 0, 0, 5]),
        ):
            peer = create.return_value.__enter__.return_value
            peer.getsockopt.return_value = struct.pack('3i', 1, 0, 0)
            peer.recv.side_effect = [b'[true]', b'']

            response = runtime.socket_observation('lanrith-router-service-hooks', 20, 128)

            self.assertEqual(response, [True])
            self.assertEqual(peer.settimeout.call_args_list[0], mock.call(8))
            with self.assertRaises(runtime.QueryError):
                runtime.socket_observation('lanrith-kea-statistics', 4, 128)

    def test_closed_hook_reader_does_not_leave_buffered_output_at_exit(self) -> None:
        """A cancelled scrape has no remaining reader for the observer's reply."""
        reader, writer = os.pipe()
        os.close(reader)
        with (
            os.fdopen(writer, 'w') as output,
            mock.patch.object(sys, 'stdout', output),
            mock.patch.object(runtime, 'load', return_value={'hooks': {'services': []}}),
            mock.patch.object(runtime, 'table_states', return_value={}),
            mock.patch.object(runtime, 'hook_states', return_value=[True]),
        ):
            result = runtime.main(['--service-hooks'])

            self.assertEqual(result, 0)
            output.flush()

    def test_root_only_observer_stream_is_bounded_and_never_accepts_partial_json(self) -> None:
        """Root only observer stream is bounded and never accepts partial JSON."""
        info = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=0, st_gid=0)
        with (
            mock.patch.object(Path, 'lstat', return_value=info),
            mock.patch.object(runtime.socket, 'socket') as create,
        ):
            peer = create.return_value.__enter__.return_value
            peer.getsockopt.return_value = struct.pack('3i', 1, 0, 0)
            peer.recv.side_effect = [b'{"pools":', b'[]}', b'']

            self.assertEqual(
                runtime.socket_observation('lanrith-kea-statistics', time.monotonic() + 1, 32),
                {'pools': []},
            )
            peer.sendall.assert_not_called()
            for chunks in (
                [b''],
                [b'{"pools":', b''],
                [b' ' * 33],
                [b'{}{}', b''],
                [b'{"x":1,"x":2}', b''],
            ):
                peer.recv.side_effect = chunks

                with self.subTest(chunks=chunks), self.assertRaises(ValueError):
                    runtime.socket_observation('lanrith-kea-statistics', time.monotonic() + 1, 32)
            peer.getsockopt.return_value = struct.pack('3i', 123, 100, 100)

            with self.assertRaises(runtime.QueryError):
                runtime.socket_observation('lanrith-kea-statistics', time.monotonic() + 1, 32)
            info.st_mode |= 0o020

            with self.assertRaises(runtime.QueryError):
                runtime.socket_observation('lanrith-kea-statistics', time.monotonic() + 1, 32)

    def test_maximum_pool_response_and_inventory_fit_the_collection_budget(self) -> None:
        """Fit the largest pool response and inventory within the collection budget."""
        policy = metrics.router_manifest(config.normalize(fixture()))
        policy['interfaces'] = [f'interface{i:06d}' for i in range(128)]
        policy['clients'] = [
            {'network': f'network{i:05d}', 'interface': name}
            for i, name in enumerate(policy['interfaces'][:64])
        ]
        policy['dhcp4'] = {
            str(2**32 - 1 - i): list(range(2**32 - 65, 2**32 - 1)) for i in range(64)
        }
        policy['units'] = ['unit' + str(i) + 'a' * 110 + '.service' for i in range(256)]
        response = {
            'subnets': [
                {'subnet_id': int(s), 'declined': 0, 'allocation_failures': 2**63 - 1}
                for s in policy['dhcp4']
            ],
            'pools': [
                {'subnet_id': int(s), 'pool': p, 'assigned': 100, 'total': 100}
                for s, pools in policy['dhcp4'].items()
                for p in pools
            ],
        }

        self.assertLess(len(json.dumps(response, separators=(',', ':'))), 512 * 1024)
        entries = [
            {
                'dst': '2001:db8:1111:2222:3333:4444:5555:' + format(i, '04x'),
                'lladdr': '02:00:00:00:00:01',
                'state': ['REACHABLE'],
            }
            for i in range(256)
        ]
        cache = json.dumps(entries)

        def command(argv: Sequence[str | Path], *_args: object) -> str:
            if argv[:4] == ['ip', '-j', 'neigh', 'show']:
                return cache
            if argv == ['cat', '/proc/net/dev']:
                return 'Inter-| net\n face | test\n' + '\n'.join(
                    f'{name}: ' + ' '.join(['18446744073709551615'] * 16)
                    for name in policy['interfaces']
                )
            raise ValueError

        def observe(name: str, _end: float, _limit: int) -> dict:
            if name != 'lanrith-kea-statistics':
                raise ValueError
            return response

        with (
            mock.patch.object(runtime, 'command', command),
            mock.patch.object(runtime, 'socket_observation', observe),
        ):
            text = runtime.collect(policy)

        self.assertLess(len(text.encode()), 2 * 1024 * 1024)
        self.assertEqual(text.count('lanrith_router_dhcp4_pool_assigned_addresses{'), 4096)
        self.assertEqual(text.count('lanrith_router_client_neighbor_info{'), 1024)
        self.assertIn('lanrith_router_client_inventory_complete 0\n', text)

    def test_monitoring_rules_select_families_and_neighbor_labels_from_the_producer(self) -> None:
        """Match monitoring rules to the metric families and neighbor labels the producer emits."""
        value = directory()
        value.setdefault('observability', {})['ids'] = {'enabled': True}
        value['observability']['logs'] = {
            'enabled': True,
            'endpoint': 'https://192.168.10.31/otlp',
            'tls_server_name': 'logs.example.test',
        }

        policy = metrics.router_manifest(config.normalize(value))

        def command(argv: Sequence[str | Path], *_args: object) -> str:
            if argv[:4] == ['ip', '-j', 'neigh', 'show']:
                return '[{"dst":"192.0.2.1","lladdr":"02:00:00:00:00:01","state":["STALE"]}]'
            raise ValueError

        def observe(name: str, _end: float, _limit: int) -> dict:
            if name == 'lanrith-router-policy-status':
                return {
                    'ready': True,
                    'applied': True,
                    'directory_age_ms': 500,
                    'apply_age_ms': 300,
                }
            raise ValueError

        with (
            mock.patch.object(runtime, 'command', command),
            mock.patch.object(runtime, 'socket_observation', observe),
            mock.patch.object(runtime, 'reader_attempt', return_value=('applied', 50)),
            mock.patch.object(
                log_health,
                'read_observation',
                return_value={
                    'queue_capacity_bytes': 67108864,
                    'queue_size_bytes': 0,
                    'enqueue_failed_records': 0,
                    'send_failed_records': 0,
                },
            ),
            mock.patch.object(
                ids_health,
                'read_observation',
                return_value={
                    'timestamp': 100,
                    'totals': dict.fromkeys(ids_health.FIELDS, 2),
                    'delta': None,
                },
            ),
            mock.patch.object(
                directory_health,
                'read_observation',
                return_value={
                    'tls_verified': True,
                    'observed_timestamp_seconds': 50,
                    'endpoints_total': 1,
                    'endpoints_verified': 1,
                    'certificate_not_after_seconds': 100,
                },
            ),
        ):
            text = runtime.collect(policy)
        rules = (
            Path(__file__).resolve().parents[4] / 'examples/monitoring/router.rules.yml'
        ).read_text()
        selectors = set(re.findall(r'\blanrith_router_\w+', rules))
        families = set(re.findall(r'^(lanrith_router_\w+)[ {]', text, re.MULTILINE))

        families.update(
            re.findall(r'^(lanrith_router_\w+)\{', metrics.selected_series(policy), re.MULTILINE)
        )
        families.update(
            re.findall(
                r'^(lanrith_router_\w+)[ {]', directory_metrics({'a' * 64: 1200}, 1), re.MULTILINE
            )
        )
        families.update(re.findall(r'- record: (lanrith_router_\w+)', rules))
        self.assertEqual(selectors - families, set())

        sample = next(
            line
            for line in text.splitlines()
            if line.startswith('lanrith_router_client_neighbor_info{')
        )

        self.assertEqual(
            set(re.findall(r'(\w+)="', sample)),
            {'address', 'family', 'interface', 'mac', 'network'},
        )

    def test_global_neighbor_budget_empty_and_failed_collection(self) -> None:
        """Enforce the global neighbor budget and handle empty and failed collections."""
        policy = metrics.router_manifest(config.normalize(fixture()))
        policy['clients'] = [{'network': f'home{i}', 'interface': f'lan{i}'} for i in range(5)]
        rows = [
            {
                'dst': '2001:db8::' + format(i + 1, 'x'),
                'lladdr': '02:00:00:00:00:01',
                'state': ['STALE'],
            }
            for i in range(256)
        ]
        cache = {c['interface']: json.dumps(rows) for c in policy['clients']}

        def command(args: Sequence[str | Path], _end: float, _limit: int | None = None) -> str:
            if args[:4] == ['ip', '-j', 'neigh', 'show']:
                return cache[args[-1]]
            raise ValueError

        with mock.patch.object(runtime, 'command', side_effect=command):
            text = runtime.collect(policy, previous_inventory=100)

            self.assertEqual(text.count('lanrith_router_client_neighbor_info{'), 1024)
            self.assertIn('lanrith_router_client_inventory_complete 0\n', text)
            self.assertIn(
                'lanrith_router_client_inventory_collection_timestamp_seconds 100\n', text
            )
            self.assertIn('interface="lan4",network="home4"} 256\n', text)
            cache = {c['interface']: '[]' for c in policy['clients']}
            del cache['lan4']
            text = runtime.collect(policy, previous_inventory=100)

            self.assertIn(
                'lanrith_router_client_inventory_collection_timestamp_seconds 100\n', text
            )
            cache['lan4'] = '[]'
            with mock.patch.object(runtime.time, 'time', return_value=200):
                text = runtime.collect(policy, previous_inventory=100)

            self.assertIn('lanrith_router_client_inventory_complete 1\n', text)
            self.assertIn(
                'lanrith_router_client_inventory_collection_timestamp_seconds 200\n', text
            )

    def test_failed_collection_invalidates_metrics_and_redacts_internal_errors(self) -> None:
        """A failed scrape retains its inventory timestamp and emits a fixed diagnostic."""
        failure = RuntimeError('synthetic internal observation details')
        with (
            mock.patch.object(runtime.os, 'geteuid', return_value=0),
            mock.patch.object(runtime, 'load', side_effect=failure),
            mock.patch.object(runtime, 'last_inventory', return_value=1234567890),
            mock.patch.object(runtime, 'publish') as publish,
            mock.patch.object(sys, 'stderr', new_callable=io.StringIO) as errors,
        ):
            result = runtime.main([])

        self.assertEqual(result, 1)
        self.assertEqual(errors.getvalue(), 'Router health collection failed.\n')
        publish.assert_called_once()
        self.assertIn('lanrith_router_metrics_collection_success 0\n', publish.call_args.args[0])
        self.assertIn('1234567890', publish.call_args.args[0])

    def test_stop_after_success_preserves_observations_but_failure_invalidates_them(self) -> None:
        """Stop after success preserves observations but failure invalidates them."""
        with (
            mock.patch.object(runtime.os, 'geteuid', return_value=0),
            mock.patch.object(runtime, 'publish') as publish,
            mock.patch.object(runtime, 'last_inventory', return_value=1234567890),
        ):
            with mock.patch.dict(os.environ, SERVICE_RESULT='success'):
                self.assertEqual(runtime.main(['--on-stop']), 0)
                publish.assert_not_called()
            with mock.patch.dict(os.environ, SERVICE_RESULT='timeout'):
                self.assertEqual(runtime.main(['--on-stop']), 0)
                self.assertIn(
                    'lanrith_router_metrics_collection_success 0\n', publish.call_args.args[0]
                )
                self.assertIn('1234567890', publish.call_args.args[0])

    @unittest.skipUnless(os.geteuid() == 0, 'Exercises actual root-owned publication metadata.')
    def test_publication_rejects_exporter_writable_directory_and_retains_inventory(
        self,
    ) -> None:
        """Keep the last complete inventory when the exporter can write the output directory."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'router.prom'
            runtime.publish(
                'lanrith_router_client_inventory_collection_timestamp_seconds 1234567890\n', path
            )

            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            self.assertEqual(runtime.last_inventory(path), 1234567890)

            before = path.read_bytes()
            root.chmod(0o777)

            with self.assertRaises(ReleaseError):
                runtime.publish('replaced', path)
            self.assertEqual(path.read_bytes(), before)
            root.chmod(0o700)
            link = root / 'linked'
            link.symlink_to(root, target_is_directory=True)

            with self.assertRaises(ReleaseError):
                runtime.publish('replaced', link / 'router.prom')


if __name__ == '__main__':
    unittest.main()
