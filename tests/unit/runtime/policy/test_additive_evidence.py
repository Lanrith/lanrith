"""Exercise real owner evidence projections without consulting host networking."""

import ipaddress
import json
import unittest
from unittest.mock import patch

from lanrith.compiler import render
from lanrith.runtime.policy import facts, leases, paths
from tests.support.policy.additive import site

LEASE = {
    'ip-address': '192.168.22.111',
    'hw-address': '02:00:00:00:00:22',
    'subnet-id': 1,
    'cltt': 20,
    'state': 0,
    'valid-lft': 60,
}
SCOPE = {'1': 'devices'}
LINK = {'flags': ['UP', 'LOWER_UP'], 'link_type': 'ether', 'addr_info': []}
TIME = {'utc_ms': 100000, 'boot_ms': 5000}


def owner() -> dict:
    """Use the same normalized owner inputs as the installed sampler."""
    return json.loads(render.render(site())['usr/share/lanrith/policy-evidence-v1.json'])


def links() -> dict:
    """Represent real VLAN link and parent identifiers for both test networks."""
    result = {
        'lan': LINK | {'ifindex': 2},
        'wan': LINK | {'ifindex': 3, 'addr_info': [{'local': '10.243.0.2'}]},
    }
    for index, address in ((1, '192.168.10.1'), (22, '192.168.22.1')):
        result[f'lan.{index}'] = LINK | {
            'link': 'lan',
            'linkinfo': {'info_kind': 'vlan', 'info_data': {'id': index}},
            'ifindex': index + 3,
            'addr_info': [{'local': address}],
        }
    return result


def routes() -> dict:
    """Separate the default WAN path, VLANs and a more specific VPN."""
    return {
        4: [
            {'dst': 'default', 'dev': 'wan', 'gateway': '10.243.0.1'},
            {'dst': '192.168.22.0/24', 'dev': 'lan.22'},
            {'dst': '192.168.10.0/24', 'dev': 'lan.1'},
            {'dst': '192.168.22.128/25', 'dev': 'vpn'},
            {'dst': '10.40.0.0/16', 'dev': 'vpn'},
        ],
        6: [],
    }


class EvidenceTests(unittest.TestCase):
    """Fail closed on stale, ambiguous and missing evidence."""

    def test_clock(self) -> None:
        """Reject unsynchronized time, local fallbacks and malformed measurements."""
        sample = '7F000002,127.0.0.2,3,1798733499.4,0.002,0,0,0,0,0,0.004,0.001,1.0,Normal'
        self.assertEqual(facts.uncertainty(sample), 6)
        for line in (
            sample.replace('Normal', 'Not synchronised'),
            sample.replace('7F000002', '7F7F0101'),
            sample.replace('0.004', 'NaN'),
            sample.replace('0.001', '-0.001'),
            sample + ',unexpected',
        ):
            with self.subTest(line=line), self.assertRaises(ValueError):
                facts.uncertainty(line)

    def test_clock_provenance(self) -> None:
        """Do not refresh stale samples or reuse observations from an earlier boot."""
        source = {
            'schema': 1,
            'synchronized': True,
            'boot': 'current',
            'sampled': TIME,
            'uncertainty_ms': 14,
        }
        with (
            patch.object(facts.pwd, 'getpwnam') as identity,
            patch.object(paths, 'boot', return_value='current'),
            patch.object(paths, 'now', return_value={**TIME, 'boot_ms': 5200}),
            patch.object(facts, 'read_snapshot', return_value=source) as read,
        ):
            identity.return_value.pw_uid = 100
            self.assertEqual(facts.clock_proof(), source)
            read.assert_called_once_with(facts.CLOCK, 100)
            identity.assert_called_once_with('_chrony')

            for change in (
                {'synchronized': False},
                {'boot': 'old'},
                {'uncertainty_ms': -1},
                {'sampled': {**TIME, 'utc_ms': False}},
                {'sampled': {**TIME, 'boot_ms': 5201}},
                {'sampled': {**TIME, 'boot_ms': 3199}},
            ):
                read.return_value = {**source, **change}
                with self.subTest(change=change):
                    self.assertFalse(facts.clock_proof()['synchronized'])

            read.side_effect = FileNotFoundError
            self.assertFalse(facts.clock_proof()['synchronized'])

    def test_lease(self) -> None:
        """Check complete, consistent leases with strict original expiration."""

        def response(row: dict) -> dict:
            return {'result': 0, 'arguments': {'leases': [row]}}

        first = response(LEASE)
        with patch.object(leases.kea_observer, 'backend', return_value=first) as backend:
            with patch.object(leases.time, 'time_ns', return_value=79_999_000_000):
                sample = leases.snapshot(SCOPE)
            (row,) = sample['addresses']
            self.assertEqual(row['mac'], LEASE['hw-address'])
            self.assertEqual(row['observed']['valid_until_ms'], 80000)
            self.assertEqual(backend.call_count, 2)

            with patch.object(leases.time, 'time_ns', return_value=80_000_000_000):
                self.assertFalse(leases.snapshot(SCOPE)['addresses'])

        for value in (
            {'state': 1},
            {'subnet-id': 2},
            {'cltt': 10},
            {'hw-address': '02:00:00:00:00:42'},
        ):
            with (
                self.subTest(change=value),
                patch.object(
                    leases.kea_observer, 'backend', side_effect=[first, response(LEASE | value)]
                ),
                patch.object(leases.time, 'time_ns', return_value=25000000000),
            ):
                self.assertFalse(leases.snapshot(SCOPE)['addresses'])

    def test_kea_faults(self) -> None:
        """Never use a partial page or a repeated cursor as an ownership snapshot."""
        for reply in (
            {'result': 0, 'arguments': {'leases': [LEASE, LEASE]}},
            {'result': 1},
            {'result': 3, 'arguments': {'leases': [LEASE]}},
            {'result': 0, 'arguments': {'leases': [LEASE | {'cltt': True}]}},
        ):
            with (
                self.subTest(reply=reply),
                patch.object(leases.kea_observer, 'backend', return_value=reply),
                self.assertRaises(ValueError),
            ):
                leases.read(SCOPE, 10.0)

    def test_placement(self) -> None:
        """Join exact L2 and L3 evidence on independently verified VLANs."""
        config = owner()
        network = links()
        self.assertEqual(set(paths.verified(config['topology'], network)), {'home', 'devices'})
        network['lan.22']['linkinfo']['info_data']['id'] = 1
        self.assertEqual(paths.verified(config['topology'], network), ['home'])

        row = {
            'dev': 'lan.22',
            'lladdr': LEASE['hw-address'],
            'dst': LEASE['ip-address'],
            'state': ['REACHABLE'],
            'confirmed': 1,
        }
        self.assertFalse(facts.corroborate(config, [], [row], TIME['utc_ms']))
        ipv6 = row | {'dst': 'fd42:1234:5678:16::2'}
        known = facts.corroborate(config, [], [ipv6], TIME['utc_ms'])
        self.assertEqual(known[0]['kind'], 'authenticated_ipv6')
        self.assertLess(known[0]['observed']['observed_ms'], TIME['utc_ms'])
        claim = {'network': 'devices', 'address': row['dst'], 'mac': '02:00:00:00:00:41'}
        self.assertEqual(
            facts.corroborate(config, [claim], [row], TIME['utc_ms'])[0]['state'], 'disputed'
        )

    def test_additional_peer(self) -> None:
        """Require the exact address, link and route without promoting an entire subnet."""
        config = owner()
        gateway = 'fd42:1234:5678:33::1'
        host = 'fd42:1234:5678:33::2'
        config['additional_peers'] = [
            {'network': 'devices', 'gateway': gateway + '/124', 'host': host}
        ]
        network = links()
        network['lan.22']['addr_info'].append({'local': gateway})
        direct = {'dst': 'fd42:1234:5678:33::/124', 'dev': 'lan.22'}

        def peers(rows: list) -> list:
            names = set(paths.verified(config['topology'], network))
            view = paths.projection(config, network, routes() | {6: rows}, names, TIME)
            return [r for r in view['routes'] if r['class'] == 'routed']

        self.assertEqual(
            peers([direct]), [{'interface': 'lan.22', 'prefix': host + '/128', 'class': 'routed'}]
        )
        for changes in (
            [],
            [direct, direct],
            [direct | {'dev': 'lan.1'}],
            [direct | {'gateway': 'fe80::1'}],
            [direct | {'flags': ['linkdown']}],
            [direct | {'nexthops': []}],
            [direct | {'type': 'blackhole'}],
            [direct, {'dst': host, 'dev': 'vpn'}],
        ):
            with self.subTest(changes=changes):
                self.assertEqual(peers(changes), [])

        network['lan.22']['addr_info'][-1]['tentative'] = True
        self.assertEqual(peers([direct]), [])
        network['lan.22']['addr_info'][-1]['tentative'] = False
        network['lan.1']['addr_info'].append({'local': host})
        self.assertEqual(peers([direct]), [])
        network['lan.1']['addr_info'].pop()
        network['lan.22']['link'] = 'other'
        self.assertEqual(peers([direct]), [])

    def test_route_evidence(self) -> None:
        """Do not label internal or VPN paths as Internet, even on a private uplink."""
        config = owner()
        tables = routes()
        network = links()
        selected = {'home', 'devices'}
        projection = paths.projection(config, network, tables, selected, TIME)
        self.assertTrue(projection['wan_online'])
        external = [
            ipaddress.ip_network(row['prefix'])
            for row in projection['routes']
            if row['class'] == 'internet'
        ]
        self.assertTrue(any(ipaddress.ip_address('198.51.100.43') in net for net in external))
        for target in ('192.168.10.1', '192.168.22.111', '192.168.22.196', '10.40.0.1'):
            self.assertFalse(any(ipaddress.ip_address(target) in net for net in external))

        tables[4][0]['gateway'] = '10.243.0.62'
        offline = paths.projection(config, network, tables, selected, TIME)
        self.assertFalse(offline['wan_online'])
        self.assertNotEqual(projection['generation'], offline['generation'])
        self.assertTrue(offline['routes'])
        self.assertFalse(any(row['class'] == 'internet' for row in offline['routes']))
