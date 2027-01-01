"""Exercise networkd lease geometry and route evidence for additive permissions."""

import ipaddress as ip
import json
import unittest
from unittest.mock import patch

from lanrith.runtime.policy import paths, provider
from tests.unit.runtime.network.test_wan_runtime import assignment, lease
from tests.unit.runtime.policy.test_additive_evidence import TIME, links, owner, routes

SCOPE = {'devices', 'home'}
POOL = '2001:db8:7500::/56'
SUBNET = '2001:db8:7500:16::/64'
ROUTER = '2001:db8:7500:16::1'
WAN = '2001:db8:beef::12'


def kernel() -> dict:
    """Attach addresses to the live interfaces independently of their provider."""
    data = links()
    data['wan']['addr_info'].append({'local': WAN})
    data['lan.22']['addr_info'].append({'local': ROUTER})
    for item in data.values():
        for addr in item['addr_info']:
            addr['scope'] = 'global'
    return data


def networkd() -> list:
    """Provide live DHCPv4, NDisc and delegated address evidence."""
    return [
        {
            'Name': 'wan',
            'Index': 3,
            'CarrierState': 'carrier',
            'Addresses': [assignment('10.243.0.2', 'DHCPv4'), assignment(WAN, 'NDisc')],
            'DHCPv6Client': {'Prefixes': [lease(POOL)]},
        },
        {
            'Name': 'lan.22',
            'Index': 25,
            'CarrierState': 'carrier',
            'Addresses': [assignment(ROUTER, 'DHCP-PD')],
        },
    ]


class DynamicProviderTests(unittest.TestCase):
    """Require independent placement and provider geometry before classifying a /64."""

    def setUp(self) -> None:
        """Configure one owner-selected subnet and a routed uplink."""
        self.config = owner()
        self.config['provider'].update(
            ipv4='dhcp',
            ipv6='ra',
            delegation=True,
            lans={'devices': {'interface': 'lan.22', 'id': 22}},
        )
        for net in self.config['topology']['networks']:
            if net['link']['network'] == 'devices':
                net['subnet_id'] = 22
        self.tables = routes()
        self.tables[4][0]['protocol'] = 'dhcp'
        self.tables[6] = [
            {'dst': 'default', 'dev': 'wan', 'protocol': 'ra', 'gateway': 'fe80::1'},
            {'dst': SUBNET, 'dev': 'lan.22'},
        ]

    def observe(self, data: list) -> dict:
        """Inject only the networkd query, keeping the verification path intact."""
        with patch.object(provider.query, 'command', return_value=json.dumps({'Interfaces': data})):
            return paths.projection(self.config, kernel(), self.tables, SCOPE, TIME)

    def test_verified_pool_is_not_an_internet_peer(self) -> None:
        """Classify exactly the active /64 and leave the rest of its pool unavailable."""
        actual = self.observe(networkd())

        self.assertEqual(actual['delegations'], [{'network': 'devices', 'pool': POOL}])
        self.assertIn(
            {'interface': 'lan.22', 'prefix': SUBNET, 'class': {'network': 'devices'}},
            actual['routes'],
        )
        external = [
            ip.ip_network(r['prefix']) for r in actual['routes'] if r['class'] == 'internet'
        ]
        self.assertTrue(any(ip.ip_address('2606:4700::1111') in n for n in external))
        self.assertTrue(any(ip.ip_address('198.51.100.22') in n for n in external))
        self.assertFalse(any(n.overlaps(ip.ip_network(POOL)) for n in external))

    def test_changed_link_lease_or_prefix_withholds_only_dependent_paths(self) -> None:
        """A networkd record, live interface and routed prefix must all agree."""
        original = self.observe(networkd())
        for change in ('index', 'pool', 'expired', 'provenance', 'router'):
            data = networkd()
            if change == 'index':
                data[1]['Index'] = 45
            elif change == 'pool':
                data[0]['DHCPv6Client']['Prefixes'] = [lease('2001:db8:7600::/56')]
            elif change == 'expired':
                data[0]['DHCPv6Client']['Prefixes'][0]['ValidLifetimeUSec'] = 150
            elif change == 'provenance':
                data[1]['Addresses'][0]['ConfigSource'] = 'foreign'
            else:
                data[1]['Addresses'][0] = assignment('2001:db8:7500:16::10', 'DHCP-PD')
            with self.subTest(change=change):
                sample = self.observe(data)
                self.assertFalse(sample['delegations'])
                self.assertNotEqual(sample['generation'], original['generation'])
                self.assertNotIn(SUBNET, [r['prefix'] for r in sample['routes']])
                self.assertTrue(any(r['class'] == {'network': 'home'} for r in sample['routes']))

    def test_stale_wan_and_removed_default(self) -> None:
        """Keep local routes when external path evidence disappears."""
        data = networkd()
        data[0]['Index'] = 4
        missing = self.observe(data)
        self.assertFalse(missing['wan_online'])
        self.assertGreater(missing['unsupported_paths'], 0)
        self.assertFalse(missing['delegations'])

        self.tables[4].pop(0)
        self.tables[6].pop(0)
        offline = self.observe(networkd())
        self.assertFalse(offline['wan_online'])
        self.assertTrue(offline['routes'])
        self.assertFalse(any(r['class'] == 'internet' for r in offline['routes']))
