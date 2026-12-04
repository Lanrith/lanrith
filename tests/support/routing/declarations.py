"""Synthetic routing declarations shared by unit and qualification tests."""

from tests.support.network.intent import minimal


def declaration() -> dict:
    """Declare the fixture's static routes, BGP peers and prefix ownership."""
    value = minimal()
    value['networks']['home']['ipv6'] = {'subnet_id': 16, 'gua': False}
    value['groups'] = {'work': ['fd42:1234:5678:400::/56'], 'vpn': ['fd42:9876:5432::/48']}
    value['access'] = {'default': 'deny', 'rules': []}
    value['routing'] = {
        'static_routes': [{'to': 'fd42:1234:5678:500::/64', 'network': 'home', 'on_link': True}],
        'bgp': {
            'enabled': True,
            'asn': 64520,
            'network': 'home',
            'peer_groups': {
                'nodes': {
                    'remote_asn': 64521,
                    'import': [{'group': 'work', 'prefix_length': 64, 'purpose': 'network'}],
                    'maximum_prefixes': 17,
                    'peers': {'node-a': 'fd42:1234:5678:10::20'},
                },
                'vpn': {
                    'remote_asn': 64522,
                    'network': 'home',
                    'import': [{'group': 'vpn', 'exact': True, 'purpose': 'network'}],
                    'credential': 'vpn_bgp',
                    'hold_seconds': 9,
                    'maximum_prefixes': 1,
                    'services': ['dns'],
                    'dynamic': {
                        'enabled': True,
                        'range': 'fd42:1234:5678:10::e100/120',
                        'maximum_peers': 8,
                    },
                },
            },
        },
    }
    return value
