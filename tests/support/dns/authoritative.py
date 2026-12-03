"""Build synthetic authoritative DNS declarations."""

from tests.support.network.intent import minimal


def declaration() -> dict:
    """Declare the DNS zones and services used by the authoritative DNS tests."""
    value = minimal()
    value['networks']['home']['ipv6'] = {'subnet_id': 16, 'gua': False}
    value['services'] = {
        'dns': {
            'authoritative': {
                'enabled': True,
                'primary_zone': 'home.arpa',
                'zones': {
                    'home.arpa': {'records': {'router': {'A': {'network': 'home'}}}},
                    'example.test': {
                        'persistent': True,
                        'records': {'seeded': {'A': '192.0.2.20'}},
                    },
                },
                'writers': {
                    'first': {
                        'zone': 'example.test',
                        'sources': {'network': 'home', 'addresses': '192.168.10.20'},
                        'grants': [{'subtree': '@', 'types': ['A', 'AAAA', 'CNAME', 'SRV', 'TXT']}],
                        'key_name': 'first-key',
                        'credential': 'first_tsig',
                        'zone_transfer': True,
                    },
                    'second': {
                        'zone': 'example.test',
                        'sources': {'network': 'home', 'addresses': '192.168.10.21'},
                        'grants': [{'name': 'dynamic-second', 'types': ['A']}],
                        'key_name': 'second-key',
                        'credential': 'second_tsig',
                    },
                },
            }
        }
    }
    value['services']['ntp'] = {'enabled': True, 'upstreams': ['192.0.2.123']}
    return value
