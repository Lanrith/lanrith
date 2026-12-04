"""Synthetic policy declarations shared by unit and qualification tests."""

from tests.support.network.intent import minimal


def declaration() -> dict:
    """Declare the networks and directory policy used by the policy agent fixture."""
    value = minimal()
    value['uplink']['ipv4'] = {'address': '10.243.0.2/24', 'gateway': '10.243.0.1'}
    value['uplink']['ipv6'] = 'disabled'
    value['networks']['home']['ipv6'] = {'subnet_id': 16, 'gua': False}
    value['networks']['devices'] = {
        'interface': 'lan',
        'vlan': 22,
        'ipv4': '192.168.22.0/24',
        'ipv6': {'subnet_id': 22, 'gua': False},
    }
    value['identity'] = {
        'directories': {
            'directory': {
                'enabled': True,
                'url': 'ldaps://[fd42:1234:5678:10::30]:636',
                'base_dn': 'dc=example,dc=test',
                'bind_dn': 'cn=router,dc=example,dc=test',
                'credential': 'directory_bind',
                'ca_file': 'trust/directory.pem',
            }
        },
        'policy': {'enabled': True, 'directory': 'directory', 'networks': ['devices']},
    }
    value['groups'] = {'automation': ['fd42:1234:5678:10::84', 'fd42:1234:5678:10::85']}
    value['access'] = {
        'default': 'deny',
        'rules': [
            {
                'action': 'deny',
                'from': 'devices',
                'to': {'network': 'home', 'addresses': '192.168.10.90'},
            },
            {
                'action': 'allow',
                'from': {'network': 'home', 'group': 'automation'},
                'to': 'devices',
                'protocol': ['tcp', 'udp'],
                'ports': [6053],
                'authorization': 'owner',
            },
            {
                'action': 'allow',
                'from': {'group': 'automation'},
                'to': 'any',
                'authorization': 'directory',
            },
            {'action': 'allow', 'from': 'devices', 'to': 'uplink'},
        ],
    }
    return value
