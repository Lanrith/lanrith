"""Synthetic translation declarations shared by unit and qualification tests."""

from tests.support.network.intent import minimal


def declaration() -> dict:
    """Declare the native NAT46 mappings and access policy used by the translation tests."""
    value = minimal()
    value['hardware']['interfaces']['servers'] = {'match': {'mac': '02:00:00:00:03:01'}}
    value['networks']['servers'] = {
        'interface': 'servers',
        'ipv6': {'subnet_id': 32, 'gua': False, 'ra': False},
    }
    value['translation'] = {
        'nat46': {
            'enabled': True,
            'mappings': {
                'service' + str(i): {
                    'ipv4': '10.255.200.' + str(i + 2),
                    'ipv6': 'fd42:1234:5678:20::' + str(i + 10),
                }
                for i in range(6)
            },
        }
    }
    value['access'] = {
        'default': 'deny',
        'rules': [
            {
                'action': 'deny',
                'from': {'network': 'home', 'addresses': '192.168.10.90'},
                'to': 'servers',
            },
            {
                'action': 'allow',
                'from': 'home',
                'to': {'translation': 'nat46'},
                'protocol': ['tcp', 'udp', 'icmp'],
                'authorization': 'owner',
            },
        ],
    }
    return value
