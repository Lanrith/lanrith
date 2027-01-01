"""Synthetic discovery declarations shared by unit and qualification tests."""

from tests.support.network.intent import minimal


def declaration() -> dict:
    """Declare discovery on the fixture networks with the selected translation profile."""
    value = minimal()
    value['networks']['home']['ipv6'] = {'subnet_id': 16, 'gua': False}
    value['networks']['home']['additional_subnets'] = ['fd42:1234:5678:ffff::60/124']
    value['groups'] = {
        'publisher_clients': ['fd42:1234:5678:10::40/128'],
        'service_vips': ['fd42:1234:5678:ff00::/120'],
    }
    value['services'] = {
        'dns': {'domain': 'example.test'},
        'discovery': {
            'enabled': True,
            'domain': 'devices.example.test',
            'alias_prefix': 'lab-',
            'networks': ['home'],
            'additional_sources': [{'network': 'home', 'addresses': 'fd42:1234:5678:ffff::60/124'}],
            'browse': ['_example._tcp'],
            'external_publishers': {
                'cluster': {
                    'network': 'home',
                    'clients': {'group': 'publisher_clients'},
                    'addresses': {'group': 'service_vips'},
                }
            },
            'exclude': ['fd42:1234:5678:ffff::70/124'],
            'views': {'home': 'home'},
            'default_view': 'home',
        },
    }
    value['translation'] = {
        'nat64': {
            'enabled': True,
            'internet_pool': '10.250.224.0/20',
            'private_pool': '10.250.208.0/20',
        },
        'nat46': {
            'enabled': True,
            'pool': '10.250.200.0/24',
            'mappings': {
                'service': {'ipv4': '10.250.200.2', 'ipv6': 'fd42:1234:5678:10::20'},
            },
        },
    }
    return value


def sharing_declaration() -> dict:
    """Declare a LAN-only topology with two directional paths into trusted."""
    value = declaration()
    value['networks']['home']['vlan'] = 10
    # Network keys have a 12-character limit. DNS labels are independent.
    networks = ['trusted', 'untrusted', 'infra']
    for key, number in zip(networks, (20, 30, 40), strict=True):
        value['networks'][key] = {
            'interface': 'lan',
            'vlan': number,
            'ipv4': f'10.17.{number}.0/24',
        }

    value['services']['discovery'] = {
        'enabled': True,
        'domain': 'devices.example.test',
        'alias_prefix': 'bridge',
        'networks': networks,
        'browse': ['_esphomelib._tcp', '_home-assistant._tcp'],
        'views': {'trusted': 'trusted', 'untrusted': 'untrusted', 'infrastructure': 'infra'},
        'default_view': 'untrusted',
        'sharing': [
            {'from': 'untrusted', 'to': 'trusted'},
            {'from': 'infra', 'to': 'trusted', 'services': ['_ipp._tcp', '_smb._tcp']},
        ],
    }
    return value
