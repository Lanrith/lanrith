"""Synthetic radius declarations shared by unit and qualification tests."""

import hashlib

from lanrith.contracts.release.release import canonical
from tests.support.policy.policy_agent import declaration as policy_declaration

DIRECTORY_URL = 'ldaps://[fd42:1234:5678:10::30]:636'


GROUP = 'cn=devices,ou=groups,dc=example,dc=test'


OTHER_GROUP = 'cn=visitors,ou=groups,dc=example,dc=test'


MEMBERS = {GROUP: '02ABCDEF0001', OTHER_GROUP: '02ABCDEF0002'}


def pinned_provider_policy(export: dict) -> dict:
    """Convert a synthetic provider readback into its release input."""
    return {
        'provider': export['provider'],
        'revision': export['revision'],
        'binding_sha256': hashlib.sha256(canonical(export)).hexdigest(),
    }


def provider_export(
    group: str = GROUP,
    *,
    directory_url: str = DIRECTORY_URL,
    endpoint: str = '192.168.10.30',
    vlan: int = 22,
) -> dict:
    """Test provider's effective policy, derived independently of router intent."""
    revision = hashlib.sha256(
        canonical({'members': MEMBERS, 'selected': group, 'vlan': vlan})
    ).hexdigest()
    binding = {
        'schema': 1,
        'provider': 'test-admission',
        'revision': revision,
        'endpoint': endpoint,
        'directory': 'directory',
        'directory_url': directory_url,
        'directory_base_dn': 'dc=example,dc=test',
        'group_dn': group,
        'vlan': vlan,
    }
    return pinned_provider_policy(binding)


def declaration() -> dict:
    """Declare the wired and wireless RADIUS clients for the fixture."""
    value = policy_declaration()
    value['networks']['home']['vlan'] = 1
    value['networks']['devices']['dhcp4'] = {'pools': ['192.168.22.100-192.168.22.150']}
    value['identity']['radius'] = {
        'enabled': True,
        'network': 'home',
        'clients': {
            'wired-switch': {
                'address': '192.168.10.40',
                'kind': 'wired_mab',
                'port': 5,
                'credential': 'radius_wired',
            },
            'wireless': {
                'address': '192.168.10.48/28',
                'kind': 'wireless_mac',
                'credential': 'radius_wireless',
            },
        },
        'admission': {
            'directory': 'directory',
            'group_dn': GROUP,
            'provider_policy': provider_export(),
            'network': 'devices',
        },
        'proxy': {'address': '192.168.10.30', 'credential': 'radius_upstream'},
        'fallback': {
            'enabled': True,
            'clients': ['wired-switch'],
            'provider_response_seconds': 1,
            'nas_retry_seconds': 5,
        },
    }
    return value


def group_placement() -> dict:
    """Select literal Authentik group names for two independently numbered networks."""
    value = declaration()
    radius = value['identity']['radius']
    del radius['proxy']
    radius['admission'] = {
        'directory': 'directory',
        'network': 'devices',
        'vlan_groups': {'vlan-untrusted': 'devices', 'Workshop devices': 'home'},
    }
    radius['fallback'] = {'enabled': True, 'clients': ['wired-switch']}
    return value
