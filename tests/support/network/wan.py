"""Synthetic six-VLAN PPPoE network with directory-managed Untrusted admission."""

from pathlib import Path

from lanrith.compiler import loader
from tests.support.radius.declarations import declaration, provider_export

ROOT = Path(__file__).resolve().parents[3]


def six_lans() -> dict:
    """Use the example's six subnet IDs and independently pinned test NAS policy."""
    value = loader.load(ROOT / 'examples/pppoe.yaml')
    identity = declaration()['identity']
    value['services'] = {'ntp': {'enabled': True, 'upstreams': ['192.0.2.123']}}
    url = 'ldaps://[fd42:1234:5678:1001::30]:636'
    identity['directories']['directory']['url'] = url
    identity['policy']['networks'] = ['untrusted']
    radius = identity['radius']
    radius['network'] = 'trusted'
    radius['admission'].update(
        network='untrusted', provider_policy=provider_export(directory_url=url)
    )

    value['identity'] = identity
    for key in ('directory_bind', 'radius_wired', 'radius_wireless', 'radius_upstream'):
        value['credentials'][key] = {'file': f'/private/{key}'}

    value['access']['rules'][:0] = [
        {
            'action': 'deny',
            'from': 'untrusted',
            'to': {'network': 'trusted', 'addresses': '192.168.10.90'},
        },
        {
            'action': 'allow',
            'from': 'untrusted',
            'to': 'uplink',
            'authorization': 'directory',
        },
    ]
    return value
