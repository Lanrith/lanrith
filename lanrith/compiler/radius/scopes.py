"""Resolve independent RADIUS admission scopes against the owner topology."""

import ipaddress
import re

from lanrith.compiler import intent
from lanrith.compiler.network import selectors
from lanrith.compiler.validation import integer, text
from lanrith.contracts.release.release import require

FIELDS = {
    'nas',
    'ssid',
    'port',
    'networks',
    'placement',
    'expected_network',
    'on_upstream_reject',
    'default_placement',
    'default_network',
    'outage_cache',
    'allow_nas_default',
}
MAX_VLAN = 4094
MAX_SSID = 32
# Called-Station-Id may carry a literal SSID or a six-octet BSSID,
# a colon and the SSID. The compiler and FreeRADIUS use the same grammar.
BSSID = '(([0-9a-fA-F]{2}-){5}|([0-9a-fA-F]{2}:){5})[0-9a-fA-F]{2}'


def _unambiguous(keys: set) -> None:
    for nas, selector in keys:
        if isinstance(selector, str) and (prefix := re.match(BSSID + ':', selector)):
            require(
                (nas, selector[prefix.end() :]) not in keys,
                'Ambiguous BSSID-prefixed RADIUS SSID.',
            )


def _attachment(scope: dict, client: dict) -> tuple:
    wired = client['kind'] == 'wired_mab'
    require('port' not in client, 'Set the port on the admission scope only.')
    require(
        'ssid' not in scope if wired else 'port' not in scope,
        'RADIUS scope selector is incompatible with its NAS.',
    )
    if 'port' in scope:
        integer(scope['port'], 1, 65535)
    if 'ssid' in scope:
        ssid = text(scope['ssid'], MAX_SSID)
        require(0 < len(ssid.encode()) <= MAX_SSID, 'Invalid RADIUS SSID length.')
    if intent.boolean(scope.get('outage_cache', False)):
        require(wired and 'port' in scope, 'The outage cache requires one exact Ethernet port.')
    return scope['nas'], scope.get('port', scope.get('ssid'))


def _networks(value: dict, scope: dict) -> dict:
    networks = {}
    for name in intent.sequence(scope['networks'], 128, 1):
        network = selectors.selected_network(value, name)
        vlan = network.get('vlan', 0)
        require(
            network.get('role') != 'management'
            and 'namespace' not in network
            and network.get('forwarding', True)
            and 0 <= vlan <= MAX_VLAN,
            'Admission requires an ordinary attached network.',
        )
        require(
            name not in networks and vlan not in networks.values(),
            'Ambiguous VLAN on the same RADIUS attachment.',
        )
        networks[name] = vlan
    return networks


def _placement(scope: dict, networks: dict) -> None:
    kind = scope.get('placement', 'dynamic')
    action = scope.get('on_upstream_reject', 'reject')
    require(kind in ('fixed', 'dynamic'), 'Unknown RADIUS placement mode.')
    require(action in ('reject', 'accept_local'), 'Unknown upstream reject action.')
    default = scope.get('default_placement')
    local = 'default_network' in scope
    if kind == 'fixed':
        require(
            default is None and not local and 'allow_nas_default' not in scope,
            'A fixed attachment cannot override its configured network.',
        )
        require(
            'expected_network' not in scope or scope['expected_network'] in networks,
            'Unresolved fixed RADIUS placement expectation.',
        )
        return

    require('expected_network' not in scope, 'Dynamic placement cannot impose a fixed expectation.')
    intent.boolean(scope.get('allow_nas_default', False))
    if action == 'reject':
        require(default is None and not local, 'Rejecting scopes cannot configure local placement.')
        return

    require(default in ('network', 'nas'), 'Select an explicit local placement on rejection.')
    if default == 'network':
        require(bool(networks.get(scope.get('default_network'))), 'Select an approved local VLAN.')
    else:
        require(not local, 'A NAS default cannot also assign a network.')


def resolve(value: dict) -> dict:
    """Reject overlapping NAS and attachment selectors before rendering a proxy."""
    radius = value['identity']['radius']
    admission = radius['admission']
    intent.fields(
        admission, {'scopes', 'provider_response_seconds', 'nas_retry_seconds'}, {'scopes'}
    )
    response = admission.get('provider_response_seconds', 2)
    integer(response, 1, 26)
    integer(admission.get('nas_retry_seconds', 6), response + 4, 120)
    require(
        'proxy' in radius and 'fallback' not in radius,
        'Scoped MAB requires an independent upstream proxy.',
    )
    clients = radius['clients']
    upstream = radius['proxy']['credential']
    addresses = [ipaddress.ip_network(client['address']) for client in clients.values()]
    require(
        all(network.num_addresses == 1 for network in addresses)
        and len(set(addresses)) == len(addresses)
        and all(client['credential'] != upstream for client in clients.values()),
        'Use exact NAS addresses and separate upstream credentials.',
    )
    result = {}
    keys = set()
    for name, scope in sorted(intent.named(admission['scopes'], 256).items()):
        intent.fields(scope, FIELDS, {'nas', 'networks'})
        for field in ('nas', 'expected_network', 'default_network', 'default_placement'):
            if field in scope:
                text(scope[field])
        require(scope['nas'] in clients, 'Unknown NAS in RADIUS scope.')
        client = clients[scope['nas']]
        nas, selector = _attachment(scope, client)
        require(
            (nas, selector) not in keys
            and (nas, None) not in keys
            and (selector is not None or all(existing != nas for existing, _ in keys)),
            'Conflicting RADIUS admission scopes.',
        )
        keys.add((nas, selector))
        networks = _networks(value, scope)
        _placement(scope, networks)
        result[name] = {
            'placement': 'dynamic',
            'on_upstream_reject': 'reject',
            'outage_cache': False,
            **scope,
            'networks': networks,
            'kind': client['kind'],
        }
    _unambiguous(keys)
    require(
        {name for name, _ in keys} == set(clients), 'Every NAS must select an admission policy.'
    )
    return result


def manifest(value: dict, clients: list, listeners: list) -> dict:
    """Describe the admission contract independently of the directory and agent."""
    radius = value['identity']['radius']
    admission = radius['admission']
    response = admission.get('provider_response_seconds', 2)
    retry = admission.get('nas_retry_seconds', 6)
    resolved = resolve(value)
    for scope in resolved.values():
        links = {}
        for name in scope['networks']:
            network = value['networks'][name]
            links[name] = {
                'interface': network['name'],
                'parent': value['hardware']['interfaces'][network['interface']]['name'],
            }
        scope['links'] = links

    proxy = ipaddress.ip_address(radius['proxy']['address'])
    return {
        'schema_version': 2,
        'clients': clients,
        'listeners': listeners,
        'authentication_port': 1812,
        'accounting_port': 1813,
        'scopes': resolved,
        'nas_retry_seconds': retry,
        'fallback_clients': sorted({s['nas'] for s in resolved.values() if s['outage_cache']}),
        'proxy': {
            'address': str(proxy),
            'port': 1812,
            'source': next(
                a for a in listeners if ipaddress.ip_address(a).version == proxy.version
            ),
            'credential_name': radius['proxy']['credential'],
            'response_window': response + 1,
        },
    }
