"""Compile the signed limits for WAN lease observation and downstream announcements."""

import ipaddress as ip

from lanrith.compiler import intent
from lanrith.compiler.network import networkd, selectors, service_plane, uplink
from lanrith.compiler.routing import routing
from lanrith.compiler.translation import nat64
from lanrith.contracts.network.wan import SCHEMA
from lanrith.contracts.release.release import canonical, require

UNIT = 'lanrith-wan.service'
PROGRAM = '/usr/bin/python3 -I /usr/lib/lanrith/lanrith/wan_runtime.py'


def active(value: dict) -> bool:
    """Select the worker only when routing or directory enforcement depends on live state."""
    wan = value['uplink']
    if 'prefix_delegation' in wan or ('pppoe' in wan and 'downstream_prefix' in wan):
        return True
    if not value.get('identity', {}).get('policy', {}).get('enabled'):
        return False

    # Directly routed Ethernet needs no post-NAT address evidence. Keep that
    # profile compatible with signed version-one policy components.
    if 'pppoe' in wan or any(not path['addresses'] for path in intent.uplink_nat(value)):
        return True
    # The translator pools have their own masquerade rules even when LAN
    # addresses are routed unchanged and the router has no service egress.
    if wan.get('ipv4', 'dhcp') == 'dhcp' and nat64.components(value):
        return True
    return any(
        path['masquerade'] and not path.get('translated_addresses')
        for path in service_plane.egress(value)
    )


def _reserved(value: dict) -> list[str]:
    prefixes = set(intent.service_networks(value))
    for key, lan in value['networks'].items():
        prefixes.update(
            ip.ip_interface(address).network
            for address in intent.gateway_addresses(lan)
            + lan.get('routed_prefixes', [])
            + routing.routed_sources(value, key)
        )
    for component in intent.translations(value).values():
        prefixes.update(ip.ip_network(component[key]) for key in ('prefix', 'ipv6'))

    return sorted(str(prefix) for prefix in prefixes if prefix.version == intent.IPV6)


def validate(value: dict) -> None:
    """Prevent a known ISP lease from claiming a service, LAN or routed allocation."""
    expected = value['uplink'].get('prefix_delegation', {}).get('expected_prefix')
    if not expected:
        return

    pool = ip.IPv6Network(expected)
    reserved = [ip.IPv6Network(p) for p in _reserved(value)]
    for route in value.get('routing', {}).get('static_routes', []):
        reserved.extend(selectors.prefixes(value, route['to']))
    require(
        not any(pool.overlaps(p) for p in reserved if p.version == intent.IPV6),
        'Expected delegation overlaps a reserved or routed prefix.',
    )


def manifest(value: dict) -> dict:
    """Project immutable attachment IDs and service addresses without any login material."""
    wan = value['uplink']
    plane = service_plane.topology(value)
    delegation = wan.get('prefix_delegation', {})
    return {
        'schema': SCHEMA,
        'interface': uplink.links(value).logical,
        'pppoe': 'pppoe' in wan,
        'ipv4': wan.get('ipv4', 'dhcp'),
        'ipv6': wan.get('ipv6', 'ra'),
        'static': [str(ip.ip_interface(a).ip) for a in wan.get('addresses', [])],
        'delegation': 'prefix_delegation' in wan,
        **(
            {'expected_prefix': delegation['expected_prefix']}
            if 'expected_prefix' in delegation
            else {}
        ),
        'policy': value.get('identity', {}).get('policy', {}).get('enabled', False),
        'required': wan.get('required_for_online', False),
        'reserved': _reserved(value),
        'lans': {
            key: {
                'interface': lan['name'],
                'id': lan.get('gua_subnet_id'),
                'set': uplink.prefix_set(lan) if 'gua_subnet_id' in lan else None,
                'announce': lan.get('ra', False) and 'gua_subnet_id' in lan,
                'advertise': lan.get('ra', False) and networkd.routed(value, lan),
            }
            for key, lan in value['networks'].items()
            if 'gua_subnet_id' in lan or networkd.routed(value, lan)
        },
        'service_id': intent.service_subnet_id(value),
        'services': {
            addresses[1]: intent.SERVICE_OFFSETS[feature][1]
            for feature, addresses in plane['endpoints'].items()
        },
    }


def policy_contract(value: dict) -> dict:
    """Pin the only interfaces and IDs eligible for live directory policy."""
    policy = manifest(value)
    return {
        **{key: policy[key] for key in ('pppoe', 'ipv4', 'ipv6', 'delegation', 'service_id')},
        'services': policy['services'] if policy['delegation'] else {},
        'subnets': {
            lan['interface']: lan['id'] for lan in policy['lans'].values() if lan['id'] is not None
        },
    }


def render(value: dict) -> dict[str, str]:
    """Install a bounded helper and allow writes only to its own state and RA fragments."""
    if not active(value):
        return {}
    policy = manifest(value)
    directories = [
        f'/run/systemd/network/40-{key}.network.d'
        for key, lan in sorted(policy['lans'].items())
        if lan['advertise'] or lan['announce']
    ]
    files = {'usr/share/lanrith/wan.json': canonical(policy).decode()}
    if directories:
        files['usr/lib/tmpfiles.d/lanrith-wan.conf'] = ''.join(
            f'd {directory} 0755 root root -\n' for directory in directories
        )
    files['usr/lib/systemd/system/' + UNIT] = (
        '[Unit]\nDescription=Maintain verified WAN leases and IPv6 advertisements\n'
        'Requires=lanrith-host-firewall.service\nWants=systemd-networkd.service\n'
        'After=lanrith-host-firewall.service systemd-networkd.service '
        'systemd-tmpfiles-setup.service\n'
        'StartLimitIntervalSec=0\n\n[Service]\nType=notify\n'
        f'ExecStart={PROGRAM} run\nExecStopPost={PROGRAM} clear\n'
        'Restart=always\nRestartSec=2s\nTimeoutStartSec=45s\nTimeoutStopSec=15s\n'
        'WatchdogSec=15s\nRuntimeDirectory=lanrith-wan\nRuntimeDirectoryMode=0700\n'
        'UMask=0022\nNoNewPrivileges=yes\nCapabilityBoundingSet=CAP_NET_ADMIN\n'
        'ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n'
        'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n'
        'RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6\n'
        'RestrictNamespaces=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n'
        'TasksMax=12\nMemoryMax=128M\nMemorySwapMax=0\nLimitCORE=0\n'
        + ('ReadWritePaths=' + ' '.join(directories) + '\n' if directories else '')
    )
    return files
