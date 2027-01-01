"""Generate isolated core DNS/NTP networking and service configuration."""

import ipaddress as ip
from collections.abc import Iterator
from typing import NamedTuple
from urllib.parse import urlsplit

from lanrith.compiler import intent
from lanrith.compiler.discovery import discovery
from lanrith.compiler.dns import authoritative, dns64, resolver
from lanrith.compiler.firewall.sets import values
from lanrith.compiler.metrics import metrics
from lanrith.compiler.network import selectors
from lanrith.compiler.network import uplink as wan_config
from lanrith.compiler.network.attachments import link_mac, veth_files
from lanrith.compiler.ntp import chrony
from lanrith.compiler.routing import routing
from lanrith.compiler.snmp import snmp
from lanrith.contracts.release.release import canonical, require

NAMESPACE = intent.SERVICE_NAMESPACE
HOST_LINK = 'lr-services'
SERVICE_LINK = 'lr-host'


def attached(value: dict) -> bool:
    """Check whether configured services need the shared network namespace."""
    return (
        any(value['services'][name]['enabled'] for name in ('dns', 'ntp'))
        or value.get('identity', {}).get('radius', {}).get('enabled', False)
        or value.get('observability', {}).get('logs', {}).get('enabled', False)
        or discovery.dns_active(value)
        or metrics.active(value)
        or snmp.active(value)
    )


def destination_network(value: dict, address: str | intent.IPAddress) -> str:
    """Resolve one internal dependency to exactly one routed attachment."""
    target = ip.ip_address(address)
    matches = []
    for key, network in value['networks'].items():
        scopes = [ip.ip_interface(item).network for item in network['addresses']]
        scopes += [ip.ip_network(item) for item in network.get('additional_subnets', [])]
        scopes += [ip.ip_network(item) for item in routing.routed_sources(value, key)]
        for route in value.get('routing', {}).get('static_routes', []):
            if route['network'] == key:
                scopes += selectors.prefixes(value, route['to'])
        if any(target.version == scope.version and target in scope for scope in scopes):
            matches.append(key)
    require(len(matches) == 1, 'Internal service target needs one unambiguous attachment route.')
    return matches[0]


def clients(value: dict, feature: str) -> list[dict]:
    """Collect the client interfaces and prefixes for a service."""
    if feature == 'authoritative':
        return authoritative.direct_clients(value)
    if feature == 'radius':
        radius = value.get('identity', {}).get('radius', {})
        if not radius.get('enabled', False):
            return []
        return [
            {
                'network': radius['network'],
                'addresses': list(
                    dict.fromkeys(
                        str(ip.ip_network(client['address']))
                        for client in radius.get('clients', {}).values()
                    )
                ),
            }
        ]
    if feature == 'discovery':
        return discovery.direct_clients(value)
    result = [
        {
            'network': key,
            'addresses': [
                str(ip.ip_interface(a).network)
                for a in n['addresses']
                + n.get('routed_prefixes', [])
                + n.get('additional_subnets', [])
            ],
        }
        for key, n in value['networks'].items()
        if n.get(feature)
    ]
    return result + routing.service_clients(value, feature)


EGRESS_TRANSPORT = {
    'dns': (('tcp', 'udp'), 53),
    'dns_tls': (('tcp',), 853),
    'ntp': (('udp',), 123),
    'ntp_dns': (('tcp', 'udp'), 53),
    'radius_proxy': (('udp',), 1812),
    'logs': (('tcp',), 443),
}


def dns_egress_kind(value: dict) -> str:
    """Select the egress policy for plain DNS or DNS over TLS."""
    return 'dns_tls' if value['services']['dns'].get('tls_forwarding') else 'dns'


def wan_destinations(value: dict, kind: str, family: int) -> list:
    """Return the WAN dependency of one service in one address family."""
    if value['uplink'].get(f'ipv{family}') == 'disabled':
        return []
    dns = value['services']['dns']
    if kind == 'dns_tls':
        upstreams = [peer['address'] for peer in dns['tls_forwarding']['upstreams']]
    elif kind == 'ntp_dns' or (kind == 'dns' and dns.get('upstreams')):
        upstreams = dns.get('upstreams', ['9.9.9.9', '2620:fe::fe'])
    else:
        return ['0.0.0.0/0' if family == intent.IPV4 else '::/0']
    return sorted(
        {
            str(ip.ip_network(resolver))
            for resolver in upstreams
            if intent.address(resolver).version == family
        }
    )


def egress(value: dict) -> list:
    """Resolve outbound service dependencies and their post-NAT source addresses.

    An empty translated-address list records dynamic uplink addressing. Native
    enforcement must obtain qualified live address evidence before activation.
    """
    plane = topology(value)
    result = []
    for kind, component in ((dns_egress_kind(value), 'dns'), ('ntp', 'ntp'), ('ntp_dns', 'ntp')):
        if component not in plane['endpoints'] or (
            kind == 'ntp_dns' and 'dns' in plane['endpoints']
        ):
            continue
        for address in plane['endpoints'][component]:
            family = 'ipv6' if ':' in address else 'ipv4'
            upstream = value['uplink'].get(family, 'ra' if family == 'ipv6' else 'dhcp')
            destinations = wan_destinations(value, kind, ip.ip_address(address).version)
            if not destinations:
                continue
            masquerade = family == 'ipv4' or not intent.service_networks(value)[2:]
            entry = {
                'kind': kind,
                'interface': plane['host_link'],
                'address': address,
                'destinations': destinations,
                'masquerade': masquerade,
            }
            if masquerade and upstream == 'static':
                entry['translated_addresses'] = [
                    str(ip.ip_interface(configured).ip)
                    for configured in value['uplink']['addresses']
                    if (':' in configured) == (family == 'ipv6')
                ]
            result.append(entry)
    radius = value.get('identity', {}).get('radius', {})
    if radius.get('enabled', False) and 'proxy' in radius:
        destination = ip.ip_address(radius['proxy']['address'])
        source = next(
            address
            for address in intent.service_addresses(value, 'radius')
            if ip.ip_address(address).version == destination.version
        )
        result.append(
            {
                'kind': 'radius_proxy',
                'interface': plane['host_link'],
                'address': source,
                'destinations': [str(ip.ip_network(destination))],
                'masquerade': False,
                'destination_interface': value['networks'][radius['network']]['name'],
            }
        )
    logs = value.get('observability', {}).get('logs', {})
    if logs.get('enabled', False):
        destination = ip.ip_address(urlsplit(logs['endpoint']).hostname)
        source = next(
            address
            for address in intent.service_addresses(value, 'logs')
            if ip.ip_address(address).version == destination.version
        )
        network = destination_network(value, destination)
        result.append(
            {
                'kind': 'logs',
                'interface': plane['host_link'],
                'address': source,
                'destinations': [str(ip.ip_network(destination))],
                'masquerade': False,
                'destination_interface': value['networks'][network]['name'],
            }
        )
    return result


def topology(value: dict) -> dict:
    """Describe service namespace links, endpoints, clients and egress routes."""
    active = [name for name in ('dns', 'ntp') if value['services'][name]['enabled']]
    if authoritative.active(value):
        active.append('authoritative')
    if metrics.active(value):
        active.append('metrics')
    if value.get('identity', {}).get('radius', {}).get('enabled', False):
        active.append('radius')
    if value.get('observability', {}).get('logs', {}).get('enabled', False):
        active.append('logs')
    if discovery.dns_active(value):
        active.append('discovery')
    pools = intent.service_networks(value)
    dependency_routes = []
    for feature, raw in (
        ('radius', value.get('identity', {}).get('radius', {}).get('proxy', {}).get('address')),
        (
            'logs',
            urlsplit(value.get('observability', {}).get('logs', {}).get('endpoint', '')).hostname,
        ),
    ):
        if raw is None or feature not in active:
            continue
        target = ip.ip_address(raw)
        source = next(
            a
            for a in intent.service_addresses(value, feature)
            if ip.ip_address(a).version == target.version
        )
        gateway = str(next(p for p in pools if p.version == target.version).network_address + 1)
        dependency_routes.append(
            {'to': str(ip.ip_network(target)), 'via': gateway, 'source': source}
        )
    return {
        'schema': 1,
        'namespace': NAMESPACE,
        'host_link': HOST_LINK,
        'macs': [link_mac(HOST_LINK), link_mac(SERVICE_LINK)],
        'service_link': SERVICE_LINK,
        'host_addresses': [str(p.network_address + 1) + '/' + str(p.prefixlen) for p in pools],
        'peer_addresses': [str(p.network_address + 2) + '/' + str(p.prefixlen) for p in pools],
        'endpoints': {name: intent.service_addresses(value, name) for name in active},
        'defaults': [str(p.network_address + 1) for p in pools[:2]],
        'default_sources': [
            next(
                a
                for a in reversed(intent.service_addresses(value, active[0]))
                if ip.ip_address(a).version == family
            )
            for family in (4, 6)
        ]
        if active
        else [str(p.network_address + 2) for p in pools[:2]]
        if snmp.active(value)
        else [],
        'dependency_routes': dependency_routes,
        'wan': wan_config.links(value).logical,
        'proxy': (
            [a for name in active for a in intent.service_addresses(value, name)[2:]]
            + ([snmp.listener(value)] if snmp.active(value) and pools[2:] else [])
        )
        if value['uplink'].get('delivery') == 'on_link'
        else [],
    }


def host_resolver(plane: dict) -> tuple:
    """Select the host source address and service endpoint for DNS."""
    # The primary service IPv4 prefix is directly connected on the host veth,
    # even with an IPv6-only WAN. Linux selects this address for local queries.
    return str(ip.ip_interface(plane['host_addresses'][0]).ip), plane['endpoints']['dns'][0]


def host_dns_rules(plane: dict, *, namespace: bool) -> list:
    """Generate firewall rules for the host resolver's queries."""
    if 'dns' not in plane['endpoints']:
        return []
    source, target = host_resolver(plane)
    interface = (
        'iifname "' + plane['service_link'] + '"'
        if namespace
        else 'oifname "' + plane['host_link'] + '"'
    )
    return [
        f'{interface} ip saddr {source} ip daddr {target} {protocol} dport 53 accept'
        for protocol in ('udp', 'tcp')
    ]


def network_commands(plane: dict) -> dict[str, str]:
    """Generate iproute2 batches for use on each side of the private veth."""
    host, peer = plane['host_link'], plane['service_link']

    def addresses(link: str, endpoints: list[str]) -> list[str]:
        return [
            f'address add {address} dev {link}' + (' nodad' if ':' in address else '')
            for address in endpoints
        ]

    def neighbors(link: str, mac: str, remote: list[str]) -> list[str]:
        # This private veth has exactly one verified peer. Keep service
        # traffic independent of IPv6 neighbour discovery and its cache.
        return [
            f'neigh replace {ip.ip_interface(address).ip} lladdr {mac} dev {link} nud permanent'
            for address in remote
            if ':' in address
        ]

    endpoints = [
        f'{addr}/{ip.ip_address(addr).max_prefixlen}'
        for group in plane['endpoints'].values()
        for addr in group
    ]
    host_mac, peer_mac = plane['macs']
    peer_addresses = [*plane['peer_addresses'], *endpoints]
    batches = {
        'host': [
            f'link set dev {host} addrgenmode none',
            *addresses(host, ['fe80::1/64', *plane['host_addresses']]),
            f'link set dev {host} up',
            *neighbors(host, peer_mac, peer_addresses),
        ],
        'peer': [
            f'link set dev {peer} addrgenmode none',
            'link set lo up',
            *addresses(peer, ['fe80::2/64', *peer_addresses]),
            f'link set dev {peer} up',
            *neighbors(peer, host_mac, plane['host_addresses']),
        ],
    }
    routes = [
        {'to': '::/0' if ':' in gateway else '0.0.0.0/0', 'via': gateway, 'source': source}
        for gateway, source in zip(plane['defaults'], plane['default_sources'], strict=True)
    ]
    for route in [*routes, *plane.get('dependency_routes', [])]:
        batches['peer'].append(f'route add {route["to"]} via {route["via"]} src {route["source"]}')
    return {
        f'etc/lanrith/service-network/{name}.ip': ''.join(line + '\n' for line in lines)
        for name, lines in batches.items()
    }


def _namespace_clients(value: dict, plane: dict, feature: str) -> list[dict]:
    result = clients(value, feature)
    if feature in ('dns', 'ntp') and any(
        lan.get(feature) and 'gua_subnet_id' in lan for lan in value['networks'].values()
    ):
        # The host authorizes the dynamic prefix on its ingress interface, then
        # presents this one stable source to the namespace and daemon ACLs.
        host = ip.ip_interface(plane['host_addresses'][1]).ip
        result.append({'addresses': [f'{host}/128']})
    return result


def render(value: dict) -> dict:
    """Generate the links, namespace and services that implement the service plane."""
    active = [name for name in ('dns', 'ntp') if value['services'][name]['enabled']]
    if not attached(value):
        return {}
    plane = topology(value)
    files = {
        **network_commands(plane),
        **veth_files(plane['host_link'], plane['service_link']),
        'usr/share/lanrith/service-plane.json': canonical(plane).decode(),
    }
    files['usr/lib/systemd/system/lanrith-services.service'] = (
        '[Unit]\nDescription=Create isolated core service networking\n'
        'Requires=nftables.service systemd-networkd.service\n'
        'After=nftables.service systemd-networkd.service\n'
        'BindsTo=nftables.service\nBefore=unbound.service chrony.service '
        'discovery-bridge-dns.service\n'
        '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
        'ExecStart=/usr/bin/python3 /usr/lib/lanrith/lanrith/service_runtime.py start\n'
        'ExecStopPost=/usr/bin/python3 /usr/lib/lanrith/lanrith/service_runtime.py stop\n'
        'TimeoutStartSec=30s\nTimeoutStopSec=30s\n'
    )
    for feature, unit in (('dns', 'unbound.service'), ('ntp', 'chrony.service')):
        if feature not in active:
            continue
        files['etc/systemd/system/' + unit + '.d/60-lanrith-services.conf'] = (
            '[Unit]\nRequires=lanrith-services.service\nAfter=lanrith-services.service\n'
            'BindsTo=lanrith-services.service nftables.service\n'
            '[Service]\nNetworkNamespacePath=/run/netns/' + NAMESPACE + '\n'
        )
    if 'dns' in active:
        resolver.render(
            value, plane, _namespace_clients(value, plane, 'dns'), files, host_resolver(plane)
        )
    if 'ntp' in active:
        chrony.render(value, plane, _namespace_clients(value, plane, 'ntp'), files)
    files.update(dns64.render(value))
    if dns64.private_active(value):
        dependency = 'Requires'
        if value['services']['dns'].get('private_dns64_startup') == 'independent':
            dependency = 'Wants'
            if authoritative.active(value):
                # Retry the failed dependency job when the private authority is started again.
                files['etc/systemd/system/named.service.d/61-lanrith-dns64.conf'] = (
                    '[Unit]\nWants=lanrith-dns64-private.service\n'
                )
        files['etc/systemd/system/unbound.service.d/61-lanrith-dns64.conf'] = (
            f'[Unit]\n{dependency}=lanrith-dns64-private.service\n'
            'After=lanrith-dns64-private.service\n'
        )
    files['etc/lanrith/services.nft'] = namespace_firewall(value, plane)
    return files


def extension_namespace_rules(plan: dict | None) -> list[str]:
    """Generate service namespace rules for the resolved extension policy."""
    result = []
    for entry in (plan or {}).get('services', []):
        spelling = 'ip6' if entry['family'] == intent.IPV6 else 'ip'
        result.append(
            f'  iifname "{SERVICE_LINK}" {spelling} saddr {entry["source"]} '
            f'{spelling} daddr {values(entry["targets"])} '
            f'{entry["protocol"]} dport {entry["port"]} accept'
        )
    return list(dict.fromkeys(result))


class ClientFlow(NamedTuple):
    """One permitted client path between a LAN and an isolated service."""

    feature: str
    interface: str
    family: str
    clients: str
    listeners: str
    protocol: str
    ports: str
    intercepted: bool


def client_flows(value: dict, plane: dict) -> Iterator[ClientFlow]:
    """Resolve each host forwarding grant and its reverse path from the same scope."""
    delegated: dict[ClientFlow, None] = {}
    for feature, port in (
        ('dns', '53'),
        ('ntp', '123'),
        ('authoritative', '53'),
        ('discovery', '53'),
        ('radius', '{ 1812, 1813 }'),
    ):
        if feature not in plane['endpoints']:
            continue

        protocols = ('udp',) if feature in ('ntp', 'radius') else ('tcp', 'udp')
        for family, spelling in ((4, 'ip'), (6, 'ip6')):
            targets = [a for a in plane['endpoints'][feature] if ip.ip_address(a).version == family]
            for client in clients(value, feature):
                sources = [a for a in client['addresses'] if ip.ip_network(a).version == family]
                if not sources or not targets:
                    continue

                network = value['networks'][client['network']]
                for protocol in protocols:
                    flow = ClientFlow(
                        feature,
                        network['name'],
                        spelling,
                        values(sources),
                        values(targets),
                        protocol,
                        port,
                        feature == 'ntp' and network.get('ntp_intercept', False),
                    )
                    yield flow
                    if (
                        family == intent.IPV6
                        and feature in ('dns', 'ntp')
                        and network.get(feature)
                        and 'gua_subnet_id' in network
                    ):
                        dynamic = flow._replace(clients='@' + wan_config.prefix_set(network))
                        delegated[dynamic] = None

    # Several BGP groups can share one delegated LAN. Emit its reply guard once,
    # after all explicit scopes, because the guard matches all global unicast.
    yield from delegated


def _service_input_rules(value: dict, plane: dict) -> list[str]:
    lines = []
    for feature, port in (
        ('dns', 53),
        ('ntp', 123),
        ('authoritative', 53),
        ('discovery', 53),
        ('radius', 1812),
    ):
        if feature not in plane['endpoints']:
            continue
        for family, spelling in ((4, 'ip'), (6, 'ip6')):
            sources = [
                a
                for c in _namespace_clients(value, plane, feature)
                for a in c['addresses']
                if ip.ip_network(a).version == family
            ]
            if sources:
                targets = [
                    a for a in plane['endpoints'][feature] if ip.ip_address(a).version == family
                ]
                for protocol in ('tcp', 'udp') if feature not in ('ntp', 'radius') else ('udp',):
                    lines.append(
                        f'{spelling} saddr {values(sources)} {spelling} daddr {values(targets)} '
                        f'{protocol} dport {port} accept'
                    )
                    if feature == 'radius':
                        lines.append(
                            f'{spelling} saddr {values(sources)} '
                            f'{spelling} daddr {values(targets)} '
                            f'{protocol} dport 1813 accept'
                        )
    return lines


def _upstream_output_rules(value: dict, plane: dict) -> list[str]:
    lines = []
    for feature, uid, kind in (
        ('dns', 'unbound', dns_egress_kind(value)),
        ('ntp', '_chrony', 'ntp'),
    ):
        if feature not in plane['endpoints']:
            continue
        for family, spelling in ((4, 'ip'), (6, 'ip6')):
            sources = [a for a in plane['endpoints'][feature] if ip.ip_address(a).version == family]
            destinations = [
                ip.ip_network(target) for target in wan_destinations(value, kind, family)
            ]
            if not destinations:
                continue
            scope = (
                f'{spelling} daddr {values(target.network_address for target in destinations)} '
                if destinations[0].prefixlen
                else ''
            )
            protocols, port = EGRESS_TRANSPORT[kind]
            lines.extend(
                f'meta skuid "{uid}" {spelling} saddr {values(sources)} '
                f'{scope}{protocol} dport {port} accept'
                for protocol in protocols
            )
    return lines


def namespace_firewall(value: dict, plane: dict, *, extension_rules: dict | None = None) -> str:
    """Generate the nftables policy installed inside the service namespace."""
    lines = [
        'flush ruleset',
        'table inet services {',
        'chain input { type filter hook input priority filter; policy drop;',
        'iifname "lo" accept',
        'ct state invalid drop',
        'ct state established,related accept',
        'ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept',
        (
            'icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, '
            'parameter-problem } accept'
        ),
    ]
    lines.extend(_service_input_rules(value, plane))
    lines += host_dns_rules(plane, namespace=True)
    lines += metrics.client_rules(value, namespace=True)
    lines += extension_namespace_rules(extension_rules)
    lines += [
        '}',
        'chain forward { type filter hook forward priority filter; policy drop; }',
        'chain output { type filter hook output priority filter; policy drop;',
        'ct state invalid drop',
        *local_output(value, plane),
        'jump socket_identity',
        'ct state established,related accept',
        'ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept',
        (
            'icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, '
            'parameter-problem } accept'
        ),
    ]
    lines.extend(_upstream_output_rules(value, plane))
    if 'ntp' in plane['endpoints'] and 'dns' not in plane['endpoints']:
        for resolver in value['services']['dns'].get('upstreams', ['9.9.9.9', '2620:fe::fe']):
            spelling = 'ip6' if ':' in resolver else 'ip'
            for protocol in ('tcp', 'udp'):
                lines.append(
                    f'meta skuid "_chrony" {spelling} daddr {resolver} {protocol} dport 53 accept'
                )
    lines += metrics.backend_rule(value, namespace=True)
    radius = value.get('identity', {}).get('radius', {})
    if radius.get('enabled', False) and 'proxy' in radius:
        proxy = radius['proxy']['address']
        spelling = 'ip6' if ':' in proxy else 'ip'
        source = next(a for a in plane['endpoints']['radius'] if (':' in a) == (':' in proxy))
        lines.append(
            f'meta skuid "freerad" {spelling} saddr {source} {spelling} daddr {proxy} '
            'udp dport 1812 accept'
        )
    logs = value.get('observability', {}).get('logs', {})
    if logs.get('enabled', False):
        target = urlsplit(logs['endpoint']).hostname
        spelling = 'ip6' if ':' in target else 'ip'
        source = next(a for a in plane['endpoints']['logs'] if (':' in a) == (':' in target))
        lines.append(
            f'meta skuid "alloy" {spelling} saddr {source} {spelling} daddr {target} '
            'tcp dport 443 accept'
        )
    return '\n'.join([*lines, '}', *socket_identity(plane), '}']) + '\n'


SERVICE_ACCOUNTS = {
    'dns': 'unbound',
    'ntp': '_chrony',
    'authoritative': 'bind',
    'discovery': 'discovery-bridge-dns',
    'metrics': 'lanrith-metrics',
    'radius': 'freerad',
    'logs': 'alloy',
}


def socket_identity(plane: dict) -> list[str]:
    """Check every socket packet, including an already tracked original tuple.

    Privileged root sockets and kernel control packets retain their authority.
    An established tuple never substitutes for an unprivileged account's own
    assigned source. In particular another service cannot reuse a closed UDP
    socket's still-live conntrack entry.
    """
    lines = ['chain socket_identity {', 'meta skuid 0 return']
    accounts = [SERVICE_ACCOUNTS[name] for name in plane['endpoints']]
    for feature, addresses in plane['endpoints'].items():
        uid = SERVICE_ACCOUNTS[feature]
        for family, spelling in ((4, 'ip'), (6, 'ip6')):
            selected = [a for a in addresses if ip.ip_address(a).version == family]
            if selected:
                lines.append(f'meta skuid "{uid}" {spelling} saddr {values(selected)} return')
    # Missing socket metadata must fall through for kernel-generated errors.
    # Both known-but-wrong sources and any other socket owner are denied.
    lines += [f'meta skuid "{uid}" drop' for uid in accounts]
    lines += [
        'meta skuid != ' + values(['0', *('"' + a + '"' for a in accounts)]) + ' drop',
        'return',
        '}',
    ]
    return lines


def _local_resolver_rules(endpoints: dict) -> list[str]:
    lines = []
    if 'dns' in endpoints and 'ntp' in endpoints:
        for spelling, target in (('ip', '127.0.0.1'), ('ip6', '::1')):
            lines.extend(
                f'oifname "lo" meta skuid "_chrony" {spelling} '
                f'daddr {target} {protocol} dport 53 accept'
                for protocol in ('tcp', 'udp')
            )
    for dependency in ('authoritative', 'discovery'):
        if dependency not in endpoints:
            continue
        for family, spelling in ((4, 'ip'), (6, 'ip6')):
            targets = [a for a in endpoints[dependency] if ip.ip_address(a).version == family]
            lines.extend(
                f'oifname "lo" meta skuid "unbound" {spelling} '
                f'daddr {values(targets)} {protocol} dport 53 accept'
                for protocol in ('tcp', 'udp')
            )
    return lines


def _local_dns64_rules(value: dict, endpoints: dict) -> list[str]:
    lines = []
    if dns64.private_active(value):
        reverse = dns64.reverse_stubs(value)
        for spelling, target in (('ip', '127.0.0.1'), ('ip6', '::1')):
            lines.extend(
                f'oifname "lo" meta skuid "unbound" {spelling} '
                f'daddr {target} {protocol} dport {dns64.PORT} accept'
                for protocol in ('tcp', 'udp')
            )
            if reverse:
                lines += [
                    (
                        f'oifname "lo" meta skuid "unbound" {spelling} '
                        f'daddr {target} tcp dport {dns64.REVERSE_PORT} accept'
                    ),
                    (
                        'oifname "lo" meta skuid "unbound" '
                        f'{spelling} saddr {target} ct direction reply '
                        f'ct state {{ established, related }} tcp sport {dns64.REVERSE_PORT} accept'
                    ),
                ]

        # A private CNAME which leaves its authoritative zone returns to the
        # public resolver's managed endpoint, using the same unbound account.
        for family, spelling in ((4, 'ip'), (6, 'ip6')):
            targets = [a for a in endpoints['dns'] if ip.ip_address(a).version == family]
            for protocol in ('tcp', 'udp'):
                lines.append(
                    f'oifname "lo" meta skuid "unbound" {spelling} '
                    f'daddr {values(targets)} {protocol} dport 53 accept'
                )
    return lines


def _local_reply_rules(value: dict, endpoints: dict) -> list[str]:
    lines = []
    for feature, addresses in endpoints.items():
        uid = SERVICE_ACCOUNTS[feature]
        ports = (
            [53]
            if feature in ('dns', 'authoritative', 'discovery')
            else [123]
            if feature == 'ntp'
            else [1812, 1813]
            if feature == 'radius'
            else [443]
            if feature == 'logs'
            else [9100]
        )
        if feature == 'dns' and dns64.private_active(value):
            ports.append(dns64.PORT)
        for family, spelling, loop in ((4, 'ip', '127.0.0.1'), (6, 'ip6', '::1')):
            sources = [a for a in addresses if ip.ip_address(a).version == family]
            if feature == 'dns':
                sources.append(loop)
            lines.extend(
                f'oifname "lo" meta skuid "{uid}" {spelling} saddr {values(sources)} '
                f'ct direction reply ct state {{ established, '
                f'related }} {protocol} sport {values(ports)} accept'
                for protocol in (
                    ('tcp', 'udp')
                    if feature in ('dns', 'authoritative', 'discovery')
                    else ('udp',)
                    if feature in ('ntp', 'radius')
                    else ('tcp',)
                )
            )
    return lines


def local_output(value: dict, plane: dict) -> list[str]:
    """Permit explicit local service dependencies rather than all loopback use."""
    endpoints = plane['endpoints']
    lines = ['oifname "lo" meta skuid 0 accept']
    if 'metrics' in endpoints and 'ntp' in endpoints:
        lines += [
            (
                'oifname "lo" meta skuid "lanrith-metrics" ip saddr 127.0.0.1 ip daddr 127.0.0.1 '
                'tcp dport 9123 accept'
            ),
            (
                'oifname "lo" meta skuid "_chrony" ip saddr 127.0.0.1 ip daddr 127.0.0.1 '
                'ct direction reply ct state established tcp sport 9123 accept'
            ),
        ]
    if 'logs' in endpoints:
        # The supervisor observes Alloy's local component graph. The API is
        # neither a LAN listener nor a dependency available to other services.
        lines += [
            (
                'oifname "lo" meta skuid "alloy" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport '
                '12345 accept'
            ),
            (
                'oifname "lo" meta skuid "alloy" ip saddr 127.0.0.1 ip daddr 127.0.0.1 '
                'ct direction reply ct state { established, related } tcp sport 12345 accept'
            ),
        ]
    lines.extend(_local_resolver_rules(endpoints))
    lines.extend(_local_dns64_rules(value, endpoints))
    lines.extend(_local_reply_rules(value, endpoints))
    accounts = ['0', *('"' + SERVICE_ACCOUNTS[name] + '"' for name in endpoints)]
    # Any socket-backed local packet not admitted above is denied. A missing
    # skuid breaks each match, leaving only kernel control traffic below.
    lines += [
        'oifname "lo" meta skuid ' + values(accounts) + ' drop',
        'oifname "lo" meta skuid != ' + values(accounts) + ' drop',
        'oifname "lo" ct state related meta l4proto { icmp, ipv6-icmp } accept',
        (
            'oifname "lo" ct direction reply ct state { established, related } tcp flags & rst == '
            'rst accept'
        ),
        'oifname "lo" drop',
    ]
    return lines
