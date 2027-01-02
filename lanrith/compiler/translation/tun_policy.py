"""Compile ordered access at the client-facing boundary of each translator.

TAYGA owns translation and native allocation. This build-time module emits
policy and selector data; it never observes, allocates or supervises clients.
The client-facing family retains the original client on both requests and
replies. The other family supplies guarded transit through the trusted daemon.
"""

import hashlib
import ipaddress as ip
from collections.abc import Iterable
from typing import NamedTuple, Self

from lanrith.compiler import intent
from lanrith.compiler.firewall import access, additive
from lanrith.compiler.network import selectors, service_plane
from lanrith.compiler.network import uplink as wan_config
from lanrith.compiler.routing import routing
from lanrith.compiler.translation import translation
from lanrith.contracts.release.release import canonical, require

Network = ip.IPv4Network | ip.IPv6Network

EMBEDDED_IPV4_PREFIX_LENGTH = 96


OWNER = 0x4C520001
DIRECTORY = 0x4C520002
TRANSIT = 0x4C520003


def quote(value: str) -> str:
    """Quote a validated nftables string value."""
    require(isinstance(value, str) and access.IFNAME.fullmatch(value), 'Invalid policy interface.')
    return '"' + value + '"'


def intersection(left: intent.IPNetwork, right: intent.IPNetwork) -> intent.IPNetwork | None:
    """Find the common subnet of two overlapping networks."""
    if left.version != right.version or not left.overlaps(right):
        return None
    return left if left.subnet_of(right) else right


def encoded(component: dict, network: ip.IPv4Network) -> ip.IPv6Network:
    """Embed a network into the configured translation prefix."""
    prefix = ip.ip_network(component['prefix'])
    require(
        prefix.prefixlen == EMBEDDED_IPV4_PREFIX_LENGTH and network.version == intent.IPV4,
        'Expected a /96 translation prefix.',
    )
    return ip.IPv6Network(
        (int(prefix.network_address) + int(network.network_address), 96 + network.prefixlen)
    )


def client_prefixes(value: dict, key: str) -> list:
    """Return the attached client prefixes for a network selector."""
    network = value['networks'][key]
    addresses = (
        intent.gateway_addresses(network)
        + network.get('routed_prefixes', [])
        + routing.routed_sources(value, key)
    )
    return [ip.ip_interface(address).network for address in addresses]


def route_scopes(value: dict, family: int) -> list:
    """Partition declared route space, preserving longest-prefix attachment.

    Import pools bind dynamic BGP reachability to its configured attachment.
    Withdrawal must not make an internal destination eligible for WAN transit.
    """
    wan = wan_config.links(value).logical
    routes = []
    for key, network in value['networks'].items():
        prefixes = client_prefixes(value, key)
        for route in value.get('routing', {}).get('static_routes', []):
            if route['network'] == key:
                prefixes += selectors.prefixes(value, route['to'])
        routes += [(prefix, network['name']) for prefix in prefixes if prefix.version == family]
    seen = {}
    for prefix, interface in routes:
        require(
            prefix not in seen or seen[prefix] == interface, 'Ambiguous destination attachment.'
        )
        seen[prefix] = interface
    maximum = (1 << (32 if family == intent.IPV4 else 128)) - 1
    intervals = [(0, maximum, wan)]
    for prefix, interface in sorted(
        seen.items(), key=lambda item: (item[0].prefixlen, int(item[0].network_address))
    ):
        first, last = int(prefix.network_address), int(prefix.broadcast_address)
        updated = []
        for low, high, previous in intervals:
            if high < first or last < low:
                updated.append((low, high, previous))
                continue
            if low < first:
                updated.append((low, first - 1, previous))
            updated.append((max(low, first), min(high, last), interface))
            if last < high:
                updated.append((last + 1, high, previous))
        intervals = updated
    address = ip.IPv4Address if family == intent.IPV4 else ip.IPv6Address
    return [
        (prefix, interface)
        for first, last, interface in intervals
        for prefix in ip.summarize_address_range(address(first), address(last))
    ]


class Compiler:
    """Resolve tunnel selectors, packet rules and translator allocations."""

    def __init__(self, value: dict, retained_allocations: dict | None = None) -> None:
        """Index the declared networks and retained allocations used by the policy compiler."""
        self.value = value
        self.components = intent.translations(value)
        self.allocations = translation.allocate(value, retained_allocations)
        self.physical = sorted(
            {
                wan_config.links(value).logical,
                *(n['name'] for n in value['networks'].values()),
            }
        )
        self.clients = {
            family: [
                (prefix, network['name'])
                for key, network in value['networks'].items()
                if network.get('forwarding', True)
                for prefix in client_prefixes(value, key)
                if prefix.version == family
            ]
            for family in (4, 6)
        }
        self.routes = {family: route_scopes(value, family) for family in (4, 6)}
        self.sets = {}
        self.set_prefix = 'tp_'
        self.rules = []

    def endpoint(self, selected: dict, *, source: bool) -> dict:
        """Resolve a source or destination selector within the router topology."""
        return access.selector(
            selected,
            self.value['networks'],
            self.value['hardware']['interfaces'],
            self.value['uplink'],
            source=source,
        )

    def _peer_prefixes(self, component: dict, endpoint: dict) -> set[Network]:
        addresses = endpoint['addresses']
        selected = endpoint['interface']
        result = set()
        if component['component'] == 'nat64':
            for scope, interface in self.routes[4]:
                if selected not in (None, interface):
                    continue
                for prefix in addresses or [scope]:
                    common = intersection(prefix, scope)
                    if common is not None:
                        result.add(encoded(component, common))
        else:
            for mapping in component['mappings'].values():
                target = ip.ip_address(mapping['ipv6'])
                interface = next(
                    interface for scope, interface in self.routes[6] if target in scope
                )
                if selected in (None, interface) and (
                    addresses is None or any(target in a for a in addresses)
                ):
                    result.add(ip.ip_network(mapping['ipv4']))
        return result

    def targets(self, endpoint: dict, family: int) -> set:
        """Native targets and the equivalent client-facing translator view."""
        addresses = endpoint['addresses']
        selected = endpoint['interface']
        result = set()
        all_network = ip.ip_network('0.0.0.0/0' if family == intent.IPV4 else '::/0')
        native = [a for a in addresses or [all_network] if a.version == family]
        for interface in self.physical if selected is None else [selected]:
            if interface in self.physical:
                result.update((interface, prefix) for prefix in native)
        for component in self.components.values():
            device = component['interface']
            client_family = 6 if component['component'] == 'nat64' else 4
            if family != client_family:
                continue
            direct = ip.ip_network(component['prefix' if family == intent.IPV6 else 'pool'])
            if selected in (None, device):
                for prefix in addresses or [direct]:
                    common = intersection(prefix, direct)
                    if common is not None:
                        result.add((device, common))
            result.update((device, prefix) for prefix in self._peer_prefixes(component, endpoint))
        return result

    def sources(self, endpoint: dict, family: int) -> set:
        """Collect source prefixes for the endpoint and address family."""
        addresses = endpoint['addresses']
        selected = endpoint['interface']
        all_network = ip.ip_network('0.0.0.0/0' if family == intent.IPV4 else '::/0')
        result = set()
        for interface in self.physical if selected is None else [selected]:
            if interface in self.physical:
                result.update(
                    (interface, prefix, endpoint['mac'])
                    for prefix in addresses or [all_network]
                    if prefix.version == family
                )
        # On a translated callback the client-facing side still carries the
        # original client, while its peer is represented by a component prefix
        # (NAT64) or a configured alias (NAT46).
        if endpoint['mac'] is None:
            for component in self.components.values():
                client_family = 6 if component['component'] == 'nat64' else 4
                if family == client_family:
                    result.update(
                        (component['interface'], prefix, None)
                        for prefix in self._peer_prefixes(component, endpoint)
                    )
        return result

    def selector_set(
        self,
        family: int,
        rows: Iterable[tuple[str, Network] | tuple[str, Network, str | None]],
        *,
        source: bool,
        mac: bool = False,
    ) -> str:
        """Reuse or allocate an nftables set for a combination of selectors."""
        groups = {}
        for row in rows:
            key = (row[0], row[2] if source else None)
            groups.setdefault(key, []).append(row[1])
        compact = []
        for (interface, address_mac), prefixes in groups.items():
            compact += [
                (interface, prefix, address_mac) if source else (interface, prefix)
                for prefix in ip.collapse_addresses(prefixes)
            ]
        ordered = sorted(compact)
        key = (family, source, mac, tuple(ordered))
        if key not in self.sets:
            name = self.set_prefix + hashlib.sha256(repr(key).encode()).hexdigest()[:16]
            self.sets[key] = name
        return self.sets[key]

    @staticmethod
    def _transport_match(rule: dict) -> str:
        protocol = rule['protocol']
        match = ''
        if protocol != 'any':
            match += ' meta l4proto ' + ('ipv6-icmp' if protocol == 'icmpv6' else protocol)
        if rule.get('ports'):
            match += (
                ' ' + protocol + ' dport { ' + ', '.join(map(str, sorted(rule['ports']))) + ' }'
            )
        if rule.get('states'):
            match += ' ct state { ' + ', '.join(sorted(rule['states'])) + ' }'
        if rule.get('direction'):
            match += ' ct direction ' + rule['direction']
        if rule.get('tcp_flags'):
            flags = '(' + ' | '.join(sorted(rule['tcp_flags'])) + ')'
            match += ' tcp flags & ' + flags + ' == ' + flags
        for field, suffix in (('icmp_types', 'type'), ('icmp_codes', 'code')):
            if rule.get(field):
                match += (
                    ' ' + protocol + ' ' + suffix + ' { ' + ', '.join(map(str, rule[field])) + ' }'
                )
        return match

    def _append_selectors(
        self, rule: dict, family: int, source_rows: set, destination_rows: set
    ) -> None:
        # Each selector retains its interface/address/MAC conjunction.
        # Ordinary address lists become set entries, never rule copies.
        for mac in (False, True):
            subset = {row for row in source_rows if (row[2] is not None) == mac}
            if not subset:
                continue
            src = self.selector_set(family, subset, source=True, mac=mac)
            dst = self.selector_set(family, destination_rows, source=False)
            spelling = 'ip' if family == intent.IPV4 else 'ip6'
            match = f'meta nfproto ipv{family} iifname . {spelling} saddr'
            if mac:
                match += ' . ether saddr'
            match += f' @{src} oifname . {spelling} daddr @{dst}'
            match += self._transport_match(rule)
            if rule['action'] == 'deny':
                verdict = 'drop'
            else:
                verdict = (
                    'goto tp_'
                    + {'owner': 'owner', 'directory': 'directory', 'inherit': 'inherit'}[
                        rule['authorization']
                    ]
                )
            self.rules.append('  ' + match + ' ' + verdict)

    def _compile_family(
        self, rule: dict, family: int, sources: list[dict], targets: list[dict]
    ) -> None:
        if rule.get('family') not in (None, 'ipv' + str(family)):
            return
        protocol = rule['protocol']
        if protocol in ('icmp', 'icmpv6') and family != (4 if protocol == 'icmp' else 6):
            return
        destination_rows = set().union(*(self.targets(e, family) for e in targets))
        source_rows = set().union(*(self.sources(e, family) for e in sources))
        callback_target = any(
            interface == attachment and intersection(prefix, scope) is not None
            for interface, prefix in destination_rows
            for scope, attachment in self.clients[family]
        )
        if not callback_target:
            # Component output in this family can reach LAN clients
            # only. Do not emit an unreachable peer projection to WAN
            # or another translator merely because a source has an
            # address representation in that family.
            source_rows = {row for row in source_rows if row[0] not in self.components}
        for endpoint in sources:
            if endpoint['mac'] is None:
                continue
            virtual = self.sources({**endpoint, 'mac': None}, family)
            require(
                not callback_target or not any(row[0] in self.components for row in virtual),
                'A MAC-qualified translated callback needs original physical ingress evidence.',
            )
        if source_rows and destination_rows:
            self._append_selectors(rule, family, source_rows, destination_rows)

    def compile(self) -> Self:
        """Compile the declared access rules into tunnel policy."""
        # Validation is shared with the public contract; names are metadata.
        for rule in intent.tun_access_rules(self.value):
            sources = [self.endpoint(e, source=True) for e in rule['from']]
            targets = [self.endpoint(e, source=False) for e in rule['to']]
            access.render(
                {'rules': [{**rule, 'from': 'any', 'to': 'any'}]},
                self.value['networks'],
                self.value['hardware']['interfaces'],
                self.value['uplink'],
            )
            for family in (4, 6):
                self._compile_family(rule, family, sources, targets)
        return self

    def declarations(self) -> list:
        """Emit nftables declarations for the compiled selector sets."""
        lines = []
        for (family, _source, mac, rows), name in self.sets.items():
            types = f'ifname . ipv{family}_addr' + (' . ether_addr' if mac else '')
            entries = [
                quote(row[0]) + ' . ' + str(row[1]) + (' . ' + row[2] if mac else '')
                for row in rows
            ]
            lines.append(
                f' set {name} {{ type {types}; flags interval; auto-merge; elements = {{ '
                + ', '.join(entries)
                + ' }; }'
            )
        return lines


def compile_policy(value: dict, retained_allocations: dict | None = None) -> dict:
    """Return a build-time fragment, without changing backend admission."""
    compiler = Compiler(value, retained_allocations).compile()
    return {
        'declarations': compiler.declarations(),
        'rules': compiler.rules,
        'access_rules': len(compiler.rules),
        'selector_sets': len(compiler.sets),
        'selector_entries': sum(len(key[3]) for key in compiler.sets),
        'client_facing_families': {
            name: 6 if c['component'] == 'nat64' else 4 for name, c in compiler.components.items()
        },
        'allocations_sha256': hashlib.sha256(canonical(compiler.allocations)).hexdigest(),
        'source_sha256': hashlib.sha256(canonical(value)).hexdigest(),
    }


def _translation_sets(compiler: Compiler) -> list[str]:
    lines = []
    client_families = {6 if c['component'] == 'nat64' else 4 for c in compiler.components.values()}
    transit_families = {4 if c['component'] == 'nat64' else 6 for c in compiler.components.values()}
    for family in (4, 6):
        lines += [
            (
                f' set tp_grants{family} {{ type ipv{family}_addr '
                f'. ipv{family}_addr . inet_proto . inet_service; '
                'flags timeout; timeout 90s; size 16384; }'
            ),
            (
                f' set tp_echo{family} {{ type ipv{family}_addr . ipv{family}_addr; '
                'flags timeout; timeout 90s; size 16384; }'
            ),
        ]
        if family in client_families:
            clients = sorted((interface, prefix) for prefix, interface in compiler.clients[family])
            entries = ', '.join(
                quote(interface) + ' . ' + str(prefix) for interface, prefix in clients
            )
            lines.append(
                f' set tp_clients{family} {{ type ifname . '
                f'ipv{family}_addr; flags interval; auto-merge; '
                + (f'elements = {{ {entries} }}; ' if entries else '')
                + '}'
            )
            if family == intent.IPV6 and 'prefix_delegation' in compiler.value['uplink']:
                for direction, device, address in (
                    ('source', 'iifname', 'saddr'),
                    ('target', 'oifname', 'daddr'),
                ):
                    lines.append(f' chain tp_pd_{direction} {{')
                    lines.extend(
                        f'  {device} {quote(lan["name"])} ip6 {address} '
                        f'@{wan_config.prefix_set(lan)} return'
                        for lan in compiler.value['networks'].values()
                        if 'gua_subnet_id' in lan
                    )
                    lines.extend(['  drop', ' }'])
        if family not in transit_families:
            continue
        # The partition is data shared by all components. Each physical
        # attachment has one two-rule check, independent of access/alias count.
        routes = compiler.routes[family]
        interfaces = sorted({interface for _, interface in routes})
        for index, interface in enumerate(interfaces):
            lines += [
                f' chain tp_route{family}_{index} {{',
                f'  oifname != {quote(interface)} drop',
                '  return',
                ' }',
            ]
        rows = ', '.join(
            str(prefix) + f' : jump tp_route{family}_{interfaces.index(interface)}'
            for prefix, interface in routes
        )
        lines += [
            (
                f' map tp_routes{family} {{ type ipv{family}_addr : verdict; flags interval; '
                f'elements = {{ {rows} }}; }}'
            )
        ]
    return lines


def _boundary_rules(compiler: Compiler) -> list[str]:
    lines = []
    for component in compiler.components.values():
        device = quote(component['interface'])
        family = 6 if component['component'] == 'nat64' else 4
        spelling = 'ip' if family == intent.IPV4 else 'ip6'
        delegated = family == intent.IPV6 and 'prefix_delegation' in compiler.value['uplink']
        source = 'jump tp_pd_source' if delegated else 'drop'
        target = 'jump tp_pd_target' if delegated else 'drop'
        # An alias/prefix is a LAN client facility. Neither WAN nor management
        # traffic becomes a translator client through a wildcard owner rule.
        lines += [
            (
                f'  oifname {device} meta nfproto ipv{family} iifname '
                f'. {spelling} saddr != @tp_clients{family} {source}'
            ),
            (
                f'  iifname {device} meta nfproto ipv{family} oifname '
                f'. {spelling} daddr != @tp_clients{family} {target}'
            ),
        ]
        if component['component'] == 'nat64':
            # Dynamic allocations support outbound flows and stateful replies.
            # New callbacks use explicit active stable identities. An orphaned
            # connection in the other family cannot expose a dynamic client.
            stable = (
                sorted(compiler.allocations['active'])
                if component['interface'] == 'nat64-internal'
                else []
            )
            condition = (' ip6 daddr != { ' + ', '.join(stable) + ' }') if stable else ''
            # A policy-only alias is never eligible for a new callback. Send
            # only marked replies back through the ordered vetoes and the
            # writer's two-leg proof. Returning here does not accept traffic.
            if component['interface'] == 'nat64-internal' and additive.enabled(compiler.value):
                selected = translation.policy_sources(compiler.value)
                peers = [host for host in selected if host not in compiler.allocations['active']]
                if peers:
                    lines.append(
                        f'  iifname {device} ip6 daddr {{ {", ".join(peers)} }} '
                        f'ct direction reply ct state established '
                        f'ct mark & 0xe0000000 == {additive.DYNAMIC} return'
                    )
            lines.append(
                f'  iifname {device} meta nfproto ipv6 ct mark '
                f'!= {{ {OWNER}, {DIRECTORY} }}{condition} drop'
            )
        other, payload = (4, 'ip') if family == intent.IPV6 else (6, 'ip6')
        lines += [
            f'  iifname {device} meta nfproto ipv{other} {payload} daddr vmap @tp_routes{other}'
        ]
        if component['component'] == 'nat46':
            aliases = ', '.join(m['ipv4'] for m in component['mappings'].values())
            lines.append(f'  oifname {device} ip daddr != {{ {aliases} }} drop')
            # A router on the IPv6 path can report an MTU for either a
            # client request or the response to a mapped service's callback.
            # Inspect the quoted connection before generic reply admission.
            targets = ', '.join(m['ipv6'] for m in component['mappings'].values())
            prefix = component['prefix']
            ptb = f'  oifname {device} icmpv6 type packet-too-big'
            for direction, quoted in (('reply', 'original'), ('original', 'reply')):
                lines.append(
                    f'{ptb} icmpv6 code 0 ip6 daddr {prefix} ct state related '
                    f'ct mark {TRANSIT} ct direction {direction} '
                    f'ct {quoted} ip6 saddr {prefix} ct {quoted} ip6 daddr {{ {targets} }} accept'
                )
            lines.append(f'{ptb} drop')
    return lines


def _transit_rules(compiler: Compiler) -> list[str]:
    lines = []
    for component in compiler.components.values():
        device = quote(component['interface'])
        if component['component'] == 'nat64':
            lines += [
                (
                    f'  iifname {device} meta nfproto ipv4 ip saddr '
                    f'{component["pool"]} ct mark set {TRANSIT} accept'
                ),
                (
                    f'  oifname {device} meta nfproto ipv4 ip daddr {component["pool"]} '
                    f'ct state established,related ct mark {TRANSIT} accept'
                ),
            ]
            stable = (
                sorted(compiler.allocations['active'].values(), key=ip.ip_address)
                if component['interface'] == 'nat64-internal'
                else []
            )
            if stable:
                lines.append(
                    f'  oifname {device} ip daddr {{ '
                    + ', '.join(stable)
                    + f' }} ct mark set {TRANSIT} accept'
                )
            lines.append(f'  oifname {device} meta nfproto ipv4 drop')
        else:
            targets = ', '.join(m['ipv6'] for m in component['mappings'].values())
            aliases = ', '.join(m['ipv4'] for m in component['mappings'].values())
            lines += [
                (
                    f'  iifname {device} ip6 saddr {component["prefix"]} '
                    f'ip6 daddr {{ {targets} }} ct mark set {TRANSIT} accept'
                ),
                (
                    f'  oifname {device} ip6 saddr {{ {targets} }} ip6 '
                    f'daddr {component["prefix"]} ct mark set {TRANSIT} accept'
                ),
                # TAYGA can use its control address for the reporting
                # router. The original owner callback still identifies
                # the mapped peer. Directory flows take tp_fresh above.
                (
                    f'  iifname {device} icmp type destination-unreachable icmp code frag-needed '
                    f'ct state related ct mark {OWNER} ct direction '
                    f'original ct original ip saddr {{ {aliases} }} accept'
                ),
            ]
    return lines


def definitions(value: dict, retained_allocations: dict | None = None) -> list[str]:
    """Compile the immutable program and initially empty delegated data sets.

    This fragment is not an independent admission decision. Its caller must
    install physical source validation, router/service protection and management
    isolation before calling forward(). Runtime writers update only set data.
    """
    compiler = Compiler(value, retained_allocations).compile()
    connections = reserved_connections(compiler)
    lines = (
        compiler.declarations()
        + identity_definitions(value, connections)
        + asymmetric_definitions(value)
    )
    lines.extend(_reserved_postrouting(connections))
    lines.extend(_translation_sets(compiler))
    lines += [
        ' chain tp_fresh {',
        *(['  jump tp_ready'] if identity_enabled(value) else []),
        (
            '  meta nfproto ipv4 ct protocol icmp ct original ip saddr . ct original ip daddr '
            '@tp_echo4 accept'
        ),
        (
            '  meta nfproto ipv6 ct protocol ipv6-icmp ct original ip6 saddr . ct original ip6 '
            'daddr @tp_echo6 accept'
        ),
        (
            '  meta nfproto ipv4 ct original ip saddr . ct original ip daddr . ct protocol . ct '
            'original proto-dst @tp_grants4 accept'
        ),
        (
            '  meta nfproto ipv6 ct original ip6 saddr . ct original ip6 daddr . ct protocol . ct '
            'original proto-dst @tp_grants6 accept'
        ),
        '  drop',
        ' }',
        f' chain tp_owner {{ ct mark set {OWNER} accept; }}',
        f' chain tp_directory {{ ct mark set {DIRECTORY} goto tp_fresh; }}',
        ' chain tp_inherit {',
    ]
    policy = value.get('identity', {}).get('policy', {})
    managed = policy.get('networks', []) if policy.get('enabled', False) else []
    for key in managed:
        interface = value['networks'][key]['name']
        lines.append(f'  iifname {quote(interface)} goto tp_directory')
        for family in (4, 6):
            source = compiler.endpoint({'network': key}, source=True)
            for device, prefix, _ in sorted(compiler.sources(source, family)):
                if device in compiler.components:
                    spelling = 'ip' if family == intent.IPV4 else 'ip6'
                    lines.append(
                        f'  iifname {quote(device)} {spelling} saddr {prefix} goto tp_directory'
                    )
            endpoint = compiler.endpoint({'network': key}, source=False)
            for device, prefix in sorted(compiler.targets(endpoint, family)):
                spelling = 'ip' if family == intent.IPV4 else 'ip6'
                lines.append(
                    f'  oifname {quote(device)} {spelling} daddr {prefix} goto tp_directory'
                )
    lines += ['  goto tp_owner', ' }', ' chain tp_boundary {']
    lines.extend(_boundary_rules(compiler))
    lines += [' }', ' chain tp_transit {']
    lines.extend(_transit_rules(compiler))
    lines.append(' }')
    if additive.enabled(value):
        lines.extend([' chain r3_fallback { }', ' chain r3_transit { }'])
    lines += [' chain tp_access {', *compiler.rules]
    if additive.enabled(value):
        lines.append('  jump r3_fallback')
    lines += ['  drop', ' }']
    return lines


def forward(value: dict | None = None) -> list:
    """Run after mandatory source, destination and service guards."""
    return (['  jump tp_identity'] if identity_enabled(value) else []) + [
        '  ct status & 512 != 0 drop',
        '  jump tp_boundary',
        f'  ct mark {DIRECTORY} goto tp_fresh',
        f'  ct state established,related ct direction reply ct mark {OWNER} accept',
        *(['  jump r3_transit'] if value and additive.enabled(value) else []),
        '  jump tp_transit',
        '  goto tp_access',
    ]


def identity_enabled(value: dict | None) -> bool:
    """Check whether the router's identity policy is active."""
    return bool(value and value.get('identity', {}).get('policy', {}).get('enabled', False))


def asymmetric_definitions(value: dict) -> list:
    """Retain declared IPv6 reply exceptions without opening connection starts.

    These replies can be invalid to conntrack because their request traversed
    another router. Source validation and management isolation precede this
    chain. Legacy policy checks identity before accepting. The additive
    runtime requires explicit owner authorization on a separate transit link.
    """
    replies = value.get('routing', {}).get('asymmetric_replies', [])
    if not replies:
        return []
    compiler = Compiler(value)
    compiler.set_prefix = 'tp_asym_'
    clauses = []
    for reply in replies:
        sources = set()
        destinations = set()
        for selector in selectors.endpoints(value, reply['from']):
            interface = value['networks'][selector['network']]['name']
            sources.update(
                (interface, ip.ip_network(prefix), None) for prefix in selector['addresses']
            )
        for selector in selectors.endpoints(value, reply['to']):
            interface = value['networks'][selector['network']]['name']
            destinations.update(
                (interface, ip.ip_network(prefix)) for prefix in selector['addresses']
            )
        source = compiler.selector_set(6, sources, source=True)
        destination = compiler.selector_set(6, destinations, source=False)
        predicate = (
            'tcp flags & (syn | ack | rst) == ack'
            if reply['mode'] == 'tcp_dsr'
            else 'icmpv6 type echo-reply'
        )
        clauses.append(
            f'  iifname . ip6 saddr @{source} oifname . ip6 daddr @{destination} '
            + predicate
            + ' goto tp_asymmetric_allow'
        )
    return [
        *compiler.declarations(),
        ' chain tp_asymmetric {',
        *clauses,
        ' }',
        ' chain tp_asymmetric_allow {',
        *(['  jump tp_identity'] if identity_enabled(value) else []),
        '  accept',
        ' }',
    ]


class ReservedConnection(NamedTuple):
    """The IPv4 leg of a controller request to a reserved device."""

    ingress: str
    sources: str
    egress: str
    address: str
    mac: str
    ports: str
    gateway: str | None

    def request(self) -> str:
        """Check the controller before source NAT and the exact destination."""
        return (
            f'iifname {self.ingress} ip saddr {self.sources} oifname {self.egress} '
            f'ip daddr {self.address} tcp dport {self.ports} ct direction original '
            'ct state { new, established }'
        )

    def reply(self) -> str:
        """Limit replies to the reverse of a connection admitted on this leg."""
        mark = TRANSIT if self.gateway else OWNER
        return (
            f'iifname {self.egress} ether saddr {self.mac} ip saddr {self.address} '
            f'oifname {self.ingress} ip daddr {self.sources} tcp sport {self.ports} '
            f'ct state established ct direction reply ct mark {mark} '
            f'ct original ip saddr {self.sources} ct original ip daddr {self.address} '
            f'ct original proto-dst {self.ports}'
        )

    def wire(self) -> str:
        """Match the final destination and source after any masquerade."""
        return (
            f'oifname {self.egress} ip saddr {self.gateway or self.sources} '
            f'ip daddr {self.address} tcp dport {self.ports}'
        )


def _controller_sources(compiler: Compiler, rule: dict, managed: list) -> dict:
    sources = {}
    for entry in rule['from']:
        network = entry.get('network')
        require(
            network in compiler.value['networks']
            and network not in managed
            and entry.get('addresses')
            and 'mac' not in entry,
            'An unbound destination requires named, unmanaged controller hosts.',
        )
        link = compiler.value['networks'][network]['name']
        for raw in entry['addresses']:
            prefix = ip.ip_network(raw)
            host = prefix.network_address
            require(
                prefix.num_addresses == 1
                and {name for subnet, name in compiler.clients[host.version] if host in subnet}
                == {link},
                'Controller addresses must be individual hosts on their declared network.',
            )
            if host.version == intent.IPV6:
                mapped = compiler.allocations['active'].get(str(host))
                require(mapped, 'The controller requires a stable internal NAT64 mapping.')
                sources.setdefault('nat64-internal', set()).add(mapped)
            else:
                sources.setdefault(link, set()).add(str(host))
    return sources


def _reserved_devices(value: dict, rule: dict, managed: list) -> list:
    devices = []
    for entry in rule['to']:
        key = entry.get('network')
        require(
            key in managed and entry.get('addresses'), 'Select individual managed destinations.'
        )
        network = value['networks'][key]
        reservations = {
            row['address']: row['mac'] for row in network.get('dhcp4', {}).get('reservations', [])
        }
        for raw in entry['addresses']:
            prefix = ip.ip_network(raw)
            address = str(prefix.network_address)
            require(
                prefix.num_addresses == 1
                and address in reservations
                and network.get('forwarding', True),
                'An unbound destination must be an IPv4 DHCP reservation on the selected network.',
            )
            gateway = next(ip.ip_interface(a).ip for a in network['addresses'] if ':' not in a)
            devices.append((network['name'], address, reservations[address], str(gateway)))
    return devices


def reserved_connections(compiler: Compiler) -> list[ReservedConnection]:
    """Project a narrow owner permission onto the device side of the connection."""
    value = compiler.value
    if not any(
        r.get('allow_unbound_destination') for r in value.get('access', {}).get('rules', [])
    ):
        return []

    require(identity_enabled(value), 'Unbound destinations require an enabled identity policy.')
    managed = value['identity']['policy']['networks']
    connections = []
    for rule in intent.access(value)['rules']:
        if not rule.get('allow_unbound_destination'):
            continue
        require(
            rule['action'] == 'allow'
            and rule['authorization'] == 'owner'
            and rule['protocol'] == 'tcp'
            and rule.get('ports')
            and not {'states', 'direction', 'family', 'tcp_flags'} & rule.keys(),
            'Only owner TCP allows with explicit ports can permit unbound destinations.',
        )
        ports = '{ ' + ', '.join(map(str, sorted(rule['ports']))) + ' }'
        sources = _controller_sources(compiler, rule, managed)
        for link, address, mac, gateway in _reserved_devices(value, rule, managed):
            for ingress, hosts in sources.items():
                connections.append(
                    ReservedConnection(
                        quote(ingress),
                        '{ ' + ', '.join(sorted(hosts)) + ' }',
                        quote(link),
                        address,
                        mac,
                        ports,
                        gateway if ingress == 'nat64-internal' else None,
                    )
                )
    return connections


def _reserved_postrouting(connections: list[ReservedConnection]) -> list[str]:
    # Netdev sees only the final wire addresses. Prove the original controller
    # here, after masquerade, before allowing a gateway-sourced packet through.
    translated = [c for c in connections if c.gateway]
    if not translated:
        return []
    return [
        ' chain tp_reserved_requests { type filter hook postrouting priority 101; policy accept;',
        *[
            f'  {c.wire()} iifname {c.ingress} ct direction original ct mark {TRANSIT} '
            f'ct original ip saddr {c.sources} ct original ip daddr {c.address} '
            f'ct original proto-dst {c.ports} return'
            for c in translated
        ],
        *[f'  {c.wire()} jump tp_target4' for c in translated],
        ' }',
    ]


def _connection_guards(connections: Iterable[ReservedConnection]) -> list[str]:
    lines = []
    for connection in connections:
        lines.extend((f'  {connection.request()} return', f'  {connection.reply()} return'))
    return lines


def _target_guards(value: dict, key: str, family: int) -> list[str]:
    """Apply the same destination boundary before forwarding and on Ethernet egress."""
    network = value['networks'][key]
    device = quote(network['name'])
    spelling = 'ip' if family == intent.IPV4 else 'ip6'
    prefixes = [
        *[ip.ip_interface(a).network for a in network['addresses']],
        *[ip.ip_network(a) for a in network.get('additional_subnets', [])],
        *[ip.ip_network(a) for a in routing.routed_sources(value, key)],
    ]
    # Cover every possible delegated address even before the first lease
    # or identity update. The binding must still name the exact address.
    if 'gua_subnet_id' in network:
        prefixes.append(ip.IPv6Network('2000::/3'))
    return [
        f'  oifname {device} {spelling} daddr {prefix} jump tp_target{family}'
        for prefix in prefixes
        if prefix.version == family
    ]


def identity_definitions(value: dict, connections: Iterable[ReservedConnection] = ()) -> list:
    """Build the binding guards evaluated before owner and directory permissions.

    Bindings apply at physical ingress/egress, where the real device address
    remains available. TUN traffic receives no invented Ethernet identity.
    Historical classification is additive; an empty current set denies it.
    """
    if not identity_enabled(value):
        return []
    physical = sorted(
        {
            wan_config.links(value).logical,
            *(n['name'] for n in value['networks'].values()),
        }
    )
    physical_set = '{ ' + ', '.join(map(quote, physical)) + ' }'
    managed = value['identity']['policy']['networks']
    lines = [
        ' set tp_started { type mark; size 1; }',
        ' set tp_history_mac { type ether_addr; size 4096; }',
        # Only decisions that consume positive policy evidence depend on
        # readiness. Static rules still run when the agent is unavailable.
        ' chain tp_ready {',
        '  numgen inc mod 1 != @tp_started drop',
        ' }',
    ]
    for family in (4, 6):
        lines += [
            f' set tp_history{family} {{ type ipv{family}_addr; size 16384; }}',
            (
                f' set tp_bound{family} {{ type ifname . ether_addr '
                f'. ipv{family}_addr; flags timeout; size 16384; }}'
            ),
            (
                f' set tp_dest{family} {{ type ifname . '
                f'ipv{family}_addr; flags timeout; size 16384; }}'
            ),
            f' set tp_cleanup{family} {{ type ipv{family}_addr; size 32768; }}',
            f' chain tp_source{family} {{',
            '  jump tp_ready',
            (
                f'  iifname . ether saddr . {"ip" if family == intent.IPV4 else "ip6"} '
                f'saddr @tp_bound{family} return'
            ),
            '  drop',
            ' }',
            f' chain tp_target{family} {{',
            '  jump tp_ready',
            f'  oifname . {"ip" if family == intent.IPV4 else "ip6"} daddr @tp_dest{family} return',
            '  drop',
            ' }',
        ]
    # A local negative-cleanup label groups connections involving known device
    # endpoints. Nothing accepts traffic based on this label. Each translated
    # family labels its own conntrack entry; TAYGA never transfers metadata.
    lines += [' chain tp_cleanup { type filter hook forward priority -1; policy accept;']
    for family, spelling in ((4, 'ip'), (6, 'ip6')):
        for field in ('saddr', 'daddr'):
            lines.append(f'  {spelling} {field} @tp_cleanup{family} ct label set ct label | 127')
    lines += [' }', ' chain tp_identity {']
    for family, spelling in ((4, 'ip'), (6, 'ip6')):
        lines += [
            (
                f'  meta nfproto ipv{family} iifname {physical_set} '
                f'ether saddr @tp_history_mac jump tp_source{family}'
            ),
            f'  iifname {physical_set} {spelling} saddr @tp_history{family} jump tp_source{family}',
            f'  oifname {physical_set} {spelling} daddr @tp_history{family} jump tp_target{family}',
        ]
        # Never bypass a loaded identity or revocation. A return skips only
        # the network-wide binding requirement, never the ordered ACL.
        if family == intent.IPV4:
            lines.extend(_connection_guards(connections))
        for key in managed:
            network = value['networks'][key]
            device = quote(network['name'])
            lines.append(f'  meta nfproto ipv{family} iifname {device} jump tp_source{family}')
            lines.extend(_target_guards(value, key, family))
    return [*lines, ' }']


def _service_replies(value: dict, plane: dict) -> list[tuple[str, str]]:
    """Pair each wire predicate with its pre-NAT service-side reply tuple."""
    replies = []
    for flow in service_plane.client_flows(value, plane):
        if flow.feature not in ('dns', 'ntp', 'authoritative', 'discovery'):
            continue

        # Reverse DNAT restores the address that an intercepted NTP client
        # originally queried. Conntrack still records the real time service.
        source = '' if flow.intercepted else f'{flow.family} saddr {flow.listeners} '
        # A netdev chain cannot read the host's inet sets. Require the
        # exact current LAN prefix with conntrack in the postrouting guard.
        delegated = flow.clients.startswith('@')
        destination = '2000::/3' if delegated else flow.clients
        wire = (
            f'oifname {quote(flow.interface)} {flow.family} daddr {destination} '
            f'{source}{flow.protocol} sport {flow.ports}'
        )
        responder = f'ct reply {flow.family} saddr {flow.listeners} ct reply proto-src {flow.ports}'
        if delegated:
            responder += f' ip6 daddr {flow.clients}'
        replies.append((wire, responder))
    return replies


def service_reply_guard(value: dict, plane: dict) -> list[str]:
    """Validate the reply before the netdev hook, where conntrack is unavailable."""
    if not identity_enabled(value):
        return []
    replies = _service_replies(value, plane)
    if not replies:
        return []

    # Match the final wire addresses after source NAT. Only established
    # responses from the service link may use the corresponding egress return.
    lines = [
        ' chain tp_service_replies { type filter hook postrouting priority 101; policy accept;',
        '  meta l4proto != { tcp, udp } return',
        '  th sport != { 53, 123 } return',
    ]
    for wire, responder in replies:
        lines.append(
            f'  {wire} iifname {quote(plane["host_link"])} ct direction reply '
            f'ct state established {responder} return'
        )
        lines.append(f'  {wire} drop')
    return [*lines, ' }']


def _egress_identity_rules(value: dict, connections: list[ReservedConnection]) -> list[str]:
    lines = []
    for network in value['networks'].values():
        for address in intent.gateway_addresses(network):
            gateway = ip.ip_interface(address)
            if gateway.version == intent.IPV4 and network.get('dhcp4'):
                lines.append(
                    f'  oifname {quote(network["name"])} ip saddr '
                    f'{gateway.ip} udp sport 67 udp dport 68 return'
                )

    # Like DHCP, these local services must be usable before a lease or an
    # identity exists. All other replies retain the MAC and address checks.
    for wire, _ in _service_replies(value, service_plane.topology(value)):
        lines.append(f'  {wire} return')

    for family, spelling in ((4, 'ip'), (6, 'ip6')):
        lines += [
            f'  ether type {spelling} ether daddr @tp_history_mac jump tp_target{family}',
            f'  {spelling} daddr @tp_history{family} jump tp_target{family}',
        ]
        if family == intent.IPV4:
            lines.extend(f'  {c.wire()} ether daddr {c.mac} return' for c in connections)
        for key in value['identity']['policy']['networks']:
            lines.extend(_target_guards(value, key, family))
    return lines


def guard_interfaces(value: dict) -> list[str]:
    """Attach Ethernet hooks to links that survive PPP reconnects."""
    links = wan_config.links(value)
    wan = links.physical if 'pppoe' in value['uplink'] else links.logical
    return sorted({wan, *(lan['name'] for lan in value['networks'].values())})


def identity_egress(value: dict) -> str:
    """Verify the final Ethernet destination after neighbour resolution.

    The image installs these hooks after its physical interfaces exist. They
    consume the same current bindings as the inet guards, with no packet marks
    or protocol-specific permission copies at the physical boundary.
    """
    if not identity_enabled(value):
        return '# No directory identity egress hooks.\n'
    compiler = Compiler(value)
    physical = guard_interfaces(value)
    lines = [
        'table netdev lanrith_identity {',
        ' set tp_history_mac { type ether_addr; size 4096; }',
    ]
    for family in (4, 6):
        lines += [
            f' set tp_history{family} {{ type ipv{family}_addr; size 16384; }}',
            (
                f' set tp_bound{family} {{ type ifname . ether_addr '
                f'. ipv{family}_addr; flags timeout; size 16384; }}'
            ),
            f' chain tp_target{family} {{',
            (
                f'  oifname . ether daddr . {"ip" if family == intent.IPV4 else "ip6"} '
                f'daddr @tp_bound{family} return'
            ),
            '  drop',
            ' }',
        ]
    lines += [
        ' chain tp_identity {',
        (
            '  ether type ip6 ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, '
            'nd-neighbor-solicit, nd-neighbor-advert } return'
        ),
    ]
    lines.extend(_egress_identity_rules(value, reserved_connections(compiler)))
    lines += [' }']
    for index, interface in enumerate(physical):
        lines += [
            (
                f' chain tp_egress_{index} {{ type filter hook egress '
                f'device {quote(interface)} priority 0; policy accept;'
            ),
            '  jump tp_identity',
            ' }',
        ]
    return '\n'.join([*lines, '}']) + '\n'
