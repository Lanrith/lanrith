"""Generate bounded native routing and its control-plane connectivity."""

from __future__ import annotations

import hashlib
import ipaddress as ip
from typing import TYPE_CHECKING

from lanrith.compiler import intent
from lanrith.compiler.credentials import bindings as runtime_bindings
from lanrith.compiler.firewall import sets
from lanrith.compiler.network import selectors
from lanrith.compiler.validation import enabled, integer, text
from lanrith.contracts.release.release import canonical, require

if TYPE_CHECKING:
    from collections.abc import Iterator


def _validate_import(value: dict, clause: dict) -> None:
    intent.fields(
        clause,
        {'group', 'prefix_length', 'exact', 'purpose', 'reply_mode', 'fallback'},
        {'group', 'purpose'},
    )
    require(
        clause.get('fallback', 'routing_table') in ('routing_table', 'bgp_only'),
        'Unknown BGP import fallback.',
    )
    require(clause['purpose'] in ('network', 'service'), 'Unknown route purpose.')
    require(
        ('prefix_length' in clause) != ('exact' in clause),
        'Specify exact imports or a prefix length.',
    )
    if 'exact' in clause:
        require(intent.boolean(clause['exact']), 'Exact imports cannot be false.')
    for prefix in selectors.prefixes(value, {'group': clause['group']}):
        require(prefix.prefixlen > 0, 'Default route imports are prohibited.')
        if 'prefix_length' in clause:
            integer(clause['prefix_length'], prefix.prefixlen, prefix.max_prefixlen)
        if 'reply_mode' in clause:
            require(
                clause['reply_mode'] == 'dsr'
                and clause['purpose'] == 'service'
                and prefix.version == intent.IPV6
                and clause.get('prefix_length', prefix.prefixlen) == prefix.max_prefixlen,
                'DSR is limited to imported IPv6 service host routes.',
            )


def _validate_dynamic_peers(group: dict, selected: dict, seen: set) -> None:
    dynamic = group.get('dynamic', {})
    intent.fields(dynamic, {'enabled', 'range', 'maximum_peers'})
    if enabled(dynamic):
        require('credential' in group, 'Dynamic BGP peers require authentication.')
        scope = intent.network(dynamic.get('range'))
        require(
            any(
                scope.version == ip.ip_interface(p).version
                and scope.subnet_of(ip.ip_interface(p).network)
                for p in selected['addresses']
            ),
            'Dynamic BGP range is outside its network.',
        )
        require(
            not any(ip.ip_interface(p).ip in scope for p in intent.gateway_addresses(selected))
            and not any(peer in scope for peer in seen),
            'Dynamic BGP range includes a router or pinned peer.',
        )
        integer(dynamic.get('maximum_peers'), 1, 256)


def _validate_peer_group(value: dict, default_network: str | None, group: dict, seen: set) -> None:
    intent.fields(
        group,
        {
            'remote_asn',
            'network',
            'import',
            'maximum_prefixes',
            'peers',
            'dynamic',
            'credential',
            'hold_seconds',
            'services',
        },
        {'remote_asn', 'import'},
    )
    integer(group['remote_asn'], 1, 4294967294)
    selected = selectors.selected_network(value, group.get('network', default_network))
    for clause in intent.sequence(group['import'], 64, 1):
        _validate_import(value, clause)
    integer(group.get('maximum_prefixes', 65), 1, 65536)
    hold = group.get('hold_seconds', 90)
    integer(hold, 3, 65535)
    require(hold % 3 == 0, 'BGP hold time must support the one-third keepalive interval.')
    if 'credential' in group:
        runtime_bindings.validate_reference(group['credential'])
    for a in intent.named(group.get('peers', {}), 256).values():
        peer = intent.address(a)
        require(
            peer not in seen
            and any(peer in ip.ip_interface(p).network for p in selected['addresses'])
            and all(peer != ip.ip_interface(p).ip for p in intent.gateway_addresses(selected)),
            'Duplicate BGP peer or peer outside its attachment network.',
        )
        seen.add(peer)
    _validate_dynamic_peers(group, selected, seen)
    for service in intent.sequence(group.get('services', []), 2):
        require(
            service in ('dns', 'ntp') and value['services'][service]['enabled'],
            'BGP peer service references a disabled or unknown component.',
        )


def validate_declaration(value: dict) -> None:
    """Validate static routes, BGP peers and asymmetric reply declarations."""
    settings = value.get('routing', {})
    intent.fields(settings, {'static_routes', 'bgp', 'asymmetric_replies'})
    for route in intent.sequence(settings.get('static_routes', [])):
        intent.fields(route, {'to', 'network', 'on_link'}, {'to', 'network', 'on_link'})
        selectors.selected_network(value, route['network'])
        require(
            intent.boolean(route['on_link']),
            'Static routes must explicitly declare on-link delivery.',
        )
        selectors.prefixes(value, route['to'])

    bgp = settings.get('bgp', {})
    intent.fields(bgp, {'enabled', 'asn', 'network', 'peer_groups', 'import_ownership'})
    if enabled(bgp):
        integer(bgp.get('asn'), 1, 4294967294)
        selectors.selected_network(value, bgp.get('network'))

    seen = set()
    for group in intent.named(bgp.get('peer_groups', {}), 64).values():
        _validate_peer_group(value, bgp.get('network'), group, seen)

    for entry in intent.sequence(settings.get('asymmetric_replies', []), 64):
        intent.fields(
            entry, {'name', 'mode', 'from', 'to', 'authorization'}, {'mode', 'from', 'to'}
        )
        if 'authorization' in entry:
            require(entry['authorization'] == 'owner', 'Unknown asymmetric reply authorization.')
        if 'name' in entry:
            text(entry['name'], 96)
        require(
            entry['mode'] in ('tcp_dsr', 'icmp_echo_reply'), 'Unsupported asymmetric reply mode.'
        )
        for key in ('from', 'to'):
            resolved = selectors.endpoints(value, entry[key])
            require(
                all(
                    'network' in item
                    and 'addresses' in item
                    and all(isinstance(ip.ip_network(a), ip.IPv6Network) for a in item['addresses'])
                    for item in resolved
                ),
                'Asymmetric replies require explicit IPv6 addresses and attachment networks.',
            )


def groups(value: dict) -> dict[str, dict]:
    """Return the peer groups of the enabled BGP service."""
    bgp = value.get('routing', {}).get('bgp', {})
    if not bgp.get('enabled', False):
        return {}
    return bgp.get('peer_groups', {})


def attachment(value: dict, group: dict) -> str:
    """Select the network that carries the BGP peer group."""
    return group.get('network', value['routing']['bgp']['network'])


def imports(value: dict, group: dict) -> Iterator[tuple[intent.IPNetwork, int, dict]]:
    """Yield each permitted prefix, its maximum length and its owning import clause."""
    for clause in group['import']:
        for prefix in selectors.prefixes(value, {'group': clause['group']}):
            yield prefix, clause.get('prefix_length', prefix.prefixlen), clause


def routed_sources(value: dict, network: str) -> list:
    """BGP import scopes, never forwarding permissions or static-route trust."""
    result = []
    for group in groups(value).values():
        if attachment(value, group) == network:
            result.extend(str(p) for p, _, _ in imports(value, group))
    return list(dict.fromkeys(result))


def _transit_prefixes(value: dict, name: str) -> set[intent.IPNetwork]:
    """Return networks routed through this attachment, excluding service imports."""
    prefixes = {ip.ip_network(p) for p in value['networks'][name].get('routed_prefixes', [])}
    for group in groups(value).values():
        if attachment(value, group) == name:
            prefixes.update(
                p for p, _, rule in imports(value, group) if rule['purpose'] == 'network'
            )
    return prefixes


def _protected_prefixes(value: dict, devices: set[str]) -> set[intent.IPNetwork]:
    """Exclude admission addresses and service imports, including more specific routes."""
    protected = set()
    for name in devices:
        network = value['networks'][name]
        for field in ('addresses', 'additional_subnets', 'routed_prefixes'):
            protected.update(ip.ip_interface(p).network for p in network.get(field, []))
        # A delegated prefix may change after compilation. A disjoint global
        # range cannot be established from the current lease alone.
        if 'gua_subnet_id' in network:
            protected.add(ip.ip_network('2000::/3'))
    for route in value['routing'].get('static_routes', []):
        if route['network'] in devices:
            protected.update(selectors.prefixes(value, route['to']))
    for group in groups(value).values():
        admitted = attachment(value, group) in devices
        protected.update(
            p for p, _, rule in imports(value, group) if admitted or rule['purpose'] == 'service'
        )
    return protected


def _transit_reply(
    value: dict, reply: dict, devices: set[str], protected: set[intent.IPNetwork]
) -> bool:
    sources = selectors.endpoints(value, reply['from'])
    targets = selectors.endpoints(value, reply['to'])
    if any(set(item) != {'network', 'addresses'} for item in sources + targets):
        return False
    links = {item['network'] for item in sources + targets}
    if len(links) != 1 or links & devices:
        return False

    name = links.pop()
    network = selectors.selected_network(value, name)
    if network.get('role') == 'management' or 'namespace' in network:
        return False

    connected = {ip.ip_interface(a).network for a in network['addresses']}
    routed = _transit_prefixes(value, name)
    local = {ip.ip_network(p) for item in sources for p in item['addresses']}
    remote = {ip.ip_network(p) for item in targets for p in item['addresses']}
    if not local or not remote or any(a.overlaps(b) for a in local for b in remote):
        return False

    unicast = (ip.ip_network('fc00::/7'), ip.ip_network('2000::/3'))
    return all(
        any(p.subnet_of(block) for block in unicast)
        and not any(p.overlaps(q) for q in protected)
        and any(p.subnet_of(q) for q in coverage if q.version == intent.IPV6)
        for prefixes, coverage in ((local, connected), (remote, routed))
        for p in prefixes
    )


def require_reply_guard(value: dict) -> None:
    """Keep the legacy guard unless every return path is independently authorized."""
    replies = value.get('routing', {}).get('asymmetric_replies', [])
    if not replies:
        return

    identity = value.get('identity', {})
    if identity.get('policy', {}).get('enabled'):
        require(
            all('authorization' not in reply for reply in replies),
            'Legacy asymmetric replies must retain the identity guard.',
        )
        return

    require(
        identity.get('additive', {}).get('mode') in ('shadow', 'enforce')
        and all(reply.get('authorization') == 'owner' for reply in replies),
        'Cannot install asymmetric replies without a policy guard or explicit owner authorization.',
    )
    scopes = identity['radius']['admission']['scopes']
    devices = {n for scope in scopes.values() for n in scope['networks']}
    protected = _protected_prefixes(value, devices)
    require(
        all(_transit_reply(value, reply, devices, protected) for reply in replies),
        'Owner asymmetric replies require separate attached and routed IPv6 prefixes '
        'on a transit link outside admission.',
    )


def service_clients(value: dict, feature: str) -> list:
    """Collect routed prefixes granted access to the selected service."""
    result = []
    for group in groups(value).values():
        if feature not in group.get('services', []):
            continue
        result.append(
            {
                'network': attachment(value, group),
                'addresses': [
                    str(p)
                    for p, _, clause in imports(value, group)
                    if clause['purpose'] == 'network'
                ],
            }
        )
    return result


def peers(group: dict) -> list:
    """Collect the static and dynamic peers of a BGP peer group."""
    result = list(group.get('peers', {}).values())
    if group.get('dynamic', {}).get('enabled'):
        result.append(group['dynamic']['range'])
    return result


def control_rules(value: dict, direction: str) -> list:
    """Exact peer addresses/ranges, ingress/egress network and router address."""
    result = []
    for group in groups(value).values():
        network = value['networks'][attachment(value, group)]
        for family, spelling in ((4, 'ip'), (6, 'ip6')):
            remote = [p for p in peers(group) if ip.ip_network(p).version == family]
            local = [
                str(ip.ip_interface(a).ip)
                for a in network['addresses']
                if ip.ip_interface(a).version == family
            ]
            if not remote or not local:
                continue
            if direction == 'input':
                result.append(
                    f'  iifname "{network["name"]}" {spelling} saddr {sets.values(remote)} '
                    f'{spelling} daddr {sets.values(local)} tcp dport 179 accept'
                )
            else:
                result.append(
                    f'  meta skuid "frr" oifname "{network["name"]}" '
                    f'{spelling} saddr {sets.values(local)} {spelling} daddr {sets.values(remote)} '
                    'tcp dport 179 accept'
                )
    return result


def static_routes(value: dict, network: str) -> str:
    """Format the static routes configured on a network."""
    text = ''
    for route in value.get('routing', {}).get('static_routes', []):
        if route['network'] == network:
            for prefix in selectors.prefixes(value, route['to']):
                text += f'\n[Route]\nDestination={prefix}\n'
                # IPv6 direct routes have no gateway; networkd ignores Scope.
                if isinstance(ip.ip_network(prefix), ip.IPv4Network):
                    text += 'Scope=link\n'
    return text


def fallback_pools(value: dict) -> dict:
    """Collect BGP-only prefixes and their fallback pools."""
    pools = {'bgp_only': set(), 'routing_table': set()}
    for group in groups(value).values():
        for prefix, _, clause in imports(value, group):
            pools[clause.get('fallback', 'routing_table')].add(prefix)
    return pools


def validate_fallback(value: dict) -> None:
    """Verify that fallback routes and BGP-only ranges agree."""
    pools = fallback_pools(value)
    if not pools['bgp_only']:
        return
    direct = [
        ip.ip_interface(a).network
        for network in value['networks'].values()
        for a in network['addresses'] + network.get('additional_subnets', [])
    ]
    direct += [ip.ip_interface(a).network for a in value['uplink'].get('addresses', [])]
    for route in value.get('routing', {}).get('static_routes', []):
        direct.extend(selectors.prefixes(value, route['to']))
    for pool in pools['bgp_only']:
        require(
            not any(pool.overlaps(p) for p in pools['routing_table'] if p.version == pool.version),
            'Overlapping BGP import pools must agree on their fallback.',
        )
        require(
            not any(pool.overlaps(p) for p in direct if p.version == pool.version),
            'BGP-only fallback overlaps an explicitly on-link or connected allocation.',
        )


def validate_import_ownership(value: dict) -> None:
    """Check each imported route for ambiguous ownership."""
    bgp = value.get('routing', {}).get('bgp', {})
    rows = intent.sequence(bgp.get('import_ownership', []), 4096)
    if not rows:
        return
    # Validate declared policy even when temporarily disabling the daemon.
    # Peers of either transport family can carry the advertised address family.
    policies = [
        (list(imports(value, group)), {ip.ip_network(p) for p in peers(group)})
        for group in bgp.get('peer_groups', {}).values()
    ]
    seen = set()
    for row in rows:
        intent.fields(row, {'prefix', 'origins'}, {'prefix', 'origins'})
        prefix = intent.network(row['prefix'])
        require(prefix not in seen, 'Duplicate BGP import ownership prefix.')
        seen.add(prefix)
        expected = {intent.network(p) for p in intent.sequence(row['origins'], 1024)}
        actual = set()
        for clauses, origins in policies:
            if any(
                prefix.version == pool.version
                and prefix.prefixlen == length
                and prefix.subnet_of(pool)
                for pool, length, _ in clauses
            ):
                actual.update(origins)
        for family in (4, 6):
            expected_scope = ip.collapse_addresses(p for p in expected if p.version == family)
            actual_scope = ip.collapse_addresses(p for p in actual if p.version == family)
            require(
                list(expected_scope) == list(actual_scope),
                f'BGP import origins differ from allocation for {prefix}.',
            )


def validate(value: dict) -> None:
    """Validate routing declarations and enforce route ownership across attachments."""
    validate_declaration(value)
    require(
        not value.get('routing', {}).get('bgp', {}).get('enabled') or bool(groups(value)),
        'Enabled BGP requires at least one declared peer group.',
    )
    connected = [
        (key, ip.ip_interface(a).network)
        for key, network in value['networks'].items()
        for a in network['addresses'] + network.get('additional_subnets', [])
    ]
    protected = intent.service_networks(value)
    protected += [ip.ip_network(c['prefix']) for c in intent.translations(value).values()]
    protected += [ip.ip_network(c['pool']) for c in intent.translations(value).values()]
    owners = []
    for key in value['networks']:
        allocations = routed_sources(value, key) + [
            str(p)
            for route in value.get('routing', {}).get('static_routes', [])
            if route['network'] == key
            for p in selectors.prefixes(value, route['to'])
        ]
        for raw in allocations:
            prefix = ip.ip_network(raw)
            require(
                any(
                    ip.ip_interface(a).version == prefix.version
                    for a in value['networks'][key]['addresses']
                ),
                'Routed allocation needs the same address family on its attachment.',
            )
            require(
                not any(prefix.version == p.version and prefix.overlaps(p) for p in protected),
                'Routed allocation overlaps a managed service or translator.',
            )
            require(
                not any(
                    key != other and prefix.version == p.version and prefix.overlaps(p)
                    for other, p in connected + owners
                ),
                'Routed allocation belongs to another attachment.',
            )
            require(
                not any(
                    prefix.version == ip.ip_interface(a).version and ip.ip_interface(a).ip in prefix
                    for network in value['networks'].values()
                    for a in network['addresses']
                ),
                'Routed allocation includes a router control address.',
            )
            owners.append((key, prefix))
    validate_fallback(value)
    validate_import_ownership(value)
    dynamic = [g for g in groups(value).values() if g.get('dynamic', {}).get('enabled')]
    # FRR's listen limit is per router instance, not per peer group.
    require(len(dynamic) <= 1, 'One bounded dynamic BGP peer group is supported per router.')
    for group in groups(value).values():
        require(peers(group), 'BGP peer group requires pinned peers or a dynamic range.')
        require(
            not any(
                ip.ip_interface(a).ip in prefix
                for prefix, _, _ in imports(value, group)
                for network in value['networks'].values()
                for a in intent.gateway_addresses(network)
            ),
            'BGP imports include a router control address.',
        )
        dynamic = group.get('dynamic', {})
        if dynamic.get('enabled'):
            scope = ip.ip_network(dynamic['range'])
            require(
                not any(
                    ip.ip_address(peer) in scope
                    for other in groups(value).values()
                    for peer in other.get('peers', {}).values()
                ),
                'Dynamic BGP range overlaps a pinned peer.',
            )


def _route_maps(value: dict) -> list[str]:
    lines = []
    for index, group in enumerate(groups(value).values()):
        name = 'LR' + str(index)
        for family, spelling in ((4, 'ip'), (6, 'ipv6')):
            selected = [
                (p, length) for p, length, _ in imports(value, group) if p.version == family
            ]
            for seq, (prefix, length) in enumerate(selected, 1):
                bounds = '' if prefix.prefixlen == length else f' ge {length} le {length}'
                lines.append(
                    f'{spelling} prefix-list {name}-{family} seq {seq * 10} permit {prefix}{bounds}'
                )
            if selected:
                lines += [
                    f'route-map {name}-IN-{family} permit 10',
                    f' match {spelling} address prefix-list {name}-{family}',
                ]
            lines.append(f'route-map {name}-IN-{family} deny 65535')
        lines.append(f'route-map {name}-OUT deny 10')
    return lines


def resolve_passwords(
    content: str, markers: dict[str, str], secrets: dict[str, bytes], headscale: bytes | None
) -> str:
    """Resolve each declared password once in the actual admitted FRR configuration."""
    for marker, reference in markers.items():
        require(content.count(marker) == 1, 'Expected one FRR password reference.')
        content = content.replace(marker, secrets[reference].decode('ascii'))
    marker = '@HEADSCALE_BGP_PASSWORD@'
    require(
        content.count(marker) == int(headscale is not None),
        'Headscale FRR credential declaration differs from the template.',
    )
    if headscale is not None:
        content = content.replace(marker, headscale.decode('ascii'))
    require('@LANRITH_BGP_' not in content, 'Unresolved FRR peer credential.')
    return content


def frr_config(value: dict) -> tuple:
    """Generate the FRR configuration and its credential bindings."""
    bgp = value['routing']['bgp']
    # A stable router ID is required on IPv6-only routers too. Prefer an
    # existing gateway; derive an ID (not an interface address) otherwise.
    addresses = [
        str(ip.ip_interface(a).ip)
        for n in value['networks'].values()
        for a in n['addresses']
        if isinstance(ip.ip_interface(a), ip.IPv4Interface)
    ]
    router_id = (
        addresses[0]
        if addresses
        else '10.'
        + '.'.join(str(b) for b in hashlib.sha256(value['hostname'].encode()).digest()[:3])
    )
    lines = [
        'frr defaults traditional',
        'hostname ' + value['hostname'],
        'log syslog informational',
        'service integrated-vtysh-config',
    ]
    bindings = {}
    lines.extend(_route_maps(value))

    lines += [
        f'router bgp {bgp["asn"]}',
        f' bgp router-id {router_id}',
        ' no bgp default ipv4-unicast',
        ' bgp ebgp-requires-policy',
        ' no bgp graceful-restart notification',
    ]
    for index, group in enumerate(groups(value).values()):
        name = 'LR' + str(index)
        network = value['networks'][attachment(value, group)]
        hold = group.get('hold_seconds', 90)
        lines += [
            f' neighbor {name} peer-group',
            f' neighbor {name} remote-as {group["remote_asn"]}',
            f' neighbor {name} update-source {network["name"]}',
            f' neighbor {name} timers {hold // 3} {hold}',
        ]
        if 'credential' in group:
            marker = '@LANRITH_BGP_' + str(index) + '@'
            lines.append(f' neighbor {name} password {marker}')
            bindings[marker] = group['credential']
        for peer in group.get('peers', {}).values():
            lines.append(f' neighbor {peer} peer-group {name}')
        dynamic = group.get('dynamic', {})
        if dynamic.get('enabled'):
            lines += [
                f' bgp listen limit {dynamic["maximum_peers"]}',
                f' bgp listen range {dynamic["range"]} peer-group {name}',
            ]
    for family in (4, 6):
        lines.append(f' address-family ipv{family} unicast')
        for index, group in enumerate(groups(value).values()):
            if not any(p.version == family for p, _, _ in imports(value, group)):
                continue
            name = 'LR' + str(index)
            lines += [
                f'  neighbor {name} activate',
                f'  neighbor {name} route-map {name}-IN-{family} in',
                f'  neighbor {name} route-map {name}-OUT out',
                f'  neighbor {name} maximum-prefix {group.get("maximum_prefixes", 65)}',
            ]
        lines.append(' exit-address-family')
    return '\n'.join(lines) + '\n', bindings


def render(value: dict) -> dict:
    """Generate routing configuration and service files for the declared BGP peers."""
    if not groups(value):
        return {}
    text, bindings = frr_config(value)
    files = {
        'etc/frr/frr.conf': text,
        'etc/frr/daemons': (
            'zebra=yes\nbgpd=yes\nvtysh_enable=yes\n'
            'zebra_options=" -A 127.0.0.1"\nbgpd_options=" -A 127.0.0.1"\n'
        ),
    }
    unit = (
        '[Unit]\nRequires=nftables.service\nAfter=nftables.service systemd-networkd.service\n'
        'BindsTo=nftables.service\n'
    )
    # Each activation uses the selected image's complete FRR configuration.
    service = '[Service]\nExecReload=\n'
    pools = fallback_pools(value)['bgp_only']
    if pools:
        # Route ownership follows loopback, so a disconnected peer LAN cannot
        # remove the reject. A high-byte distance of 255 lets zebra prefer BGP.
        text_routes = (
            '[Match]\nName=lo\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nKeepConfiguration=yes\n'
        )
        for family in (4, 6):
            # A contained pool needs no second reject hijacking a covering BGP path.
            selected = sorted(
                (p for p in pools if p.version == family),
                key=lambda p: (p.network_address, p.prefixlen),
            )
            cover = None
            for prefix in selected:
                if cover is None or not prefix.subnet_of(cover):
                    text_routes += (
                        f'\n[Route]\nDestination={prefix}\nType=unreachable\nMetric={255 << 24}\n'
                    )
                    cover = prefix
        files['etc/systemd/network/10-bgp-fallback.network'] = text_routes
    if bindings and 'credentials' not in value:
        files['usr/share/lanrith/routing.json'] = canonical(
            {'schema': 1, 'template': text, 'credentials': bindings}
        ).decode()
    files['etc/systemd/system/frr.service.d/60-lanrith-routing.conf'] = unit + '\n' + service
    return files
