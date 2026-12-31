"""Mapped IPv4-to-IPv6 forwarding with ordered intent and short-lived tuple guards.

The TUN is a second packet ingress, not an authorization boundary. Each output
tuple needs a recent admitted input tuple, including the embedded client address.
Native source validation and router/service isolation still run first.
"""

import copy
import ipaddress as ip

from lanrith.compiler import intent
from lanrith.compiler.firewall import access
from lanrith.compiler.network import selectors
from lanrith.compiler.network import uplink as wan_config
from lanrith.compiler.routing import routing
from lanrith.compiler.translation import translation
from lanrith.contracts.release.release import canonical, require

MAX_GENERATED_RULES = 16_384


def component(value: dict) -> dict | None:
    """Return the NAT46 manifest when translation is enabled."""
    return intent.translations(value).get('nat46')


def attachment(value: dict, address: str) -> str:
    """Resolve the declared longest-prefix attachment, rejecting equal ambiguity."""
    address = ip.ip_address(address)
    candidates = []
    for key, network in value['networks'].items():
        prefixes = [str(ip.ip_interface(a).network) for a in network['addresses']]
        prefixes += network.get('additional_subnets', []) + routing.routed_sources(value, key)
        prefixes += [
            str(p)
            for route in value.get('routing', {}).get('static_routes', [])
            if route['network'] == key
            for p in selectors.prefixes(value, route['to'])
        ]
        for prefix in prefixes:
            parsed = ip.ip_network(prefix)
            if address in parsed:
                candidates.append((parsed.prefixlen, network['name']))
    if not candidates:
        return wan_config.links(value).logical
    length = max(length for length, _ in candidates)
    matches = {name for size, name in candidates if size == length}
    require(len(matches) == 1, 'Ambiguous NAT46 destination attachment.')
    return matches.pop()


def destinations(value: dict, rule: dict, entry: dict) -> bool:
    """Test both the alias and the mapped destination without widening a qualifier."""
    target, alias = ip.ip_address(entry['ipv6']), ip.ip_address(entry['ipv4'])
    logical = attachment(value, entry['ipv6'])
    for selected in intent.expand(value, rule['to']):
        item = access.selector(
            selected,
            value['networks'],
            value['hardware']['interfaces'],
            value['uplink'],
            source=False,
        )
        interface, addresses = item['interface'], item['addresses']
        # An attachment and its address are one alternative. Mixing the native
        # address with the translator's interface would widen a partial rule.
        if interface in (None, 'nat46') and (
            addresses is None or any(alias in p for p in addresses)
        ):
            return True
        if interface in (None, logical) and (
            addresses is None or any(target in p for p in addresses)
        ):
            return True
    return False


def original_rules(value: dict, entry: dict) -> list:
    """Project one mapped destination while preserving source, transport and order."""
    result = []
    for rule in value.get('access', {}).get('rules', []):
        if rule.get('family') == 'ipv6' or not destinations(value, rule, entry):
            continue
        sources = []
        for selector in intent.expand(value, rule['from']):
            source = copy.deepcopy(selector)
            if 'addresses' in source:
                source['addresses'] = [
                    a for a in source['addresses'] if isinstance(ip.ip_network(a), ip.IPv4Network)
                ]
                if not source['addresses']:
                    continue
            sources.append(source)
        if not sources:
            continue
        protocols = rule.get('protocol', 'any')
        for protocol in protocols if isinstance(protocols, list) else [protocols]:
            if protocol not in ('any', 'tcp', 'udp', 'icmp'):
                continue
            selected = {
                **rule,
                'from': sources,
                'to': {'interface': 'nat46', 'addresses': entry['ipv4']},
                'protocol': protocol,
                'family': 'ipv4',
            }
            # Names are metadata, including when a protocol list expands.
            selected.pop('name', None)
            result.extend(
                access.render(
                    {'rules': [selected]},
                    value['networks'],
                    value['hardware']['interfaces'],
                    value['uplink'],
                )
            )
    return result


def supports(value: dict, rule: dict) -> bool:
    """Check whether a declared mapping can satisfy the selected access rule."""
    settings = component(value)
    selected = {**value, 'access': {'rules': [rule]}}
    return settings is not None and any(
        original_rules(selected, entry) for entry in settings['mappings'].values()
    )


def source_guard(value: dict) -> list:
    """Generate rules that reject translated sources on unexpected interfaces."""
    settings = component(value)
    if not settings:
        return []
    return [
        f'  iifname != "nat46" ip saddr {settings["pool"]} drop',
        f'  iifname != "nat46" ip6 saddr {settings["prefix"]} drop',
        f'  iifname "nat46" ip saddr != {settings["pool"]} drop',
        f'  iifname "nat46" ip6 saddr != {{ {settings["prefix"]}, {settings["ipv6"]} }} drop',
    ]


def forward(value: dict) -> list:
    """Dispatch forwarded traffic to the NAT46 input and output chains."""
    if not component(value):
        return []
    return ['  iifname "nat46" jump nat46_output', '  oifname "nat46" jump nat46_input']


def key(family: int, direction: str, protocol: str, *, error: bool = False) -> str:
    """Build the nftables address and transport tuple for a translated flow."""
    # Raw IPv4 bytes use the same nft integer type as the embedded IPv4 bytes.
    offset = {(4, 'from'): 96, (4, 'to'): 128, (6, 'from'): 160, (6, 'to'): 288}[family, direction]
    address = f'@nh,{offset},32'
    if error and protocol == 'icmp':
        transport = '@th,' + ('256' if family == intent.IPV4 else '416') + ',32'
    elif error:
        transport = 'ct original proto-src . ct original proto-dst'
    elif protocol == 'icmp':
        transport = '@th,32,32'  # Echo identifier and sequence survive SIIT.
    elif direction == 'from':
        transport = f'{protocol} sport . {protocol} dport'
    else:
        transport = f'{protocol} dport . {protocol} sport'
    return address + ' . ' + transport


def _proof_sets(base: str) -> list[str]:
    result = []
    # Both directions need a new proof after a reload; no persistent set or
    # old conntrack entry can create one. A bounded timeout tolerates batches
    # and reordering without retaining an authorization lease.
    for protocol in ('tcp', 'udp', 'icmp'):
        result.extend(
            f' set {base}_{protocol}_{direction}_error '
            f'{{ typeof @nh,96,32 . @nh,96,32 . @th,0,32; '
            'flags dynamic,timeout; timeout 2s; size 1024; }'
            for direction in ('initial', 'local_reply')
        )
        for direction in ('forward', 'reply'):
            name = f'{base}_{protocol}_{direction}'
            result.append(
                f' set {name} {{ typeof {key(4, "from", protocol)}; '
                'flags dynamic,timeout; timeout 2s; size 1024; }'
            )
        result.extend(
            f' set {base}_{protocol}_{direction}_error {{ '
            f'typeof {key(4, "from", protocol, error=True)}; '
            'flags dynamic,timeout; timeout 2s; size 1024; }'
            for direction in ('forward', 'reply')
        )
    return result


def _admission_chains(value: dict, entry: dict, base: str) -> list[str]:
    alias = entry['ipv4']
    result = []
    result += [f' chain {base}_policy {{']
    for line in original_rules(value, entry):
        result.append(
            line.removesuffix('accept') + f'jump {base}_admit' if line.endswith('accept') else line
        )
    result += ['  drop', ' }', f' chain {base}_admit {{']
    for protocol in ('tcp', 'udp', 'icmp'):
        match = 'icmp type echo-request' if protocol == 'icmp' else f'meta l4proto {protocol}'
        result.append(
            f'  {match} update @{base}_{protocol}_forward '
            f'{{ {key(4, "from", protocol)} }} update @{base}_{protocol}_initial_error '
            f'{{ @nh,96,32 . @nh,96,32 . @th,{32 if protocol == "icmp" else 0},32 }} accept'
        )
    for protocol in ('tcp', 'udp', 'icmp'):
        result.append(
            '  icmp type { destination-unreachable, time-exceeded, parameter-problem } '
            f'ct state related ct direction original ct original ip daddr {alias} '
            f'ct protocol {protocol} '
            + ('@th,64,8 0x45 ' if protocol == 'icmp' else '')
            + f'update @{base}_{protocol}_forward_error '
            f'{{ {key(4, "from", protocol, error=True)} }} accept'
        )
    result += ['  drop', ' }']
    return result


def _forwarding_chains(base: str) -> list[str]:
    result = []
    for stage, family, direction, proof, update in (
        ('forward', 6, 'from', 'forward', False),
        ('reply', 6, 'to', 'reply', True),
        ('return', 4, 'to', 'reply', False),
    ):
        result.append(f' chain {base}_{stage} {{')
        for protocol in ('tcp', 'udp', 'icmp'):
            match = (
                f'icmp{"v6" if family == intent.IPV6 else ""} type '
                f'echo-{"request" if stage == "forward" else "reply"}'
                if protocol == 'icmp'
                else f'meta l4proto {protocol}'
            )
            expression = key(family, direction, protocol)
            operation = (
                f'update @{base}_{protocol}_{proof} {{ {expression} }}'
                if update
                else f'{expression} @{base}_{protocol}_{proof}'
            )
            result.append(f'  {match} {operation} accept')
        result += ['  drop', ' }']
    return result


def chains(value: dict) -> list[str]:
    """Generate the NAT46 chains that authorize original and return traffic."""
    settings = component(value)
    if not settings:
        return []
    result, incoming, outgoing = [], [], []
    for index, entry in enumerate(settings['mappings'].values()):
        base = f'n46_{index}'
        alias, target = entry['ipv4'], entry['ipv6']
        destination = attachment(value, target)
        result.extend(_proof_sets(base))
        incoming += [
            f'  meta nfproto ipv4 ip daddr {alias} jump {base}_policy',
            (
                f'  iifname "{destination}" meta nfproto ipv6 ip6 saddr {target} '
                f'ip6 daddr {settings["prefix"]} ct state '
                f'established ct direction reply jump {base}_reply'
            ),
        ]
        outgoing += [
            (
                f'  oifname "{destination}" meta nfproto ipv6 ip6 saddr {settings["prefix"]} '
                f'ip6 daddr {target} jump {base}_forward'
            ),
            (
                f'  meta nfproto ipv4 ip saddr {alias} ct state '
                f'established ct direction reply jump {base}_return'
            ),
        ]
        result.extend(_admission_chains(value, entry, base))
        result.extend(_forwarding_chains(base))
        # Correlated error packets carry a different outer source. Conntrack must
        # identify the original TCP/UDP flow to this mapping; the tuple is then
        # carried across the translation as a separate short-lived proof.
        for protocol in ('tcp', 'udp', 'icmp'):
            for family, direction, hook, identity, stage, update in (
                (
                    6,
                    'from',
                    outgoing,
                    f'oifname "{destination}" ip6 daddr {target}',
                    'forward',
                    False,
                ),
                (
                    6,
                    'to',
                    incoming,
                    f'iifname "{destination}" ip6 daddr {settings["prefix"]}',
                    'reply',
                    True,
                ),
                (4, 'to', outgoing, f'ip saddr {{ {alias}, {settings["ipv4"]} }}', 'reply', False),
            ):
                spelling = 'ip' if family == intent.IPV4 else 'ip6'
                errors = (
                    'destination-unreachable, time-exceeded, parameter-problem'
                    if family == intent.IPV4
                    else 'destination-unreachable, packet-too-big, time-exceeded, parameter-problem'
                )
                transport = (
                    'ipv6-icmp' if protocol == 'icmp' and family == intent.IPV6 else protocol
                )
                match = (
                    f'  meta nfproto ipv{family} {identity} '
                    f'icmp{"v6" if family == intent.IPV6 else ""} '
                    f'type {{ {errors} }} ct state related '
                    f'ct direction {"original" if stage == "forward" else "reply"} '
                    f'ct original {spelling} daddr {alias if family == intent.IPV4 else target} '
                    f'ct protocol {transport}'
                )
                if protocol == 'icmp':
                    match += (
                        ' @th,64,8 0x45' if family == intent.IPV4 else ' @th,64,4 6 @th,112,8 58'
                    )
                expression = key(family, direction, protocol, error=True)
                operation = (
                    f'update @{base}_{protocol}_{stage}_error {{ {expression} }}'
                    if update
                    else f'{expression} @{base}_{protocol}_{stage}_error'
                )
                # Error handling must precede the normal chains' terminal drops.
                hook.insert(0, match + ' ' + operation + ' accept')
            # TAYGA can itself reject an admitted packet, without a remote error
            # leg. Its control address still needs the recent original proof.
            match = (
                f'  ip saddr {settings["ipv4"]} icmp type {{ '
                f'destination-unreachable, time-exceeded, parameter-problem }} '
                'ct state related ct direction reply ct '
                f'original ip daddr {alias} ct protocol {protocol}'
            )
            if protocol == 'icmp':
                match += ' @th,64,8 0x45'
            outgoing.insert(
                0,
                match + f' {key(4, "to", protocol, error=True)} @{base}_{protocol}_forward accept',
            )
            # Errors emitted before an IPv6 forward reaches conntrack confirm
            # use the quoted tuple proof installed at the IPv4 admission point.
            quoted = 256 if protocol == 'icmp' else 224
            outgoing.insert(
                0,
                f'  ip saddr {{ {alias}, {settings["ipv4"]} }} icmp type '
                '{ destination-unreachable, time-exceeded, parameter-problem } '
                'ct state related ct direction reply ct original '
                f'ip daddr {alias} ct protocol {protocol} '
                f'@th,64,8 0x45 @nh,128,32 . @th,160,32 . @th,{quoted},32 '
                f'@{base}_{protocol}_local_reply_error accept',
            )
    result += [
        ' chain nat46_input {',
        *incoming,
        '  drop',
        ' }',
        ' chain nat46_output {',
        *outgoing,
        '  drop',
        ' }',
    ]
    require(
        len(result) <= MAX_GENERATED_RULES, 'NAT46 enforcement exceeds its generated rule bound.'
    )
    return result


def local_errors(value: dict) -> list:
    """Router-generated errors need the same original and return proofs."""
    settings = component(value)
    if not settings:
        return []
    result = []
    for index, entry in enumerate(settings['mappings'].values()):
        for protocol in ('tcp', 'udp', 'icmp'):
            # The kernel may reject an oversize packet before confirming its new
            # IPv6 conntrack entry. Bound these local errors to a literal mapped
            # destination, the embedded client and a just-admitted quoted tuple.
            number = {'tcp': 6, 'udp': 17, 'icmp': 58}[protocol]
            quoted = 416 if protocol == 'icmp' else 384
            expression = f'@nh,288,32 . @th,224,32 . @th,{quoted},32'
            result.append(
                f'  oifname "nat46" ip6 daddr {settings["prefix"]} '
                'icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, '
                'parameter-problem } '
                f'@th,64,4 6 @th,112,8 {number} '
                f'@th,128,96 0x{int(ip.ip_network(settings["prefix"]).network_address) >> 32:x} '
                f'@th,256,128 0x{int(ip.ip_address(entry["ipv6"])):x} '
                f'{expression} @n46_{index}_{protocol}_initial_error '
                f'update @n46_{index}_{protocol}_local_reply_error {{ {expression} }} accept'
            )
            match = (
                f'  oifname "nat46" ip6 daddr {settings["prefix"]} '
                'icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, '
                'parameter-problem } '
                f'ct state related ct direction reply ct original ip6 daddr {entry["ipv6"]} '
                f'ct protocol {"ipv6-icmp" if protocol == "icmp" else protocol}'
            )
            if protocol == 'icmp':
                match += ' @th,64,4 6 @th,112,8 58'
            expression = key(6, 'to', protocol, error=True)
            result.append(
                match + f' {expression} @n46_{index}_{protocol}_forward '
                f'update @n46_{index}_{protocol}_reply_error {{ {expression} }} accept'
            )
    return [*result, '  oifname "nat46" drop']


def render(value: dict) -> dict:
    """Generate the TAYGA configuration and the NAT46 runtime manifest."""
    if not component(value):
        return {}
    manifests = translation.manifests(value, access_backend='legacy')
    manifest = next(c for c in manifests if c['component'] == 'nat46')
    policy_dependency = (
        ' lanrith-policy-guards.service'
        if value.get('identity', {}).get('policy', {}).get('enabled', False)
        else ''
    )
    return {
        'etc/tayga-nat46.conf': manifest['text'],
        'usr/share/lanrith/nat46.json': canonical(manifest).decode(),
        'usr/lib/sysusers.d/80-lanrith-nat46.conf': 'u lanrith-nat46 - "Mapped translation" /\n',
        'usr/lib/systemd/system/lanrith-nat46-network.service': translation.network_unit('nat46'),
        'usr/lib/systemd/system/'
        'lanrith-nat46.service': '[Unit]\nDescription=Mapped IPv4 to IPv6 translation\n'
        f'Requires=lanrith-nat46-network.service nftables.service{policy_dependency}\n'
        f'After=lanrith-nat46-network.service nftables.service{policy_dependency}\n'
        'BindsTo=lanrith-nat46-network.service nftables.service\n'
        '[Service]\nUser=lanrith-nat46\nGroup=lanrith-nat46\n'
        'ExecStart=/usr/sbin/tayga --nodetach --config /etc/tayga-nat46.conf\n'
        'Restart=on-failure\nRestartSec=2s\nNoNewPrivileges=yes\n'
        'MemoryMax=128M\nMemorySwapMax=0\nTasksMax=16\nLimitNOFILE=256\n'
        'CapabilityBoundingSet=\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n'
        'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n'
        'DevicePolicy=closed\nDeviceAllow=/dev/net/tun rw\n'
        '[Install]\nWantedBy=multi-user.target\n',
    }
