"""Owner-installed fallback and final Ethernet checks for the Rust policy agent."""

import re

from lanrith.compiler.firewall import additive_transfer as transfer
from lanrith.contracts.release.release import require

BANKS = ('a', 'b')
# A packet can miss A, cross the atomic switch from B to A, then miss B.
# Recheck only if neither gate matched. A successful gate uses goto, so
# a policy denial or failed identity check can never try a second bank.
GATE_ORDER = BANKS + BANKS
IPV4 = 4
FAMILIES = (IPV4, 6)
FLOW_LIMIT = 32768
DYNAMIC_CONNECTIONS = 8192
ELEMENT_LIMIT = 16384
DYNAMIC = '0xa0000000'
DELIVERY = '0xb0000000'
MASK = '0xf0000000'


def enabled(value: dict) -> bool:
    """Keep shadow forwarding identical to the ordinary owner program."""
    return value.get('identity', {}).get('additive', {}).get('mode') == 'enforce'


def _object(
    name: str, key: str, *, interval: bool = False, single: bool = False, mapping: bool = False
) -> str:
    kind = 'map' if mapping else 'set'
    result = ' : mark' if mapping else ''
    size = 1 if single else ELEMENT_LIMIT
    flags = 'interval, timeout' if interval else 'timeout'
    return f' {kind} {name} {{ type {key}{result}; flags {flags}; size {size}; }}'


def _objects(prefix: str, family: int) -> list[str]:
    address = f'ipv{family}_addr'
    path = f'iface_index . iface_index . {address} . {address} . inet_proto . inet_service'
    exact = f'iface_index . iface_index . {address} . mark . inet_proto . inet_service'
    return [
        _object(
            f'{prefix}_subnet{family}', f'iface_index . {address}', interval=True, mapping=True
        ),
        *(
            _object(f'{prefix}_{verb}_{side}{family}', key, mapping=True)
            for side in ('from', 'to')
            for verb, key in (('open', exact), ('match', f'mark . {exact}'))
        ),
        _object(f'{prefix}_start{family}', path, interval=True, mapping=True),
        _object(f'{prefix}_check{family}', f'mark . {path}', interval=True, mapping=True),
        _object(f'{prefix}_in{family}', f'mark . iface_index . {address} . ether_addr'),
        _object(f'{prefix}_to{family}', f'mark . iface_index . {address}'),
    ]


def _flow(family: int) -> str:
    packet = 'ip' if family == IPV4 else 'ip6'
    return (
        f'ct id . ct mark . ct original {packet} saddr . ct reply {packet} saddr . '
        'ct protocol . ct original proto-src . ct reply proto-src . ct original proto-dst'
    )


def _tuple(family: int, direction: str, service: str) -> str:
    packet = 'ip' if family == IPV4 else 'ip6'
    interfaces = 'iif . oif' if direction == 'original' else 'oif . iif'
    return (
        f'{interfaces} . ct original {packet} saddr . ct reply {packet} saddr . '
        f'ct protocol . ct {service}'
    )


def _protocols(family: int) -> list[tuple[str, str]]:
    echo = 'icmp' if family == IPV4 else 'ipv6-icmp'
    return [
        (f'ct protocol {echo}', 'original proto-dst'),
        (f'ct protocol != {echo}', 'reply proto-src'),
    ]


def _exact(
    prefix: str, family: int, *, reverse: bool = False, direction: str | None = None
) -> list[str]:
    """Classify a whole routed peer prefix, then require an exact permission."""
    packet = 'ip' if family == IPV4 else 'ip6'
    source, target = ('reply', 'original') if reverse else ('original', 'reply')
    ingress, egress = ('iif', 'oif')
    prefix_key = ''
    comparison = 'ct protocol udp' if reverse else 'ct protocol @r3_exact_transport'
    verdict = ''
    verb = 'open'
    if direction:
        if (direction == 'reply') != reverse:
            ingress, egress = egress, ingress
        token = DELIVERY if reverse else DYNAMIC
        comparison = f'ct direction {direction} ct mark & {MASK} == {token} {comparison}'
        prefix_key = '(ct mark & 0xefffffff) . ' if reverse else 'ct mark . '
        verdict = f' goto {prefix}_bound{family}'
        verb = 'match'

    # Classifier IDs have a zero high nibble. A failed lookup leaves the
    # previous register value in place. Clear that ID on every miss before
    # trying the other direction or returning to independent owner policy.
    classified = f'meta mark != 0 meta mark & {MASK} == 0'
    result = []
    for side, device, link, peer in (
        ('from', source, egress, target),
        ('to', target, ingress, source),
    ):
        key = (
            f'{prefix_key}{ingress} . {egress} . ct {device} {packet} saddr . '
            f'meta mark . ct protocol . ct {target} proto-src'
        )
        result.extend(
            [
                (
                    f'  meta mark 0 {comparison} meta mark set {link} . ct {peer} {packet} saddr '
                    f'map @{prefix}_subnet{family}'
                ),
                f'  {classified} meta mark set {key} map @{prefix}_{verb}_{side}{family}{verdict}',
                f'  {classified} meta mark set 0',
            ]
        )
    return result


def _initiate(prefix: str, family: int) -> list[str]:
    flow = _flow(family)
    result = [
        f' chain {prefix}_new{family} {{',
        '  ct protocol tcp tcp flags & (syn | ack | fin | rst) != syn return',
        '  ct protocol icmp icmp type { echo-reply, destination-unreachable, '
        'source-quench, redirect, time-exceeded, parameter-problem } return'
        if family == IPV4
        else '  ct protocol ipv6-icmp icmpv6 type { 0-4, 129, 133-137 } return',
    ]
    for predicate, service in _protocols(family):
        key = _tuple(family, 'original', service)
        result.append(f'  {predicate} meta mark set {key} map @{prefix}_start{family}')
    result += [
        *_exact(prefix, family),
        f'  meta mark & {MASK} != {DYNAMIC} return',
        '  ct mark set meta mark meta mark set 0',
        f'  ct protocol tcp add @r3_flow{family} {{ {flow} timeout 1h }}',
        f'  ct protocol != tcp add @r3_flow{family} {{ {flow} timeout 30s }}',
        ' }',
    ]
    return result


def _independent_packets(prefix: str, family: int) -> list[str]:
    """Require separate initiation rights for uncorrelated portless traffic."""
    packet = 'ip' if family == IPV4 else 'ip6'
    keys = {
        'original': _tuple(family, 'original', 'reply proto-src'),
        'reply': (
            f'iif . oif . ct reply {packet} saddr . ct original {packet} saddr . '
            'ct protocol . ct original proto-src'
        ),
    }
    result = [f' chain {prefix}_packet{family} {{', '  ct state related return']
    for direction, key in keys.items():
        result.extend(
            [
                f'  ct direction {direction} meta mark set {key} map @{prefix}_start{family}',
                (
                    f'  ct direction {direction} meta mark & {MASK} == {DYNAMIC} '
                    f'meta mark set meta mark . {key} map @{prefix}_check{family} '
                    f'goto {prefix}_bound{family}'
                ),
            ]
        )
    return [*result, ' }']


def _check(prefix: str, family: int, mappings: list) -> list[str]:
    flow = _flow(family)
    name = f'{prefix}_check{family}'
    packet = 'ip' if family == IPV4 else 'ip6'
    result = [
        *_independent_packets(prefix, family),
        f' chain {prefix}_path{family} {{',
        f'  ct mark != 0 ct mark & 0xe0000000 != {DYNAMIC} return',
        (f'  ct protocol != {{ tcp, udp, sctp, icmp, ipv6-icmp }} goto {prefix}_packet{family}'),
        f'  ct mark & 0xe0000000 == {DYNAMIC} {flow} @r3_flow{family} jump {prefix}_match{family}',
        '  ct state related return',
        '  meta mark != 0 return',
        f'  ct direction original ct state new jump {prefix}_new{family}',
        (
            f'  ct direction original ct state established ct protocol udp ct mark != 0 '
            f'jump {prefix}_new{family}'
        ),
        f'  ct direction reply ct protocol udp ct mark != 0 jump {prefix}_reverse{family}',
        f'  ct mark & 0xe0000000 == {DYNAMIC} {flow} @r3_flow{family} goto {prefix}_match{family}',
        ' }',
        f' chain {prefix}_reverse{family} {{',
        (
            f'  meta mark set iif . oif . ct reply {packet} saddr . ct original {packet} saddr . '
            f'ct protocol . ct original proto-src map @{prefix}_start{family}'
        ),
        *_exact(prefix, family, reverse=True),
        f'  meta mark & {MASK} != {DYNAMIC} return',
        '  ct mark set meta mark | 0x10000000 meta mark set 0',
        f'  add @r3_flow{family} {{ {flow} timeout 30s }}',
        ' }',
        f' chain {prefix}_match{family} {{',
    ]
    for direction in ('original', 'reply'):
        for predicate, service in _protocols(family):
            key = _tuple(family, direction, service)
            result.append(
                f'  ct direction {direction} ct mark & {MASK} == {DYNAMIC} {predicate} '
                f'meta mark set ct mark . {key} '
                f'map @{name} goto {prefix}_bound{family}'
            )
        interfaces = 'iif . oif' if direction == 'reply' else 'oif . iif'
        result.append(
            f'  ct direction {direction} ct mark & {MASK} == {DELIVERY} ct protocol udp '
            f'meta mark set (ct mark & 0xefffffff) . {interfaces} . ct reply {packet} saddr . '
            f'ct original {packet} saddr . ct protocol . ct original proto-src map @{name} '
            f'goto {prefix}_bound{family}'
        )
        result.extend(_exact(prefix, family, direction=direction))
        result.extend(_exact(prefix, family, reverse=True, direction=direction))
    result += [
        ' }',
        f' chain {prefix}_bound{family} {{',
        *(transfer.dispatch(prefix, family, mappings) if mappings else []),
        (
            f'  meta mark . iif . {packet} saddr . ether saddr @{prefix}_in{family} '
            f'goto {prefix}_pass{family}'
        ),
        (
            f'  meta mark . oif . {packet} daddr @{prefix}_to{family} '
            f'meta mark set meta mark | 0x10000000 goto {prefix}_pass{family}'
        ),
        ' }',
        f' chain {prefix}_pass{family} {{',
        f'  ct protocol tcp ct state != related update @r3_flow{family} {{ {flow} timeout 1h }}',
        f'  ct protocol udp ct state != related update @r3_flow{family} {{ {flow} timeout 30s }}',
        '  accept',
        ' }',
    ]
    return result


def _inet(mappings: list) -> list[str]:
    # Reuse one sealed constant across both banks, families and directions.
    # Anonymous copies would each require a separate dump at every check.
    result = [
        'table inet lanrith {',
        ' set r3_exact_transport { type inet_proto; flags constant; elements = { tcp, udp }; }',
    ]
    if mappings:
        result.extend(transfer.declarations())
        result.extend(transfer.independent(mappings))
    result.extend(
        f' set r3_flow{family} {{ typeof {_flow(family)}; flags dynamic, timeout; '
        f'size {FLOW_LIMIT}; timeout 30s; }}'
        for family in FAMILIES
    )
    for bank in BANKS:
        prefix = f'r3_{bank}'
        result.append(_object(f'{prefix}_gate', 'mark', single=True))
        result.append(_object(f'{prefix}_window', 'mark', single=True))
        result.append(_object(f'{prefix}_version', ' . '.join(['mark'] * 6), single=True))
        for family in FAMILIES:
            result.append(_object(f'{prefix}_relay{family}', 'mark . iface_index'))
            result.extend(_objects(prefix, family))
            result.extend(_initiate(prefix, family))
            if mappings:
                result.extend(transfer.rules(prefix, family))
            result.extend(_check(prefix, family, mappings))

    result += [
        ' chain r3_fallback {',
        '  meta mark != 0 return',
        '  ct zone != 0 return',
        '  ct state invalid,untracked return',
        '  ct state related meta l4proto != { icmp, ipv6-icmp } return',
        # One connection budget spans families, interfaces and bank switches.
        # Independent decisions finish before fallback. A full budget refuses
        # only new attempts and never removes an existing connection.
        f'  ct state new ct mark 0 ct count over {DYNAMIC_CONNECTIONS} return',
    ]
    for bank in GATE_ORDER:
        for family in FAMILIES:
            result.append(
                f'  meta nfproto ipv{family} numgen inc mod 1 @r3_{bank}_gate '
                f'numgen inc mod 1 @r3_{bank}_window goto r3_{bank}_path{family}'
            )
    return [*result, ' }', '}']


def _egress_bank(prefix: str) -> list[str]:
    result = [
        _object(f'{prefix}_gate', 'mark', single=True),
        _object(f'{prefix}_window', 'mark', single=True),
        _object(f'{prefix}_live', 'mark'),
    ]
    result.extend(
        _object(f'{prefix}_out{family}', f'mark . iface_index . ipv{family}_addr . ether_addr')
        for family in FAMILIES
    )
    result += [
        f' chain {prefix}_delivery {{',
        f'  meta mark @{prefix}_live meta mark set 0 accept',
        (
            f'  ether type ip meta mark . oif . ip daddr . ether daddr @{prefix}_out4 '
            'meta mark set 0 accept'
        ),
        (
            f'  ether type ip6 meta mark . oif . ip6 daddr . ether daddr @{prefix}_out6 '
            'meta mark set 0 accept'
        ),
        '  drop',
        ' }',
    ]
    return result


def extension(interfaces: list[str], mappings: list | None = None) -> str:
    """Load both halves atomically after link creation. Empty sets are inert."""
    require(bool(interfaces) and len(interfaces) == len(set(interfaces)), 'Missing egress links.')
    result = [*_inet(mappings or []), 'table netdev lanrith_policy {']
    for bank in BANKS:
        result.extend(_egress_bank(f'r3_{bank}'))
    result += [
        ' chain r3_final {',
        *(
            f'  numgen inc mod 1 @r3_{bank}_gate numgen inc mod 1 @r3_{bank}_window '
            f'goto r3_{bank}_delivery'
            for bank in GATE_ORDER
        ),
        '  drop',
        ' }',
    ]
    for index, interface in enumerate(sorted(interfaces)):
        require(re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', interface), 'Invalid policy egress link.')
        result.extend(
            [
                (
                    f' chain r3_egress{index} {{ type filter hook egress device "{interface}" '
                    'priority 300; policy accept;'
                ),
                f'  meta mark & {MASK} {{ {DYNAMIC}, {DELIVERY} }} jump r3_final',
                ' }',
            ]
        )
    return '\n'.join([*result, '}', ''])
