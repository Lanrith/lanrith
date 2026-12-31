"""Match a TAYGA packet at both TUN boundaries without inheriting a conntrack ID."""

import ipaddress
import re
from itertools import product

from lanrith.contracts.release.release import require

IPV4 = 4
IPV6 = 6
FAMILIES = (IPV4, IPV6)
FLOW_LIMIT = 32768
EMBEDDED_PREFIX = 96
TRANSPORTS = {
    'tcp': '@th,0,32 . @th,32,32',
    'udp': '@th,0,32 . @th,32,16',
    'echo': '@th,32,32',
}


def _packet(family: int, transport: str) -> str:
    if transport != 'echo':
        return f'meta l4proto {transport}'
    if family == IPV4:
        return 'icmp type { echo-request, echo-reply } icmp code 0'
    return 'icmpv6 type { echo-request, echo-reply } icmpv6 code 0'


def _key(family: int, transport: str, *, send: bool, selector: str = 'meta mark') -> str:
    # The variable address is a /96-encoded IPv4 address on the v6 leg.
    # The other endpoint is fixed by the mapping and the authorization selector.
    offsets = {IPV4: (128, 96), IPV6: (160, 288)}
    offset = offsets[family][int(send)]
    link = 'oif' if send else 'iif'
    return f'{selector} . {link} . @nh,{offset},32 . {TRANSPORTS[transport]}'


def declarations() -> list:
    """Reserve separate space for independent access and the two proof directions."""
    result = []
    for family, transport, mode in product(FAMILIES, TRANSPORTS, ('verified', 'defer', 'static')):
        key = _key(family, transport, send=True)
        if mode == 'static':
            key = _key(family, transport, send=True, selector='numgen inc mod 1')
        result.append(
            f' set r3_{mode}{family}_{transport} {{ typeof {key}; '
            f'flags dynamic, timeout; size {FLOW_LIMIT}; timeout 1s; }}'
        )
    return result


def _interface(mapping: dict) -> str:
    name = mapping['interface']
    require(re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', name), 'Invalid translator interface.')
    return f'"{name}"'


def _static(mapping: dict, index: int, transport: str) -> tuple:
    interface = _interface(mapping)
    v4 = ipaddress.IPv4Address(mapping['ipv4'])
    v6 = ipaddress.IPv6Address(mapping['ipv6'])
    prefix = ipaddress.IPv6Network(mapping['prefix'])
    require(prefix.prefixlen == EMBEDDED_PREFIX, 'Invalid translator prefix.')
    if mapping['kind'] == 'nat64':
        family = IPV6
        client = f'ip6 saddr {v6} ip6 daddr {prefix}'
        server = f'ip saddr {v4}'
    else:
        family = IPV4
        client = f'ip daddr {v4}'
        server = f'ip6 saddr {prefix} ip6 daddr {v6}'

    other = IPV6 if family == IPV4 else IPV4
    selector = f'numgen inc mod 1 offset {index}'
    outgoing = _key(family, transport, send=True, selector=selector)
    incoming = _key(other, transport, send=False, selector=selector)
    name = f'r3_static{family}_{transport}'
    select = f'iifname {interface} {server} ct direction original {_packet(other, transport)}'
    return (
        (
            f'  oifname {interface} {client} ct direction original {_packet(family, transport)} '
            f'update @{name} {{ {outgoing} timeout 1s }}'
        ),
        f'  {select} {incoming} @{name} return',
        f'  {select} goto tp_access',
    )


def independent(mappings: list) -> list:
    """Keep statically admitted client packets independent of both dynamic banks."""
    outgoing = []
    incoming = []
    for index, mapping in enumerate(mappings, 1):
        for transport in TRANSPORTS:
            send, receive, unmatched = _static(mapping, index, transport)
            outgoing.append(send)
            incoming.extend([receive, unmatched])

    return [
        ' chain r3_owner_tun {',
        '  type filter hook postrouting priority 290; policy accept;',
        '  ct mark != 0x4c520001 return',
        *outgoing,
        ' }',
        ' chain r3_transit {',
        '  ct mark & 0xe0000000 == 0xa0000000 goto tp_access',
        *incoming,
        ' }',
    ]


def _receive(prefix: str, family: int) -> list:
    other = IPV6 if family == IPV4 else IPV4
    packet = 'ip' if family == IPV4 else 'ip6'
    name = f'{prefix}_receive{family}'
    lines = [f' chain {name} {{']
    for transport in TRANSPORTS:
        lookup = f'{_packet(family, transport)} {_key(family, transport, send=False)}'
        lines.extend(
            [
                f'  {lookup} @r3_verified{other}_{transport} goto {prefix}_pass{family}',
                (
                    f'  {lookup} @r3_defer{other}_{transport} '
                    f'meta mark . oif . {packet} daddr @{prefix}_to{family} '
                    f'meta mark set meta mark | 0x10000000 goto {prefix}_pass{family}'
                ),
            ]
        )
    return [*lines, '  drop', ' }']


def rules(prefix: str, family: int) -> list:
    """Bind both legs to a bank-specific selector, TUN, transport and exact peer."""
    lines = _receive(prefix, family)
    for mode in ('verified', 'defer'):
        lines.append(f' chain {prefix}_{mode}{family} {{')
        for transport in TRANSPORTS:
            key = _key(family, transport, send=True)
            lines.append(
                f'  {_packet(family, transport)} update @r3_{mode}{family}_{transport} '
                f'{{ {key} timeout 1s }} goto {prefix}_pass{family}'
            )
        lines.extend(['  drop', ' }'])
    return lines


def dispatch(prefix: str, family: int, mappings: list) -> list:
    """Check Ethernet identity only on a physical leg."""
    packet = 'ip' if family == IPV4 else 'ip6'
    devices = ', '.join(sorted({_interface(row) for row in mappings}))
    tun = f'{{ {devices} }}'
    return [
        f'  iifname {tun} oifname {tun} drop',
        f'  iifname {tun} goto {prefix}_receive{family}',
        (
            f'  oifname {tun} meta mark . iif . {packet} saddr . ether saddr '
            f'@{prefix}_in{family} goto {prefix}_verified{family}'
        ),
        f'  oifname {tun} meta mark . iif @{prefix}_relay{family} goto {prefix}_defer{family}',
        f'  oifname {tun} drop',
    ]
