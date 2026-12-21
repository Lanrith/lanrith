"""Resolve one dedicated WAN port, its optional VLAN and its IP interface."""

import ipaddress as ip
import re
from typing import NamedTuple

from lanrith.compiler import intent
from lanrith.compiler.credentials import bindings
from lanrith.compiler.network.attachments import link_mac
from lanrith.compiler.validation import fields
from lanrith.contracts.release.release import require

MAX_VLAN_ID = 4094
MIN_IPV4_MTU = 576
MIN_IPV6_MTU = 1280
ETHERNET_MTU = 1500
PPPOE_OVERHEAD = 8
PPP_NAME = 'ppp-wan'
MAX_SHAPING_MBPS = 100_000
IPV4_HOST_PREFIX = 32
MAX_INTERFACE_ADDRESSES = 8
MAX_UPLINK_GATEWAYS = 2


class Links(NamedTuple):
    """Linux names and negotiated packet size limits at each WAN layer."""

    physical: str
    bearer: str
    logical: str
    mtu: int
    mru: int | None


def links(value: dict) -> Links:
    """Derive the same names for networkd, routing, filtering and readiness."""
    return resolve(value['uplink'], value['hardware']['interfaces'])


def resolve(wan: dict, interfaces: dict) -> Links:
    """Resolve links when a rule compiler has the port and WAN declarations separately."""
    port = interfaces[wan['interface']]
    physical = port['name']
    bearer = f'wan-vlan{wan["vlan"]}' if 'vlan' in wan else physical
    if 'pppoe' in wan:
        mtu = wan.get('mtu', ETHERNET_MTU - PPPOE_OVERHEAD)
        return Links(physical, bearer, PPP_NAME, mtu, wan.get('mru', mtu))

    mtu = wan.get('mtu', port.get('mtu', ETHERNET_MTU))
    return Links(physical, bearer, bearer, mtu, None)


def dhcp6(wan: dict) -> bool:
    """Request leases for an address, a delegated prefix, or both."""
    return wan.get('ipv6') == 'dhcp' or 'prefix_delegation' in wan


def accepts_ra(wan: dict) -> bool:
    """Acquire routes via RA even when DHCPv6 supplies the address."""
    return wan.get('ipv6', 'ra') in ('ra', 'dhcp')


def prefix_set(lan: dict) -> str:
    """Name the timed nftables set belonging to this delegated /64."""
    return f'wan_pd_{lan["gua_subnet_id"]:x}'


def _validate_ethernet(value: dict) -> None:
    wan = value['uplink']
    if 'vlan' in wan:
        tag = wan['vlan']
        require(type(tag) is int and 1 <= tag <= MAX_VLAN_ID, 'Invalid uplink VLAN identifier.')

    if 'mac_address' in wan:
        mac = wan['mac_address']
        require(
            isinstance(mac, str)
            and re.fullmatch(r'[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}', mac)
            and int(mac[:2], 16) & 1 == 0
            and mac != '00:00:00:00:00:00'
            and mac.lower() not in (link_mac('lr-services'), link_mac('lr-host'))
            and all(
                key == wan['interface'] or port['match'].get('mac') != mac.lower()
                for key, port in value['hardware']['interfaces'].items()
            ),
            'WAN MAC must be a nonzero unicast address distinct from other ports.',
        )
        wan['mac_address'] = mac.lower()


def _validate_link(value: dict, names: set[str]) -> None:
    wan = value['uplink']
    link = links(value)
    capacity = value['hardware']['interfaces'][wan['interface']].get('mtu', ETHERNET_MTU)
    minimum = MIN_IPV4_MTU if wan.get('ipv6') == 'disabled' else MIN_IPV6_MTU
    require(
        type(link.mtu) is int and minimum <= link.mtu <= capacity,
        'WAN MTU exceeds the port capacity or is too small for the enabled protocols.',
    )
    if 'vlan' in wan:
        require(link.bearer not in names, 'WAN VLAN name conflicts with an existing interface.')
        names.add(link.bearer)
    if 'pppoe' not in wan:
        require('mru' not in wan, 'MRU requires PPPoE.')
        return

    require(link.logical not in names, 'PPP name conflicts with an existing interface.')
    names.add(link.logical)
    require(
        type(link.mru) is int
        and minimum <= link.mru
        and max(link.mtu, link.mru) <= min(ETHERNET_MTU, capacity - PPPOE_OVERHEAD),
        'PPP MTU and MRU require eight bytes of port headroom and cannot exceed 1500.',
    )
    ppp = wan['pppoe']
    references = {'username_credential', 'password_credential'}
    fields(ppp, references, references)
    for reference in ppp.values():
        bindings.validate_reference(reference)
    sources = value.get('credentials', {})
    require(
        set(ppp.values()) <= set(sources)
        and sources[ppp['username_credential']] != sources[ppp['password_credential']],
        'PPPoE needs distinct username and password image credential references.',
    )
    require(
        wan['ipv4'] != 'disabled' or wan.get('ipv6') != 'disabled',
        'PPPoE requires at least one enabled IP family.',
    )


def _validate_family(wan: dict, family: int, addresses: list, gateways: list) -> None:
    mode = wan.get(f'ipv{family}', 'dhcp' if family == intent.IPV4 else 'ra')
    require(
        (mode == 'static') == bool(addresses)
        and (not gateways or mode == 'static')
        and len(gateways) <= 1,
        'Static uplink addresses and gateways must match their address modes.',
    )
    for address in addresses:
        intent.address(str(address.ip), family)
    if 'pppoe' in wan and family == intent.IPV4 and mode == 'static':
        require(
            len(addresses) == 1 and addresses[0].network.prefixlen == IPV4_HOST_PREFIX,
            'Fixed PPP IPv4 requires a single host address (/32).',
        )
    else:
        require(
            all(g.is_link_local or any(g in a.network for a in addresses) for g in gateways),
            'Uplink gateway is not directly reachable.',
        )


def validate(value: dict, names: set[str]) -> list[ip.IPv4Interface | ip.IPv6Interface]:
    """Validate the WAN and reserve generated interface names before processing LANs."""
    wan = value['uplink']
    fields(
        wan,
        {
            'interface',
            'ipv4',
            'ipv6',
            'addresses',
            'gateways',
            'upload_shaping',
            'masquerade',
            'downstream_prefix',
            'delivery',
            'private_services',
            'required_for_online',
            'prefix_delegation',
            'dhcpv6_duid',
            'vlan',
            'mac_address',
            'mtu',
            'mru',
            'pppoe',
        },
        {'interface'},
    )
    intent.boolean(wan['masquerade'])
    _validate_ethernet(value)
    _validate_link(value, names)

    dynamic = 'ipcp' if 'pppoe' in wan else 'dhcp'
    require(
        wan.get('ipv4', dynamic) in (dynamic, 'static', 'disabled')
        and wan.get('ipv6', 'ra') in ('ra', 'dhcp', 'static', 'disabled'),
        'Unsupported uplink address mode.',
    )
    if 'dhcpv6_duid' in wan:
        require(
            dhcp6(wan) and wan['dhcpv6_duid'] in ('uuid', 'vendor'),
            'dhcpv6_duid requires a DHCPv6 address or prefix request and must be uuid or vendor.',
        )

    addresses = [
        ip.ip_interface(a)
        for a in intent.sequence(wan.get('addresses', []), MAX_INTERFACE_ADDRESSES)
    ]
    gateways = [
        intent.address(g) for g in intent.sequence(wan.get('gateways', []), MAX_UPLINK_GATEWAYS)
    ]
    for family in (4, 6):
        _validate_family(
            wan,
            family,
            [a for a in addresses if a.version == family],
            [g for g in gateways if g.version == family],
        )

    if 'upload_shaping' in wan:
        fields(wan['upload_shaping'], {'mbps'}, {'mbps'})
        rate = wan['upload_shaping']['mbps']
        require(type(rate) is int and 1 <= rate <= MAX_SHAPING_MBPS, 'Invalid upload shaping rate.')

    return addresses
