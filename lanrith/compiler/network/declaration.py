"""Validate external links, internal attachments and routed source prefixes."""

import ipaddress
import re

from lanrith.compiler import intent
from lanrith.compiler.dhcp.subnets import validate_dhcp
from lanrith.compiler.network import uplink as wan
from lanrith.compiler.validation import IDENTIFIER, IFNAME, fields
from lanrith.contracts.release.release import ReleaseError, require

IPInterface = ipaddress.IPv4Interface | ipaddress.IPv6Interface
MAX_VLAN_ID = 4094
MAX_INTERFACE_ADDRESSES = 8
MAX_NETWORKS = 64
SLAAC_PREFIX_LENGTH = 64
MAX_ROUTED_PREFIXES = 32


def _validate_addresses(network: dict, subnets: list[intent.IPNetwork]) -> None:
    require(
        isinstance(network['addresses'], list)
        and 1 <= len(network['addresses']) <= MAX_INTERFACE_ADDRESSES,
        'Declare bounded gateway addresses.',
    )
    parsed = [ipaddress.ip_interface(address) for address in network['addresses']]
    for address in parsed:
        require(
            not address.ip.is_multicast
            and not address.ip.is_unspecified
            and not address.ip.is_loopback
            and not address.ip.is_link_local,
            'Invalid network gateway.',
        )
        require(
            all(
                address.version != other.version or not address.network.overlaps(other)
                for other in subnets
            ),
            'Internal networks overlap.',
        )
        subnets.append(address.network)
    for option, default in (('ra', False), ('dns', False), ('forwarding', True)):
        require(
            type(network.get(option, default)) is bool,
            'Network feature flags must be booleans.',
        )
    require(
        not network.get('ra')
        or any(
            address.version == intent.IPV6 and address.network.prefixlen == SLAAC_PREFIX_LENGTH
            for address in parsed
        ),
        'SLAAC requires an IPv6 /64.',
    )
    if 'dhcp4' in network:
        validate_dhcp(network['dhcp4'], network['addresses'])


def _validate_routed(
    networks: dict, subnets: list[intent.IPNetwork], wan_addresses: list[IPInterface]
) -> None:
    routed = []
    for network in networks.values():
        entries = network.get('routed_prefixes', [])
        require(
            isinstance(entries, list) and len(entries) <= MAX_ROUTED_PREFIXES,
            'Declare bounded routed source prefixes.',
        )
        for entry in entries:
            require(isinstance(entry, str) and '%' not in entry, 'Invalid routed source prefix.')
            try:
                prefix = ipaddress.ip_network(entry, strict=True)
            except ValueError:
                msg = 'Invalid routed source prefix.'
                raise ReleaseError(msg) from None
            require(
                prefix.prefixlen > 0
                and not (
                    prefix.is_multicast
                    or prefix.is_loopback
                    or prefix.is_link_local
                    or prefix.network_address.is_unspecified
                )
                and not any(
                    prefix.version == other.version and prefix.overlaps(other)
                    for other in subnets + routed + [address.network for address in wan_addresses]
                ),
                'Routed source prefixes must be distinct from connected and other routed networks.',
            )
            routed.append(prefix)


def normalize(value: dict, interface_names: set[str]) -> None:
    """Validate network attachments and reject overlaps with connected and routed prefixes."""
    interfaces = value['hardware']['interfaces']
    uplink = value['uplink']
    wan_addresses = wan.validate(value, interface_names)

    networks = value['networks']
    require(
        isinstance(networks, dict) and 1 <= len(networks) <= MAX_NETWORKS,
        'Declare at least one internal network.',
    )
    subnets, attachments = [], set()
    network_names = set()
    for key, network in networks.items():
        require(IDENTIFIER.fullmatch(key), 'Invalid network key.')
        fields(
            network,
            {
                'interface',
                'vlan',
                'addresses',
                'dhcp4',
                'ra',
                'dns',
                'name',
                'namespace',
                'forwarding',
                'routed_prefixes',
                'role',
                'ntp',
                'ntp_intercept',
                'additional_subnets',
                'gua_subnet_id',
                'ipv6_delivery',
                'ipv6_upstream_routes',
                'pref64',
            },
            {'interface', 'addresses'},
        )
        require(
            network['interface'] in interfaces and network['interface'] != uplink['interface'],
            'Internal networks cannot use the uplink.',
        )
        vlan = network.get('vlan')
        require(
            vlan is None or (type(vlan) is int and 1 <= vlan <= MAX_VLAN_ID),
            'Invalid VLAN identifier.',
        )
        attachment = (network['interface'], vlan)
        require(attachment not in attachments, 'Duplicate network attachment.')
        attachments.add(attachment)
        parent = interfaces[network['interface']]['name']
        name = network.setdefault('name', parent if vlan is None else f'{parent}.{vlan}')
        require(
            isinstance(name, str)
            and IFNAME.fullmatch(name)
            and name not in network_names
            and (name not in interface_names or (vlan is None and name == parent)),
            'Invalid or duplicate network interface name.',
        )
        network_names.add(name)
        if 'namespace' in network:
            require(
                isinstance(network['namespace'], str)
                and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', network['namespace']),
                'Invalid network namespace.',
            )
        _validate_addresses(network, subnets)

    _validate_routed(networks, subnets, wan_addresses)
