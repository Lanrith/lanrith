"""Render nftables sets for the address families on a router attachment."""

from __future__ import annotations

import ipaddress as ip
from typing import TYPE_CHECKING

from lanrith.compiler.routing import routing

if TYPE_CHECKING:
    from collections.abc import Iterable


def addresses(network: dict, family: int) -> list[ip.IPv4Interface | ip.IPv6Interface]:
    """Return the attachment's configured interfaces in declaration order."""
    interfaces = map(ip.ip_interface, network['addresses'])
    return [interface for interface in interfaces if interface.version == family]


def prefixes(network: dict, family: int, value: dict | None = None) -> list[str]:
    """List on-link subnets and routed source prefixes of the selected family."""
    routed = []
    if value is not None:
        name = next(name for name, entry in value['networks'].items() if entry is network)
        routed = routing.routed_sources(value, name)

    declared = [
        *network.get('routed_prefixes', []),
        *network.get('additional_subnets', []),
        *routed,
    ]
    on_link = [str(interface.network) for interface in addresses(network, family)]
    return on_link + [prefix for prefix in declared if ip.ip_network(prefix).version == family]


def values(items: Iterable[object]) -> str:
    """Render an anonymous nftables set, preserving the first occurrence of each value."""
    unique = dict.fromkeys(str(item) for item in items)
    return '{ ' + ', '.join(unique) + ' }'
