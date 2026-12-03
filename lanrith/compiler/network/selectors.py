"""Resolve network references and address groups across service declarations."""

import ipaddress as ip

from lanrith.compiler import intent
from lanrith.compiler.firewall import access
from lanrith.contracts.release.release import require


def validate_clients(value: dict, settings: dict) -> None:
    """Check declared telemetry client selectors."""
    if 'clients' in settings:
        intent.sequence(settings['clients'], 64, 1)
        endpoints(value, settings['clients'])


def selected_network(value: dict, key: str) -> dict:
    """Look up a forwarding LAN by name."""
    require(
        isinstance(key, str)
        and key in value['networks']
        and value['networks'][key].get('forwarding', True),
        'Integration requires an ordinary LAN network.',
    )
    return value['networks'][key]


def endpoints(value: dict, selector: str | dict | list) -> list[dict]:
    """Expand a selector and validate its attachment, interface and source addresses."""
    resolved = intent.expand(value, selector)
    for item in resolved:
        access.selector(
            item, value['networks'], value['hardware']['interfaces'], value['uplink'], source=True
        )
    return resolved


def prefixes(value: dict, selector: str | dict | list) -> list[ip.IPv4Network | ip.IPv6Network]:
    """Resolve a selector containing only address prefixes."""
    result = endpoints(value, selector)
    require(
        result and all(set(item) == {'addresses'} for item in result),
        'This integration needs unqualified address groups.',
    )
    return [ip.ip_network(a) for item in result for a in item['addresses']]


def validate_groups(value: dict) -> None:
    """Resolve each named group as a source selector."""
    for key, group in intent.named(value.get('groups', {})).items():
        intent.sequence(group, 256, 1)
        endpoints(value, {'group': key})
