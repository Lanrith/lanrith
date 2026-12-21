"""Validate and render ordinary routed allow/deny rules without topology roles."""

from __future__ import annotations

import ipaddress
import re
from typing import TYPE_CHECKING

from lanrith.compiler.network import uplink as wan_config
from lanrith.contracts.release.release import ReleaseError, require

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterator

IPV4 = 4
IPV6 = 6
MAX_ACCESS_RULES = 256
MAX_RULE_NAME = 96
MAX_DESCRIPTION = 160
MAX_PORT = 65535
MAX_ICMP_FIELD = 255

IFNAME = re.compile(r'[a-zA-Z0-9_.:-]{1,15}')
MAC = re.compile(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}')
STATES = {'new', 'established', 'related'}
FLAGS = {'fin', 'syn', 'rst', 'psh', 'ack', 'urg', 'ece', 'cwr'}
ICMP = {
    'icmp': {
        'echo-request',
        'echo-reply',
        'destination-unreachable',
        'time-exceeded',
        'parameter-problem',
        'redirect',
    },
    'icmpv6': {
        'echo-request',
        'echo-reply',
        'destination-unreachable',
        'packet-too-big',
        'time-exceeded',
        'parameter-problem',
        'nd-router-solicit',
        'nd-router-advert',
        'nd-neighbor-solicit',
        'nd-neighbor-advert',
    },
}
MAX_GENERATED = 4096


def fields(value: object, allowed: Collection[str], required: Collection[str] = ()) -> None:
    """Validate the fields in an access declaration."""
    require(
        isinstance(value, dict) and set(required) <= set(value) <= set(allowed),
        'Unknown, missing or invalid access fields.',
    )


def bounded_list(value: list, maximum: int, label: str) -> list:
    """Validate the size and type of an access list."""
    require(isinstance(value, list) and 1 <= len(value) <= maximum, label)
    return value


def _interface(value: dict, networks: dict, interfaces: dict, uplink: dict) -> str | None:
    interface = None
    if 'network' in value:
        network = value['network']
        require(
            isinstance(network, str) and network in {*networks, 'any', 'uplink'},
            'Access rule references an unknown network.',
        )
        if network != 'any':
            interface = (
                wan_config.resolve(uplink, interfaces).logical
                if network == 'uplink'
                else networks[network]['name']
            )
    if 'interface' in value:
        require(
            isinstance(value['interface'], str) and IFNAME.fullmatch(value['interface']),
            'Invalid access interface name.',
        )
        interface = value['interface']
    return interface


def _addresses(selected: str | list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    entries = [selected] if isinstance(selected, str) else selected
    bounded_list(entries, 256, 'Declare bounded access addresses.')
    addresses = []
    for entry in entries:
        require(isinstance(entry, str), 'Access addresses must be IP addresses or CIDRs.')
        try:
            address = ipaddress.ip_network(entry, strict=True)
        except ValueError:
            message = 'Access addresses must be aligned IP addresses or CIDRs.'
            raise ReleaseError(message) from None
        require('%' not in entry, 'Access addresses must not contain zone identifiers.')
        addresses.append(address)
    require(len(addresses) == len(set(addresses)), 'Duplicate access address.')
    return addresses


def selector(
    value: str | dict, networks: dict, interfaces: dict, uplink: dict, *, source: bool
) -> dict:
    """Resolve a network, interface or address selector to its routed packet match."""
    if isinstance(value, str):
        value = (
            {'network': value}
            if value in networks or value in ('any', 'uplink')
            else {'addresses': value}
        )
    fields(value, {'network', 'interface', 'addresses', 'mac'})
    require(
        value and not ('network' in value and 'interface' in value),
        'Declare one access interface selector.',
    )
    interface = _interface(value, networks, interfaces, uplink)
    addresses = _addresses(value['addresses']) if 'addresses' in value else None
    mac = value.get('mac')
    require(
        'mac' not in value or (source and isinstance(mac, str) and MAC.fullmatch(mac)),
        'A source MAC must be a lower-case Ethernet address.',
    )
    return {'interface': interface, 'addresses': addresses, 'mac': mac}


def endpoints(
    value: str | dict | list, networks: dict, interfaces: dict, uplink: dict, *, source: bool
) -> list[dict]:
    """Resolve an access rule's source or destination selectors."""
    entries = (
        bounded_list(value, 256, 'Declare bounded access endpoints.')
        if isinstance(value, list)
        else [value]
    )
    return [selector(entry, networks, interfaces, uplink, source=source) for entry in entries]


def _validate_rule(rule: dict, names: set[str]) -> None:
    fields(
        rule,
        {
            'action',
            'from',
            'to',
            'protocol',
            'ports',
            'family',
            'states',
            'direction',
            'tcp_flags',
            'icmp_types',
            'icmp_codes',
            'name',
            'description',
            'authorization',
            'allow_unbound_destination',
        },
        {'action', 'from', 'to'},
    )
    if 'name' in rule:
        name = rule['name']
        require(
            isinstance(name, str)
            and 1 <= len(name) <= MAX_RULE_NAME
            and name == name.strip()
            and name.isprintable(),
            'Access rule names must contain 1\u201396 printable characters without surrounding '
            'whitespace.',
        )
        require(name.casefold() not in names, 'Access rule names must be unique, ignoring case.')
        names.add(name.casefold())
    require(
        rule.get('authorization', 'inherit') in ('owner', 'directory', 'inherit'),
        'Unknown access authorization mode.',
    )
    require(rule['action'] in ('allow', 'deny'), 'Access action must be allow or deny.')
    require(
        isinstance(rule.get('allow_unbound_destination', False), bool),
        'allow_unbound_destination must be a boolean.',
    )


def _families(rule: dict, protocol: str) -> set[int]:
    require(
        protocol in ('any', 'tcp', 'udp', 'sctp', 'icmp', 'icmpv6', 'gre', 'esp', 'ah'),
        'Unsupported access protocol.',
    )
    require(
        'family' not in rule or rule['family'] in ('ipv4', 'ipv6'),
        'Invalid access address family.',
    )
    families = (
        {IPV4, IPV6} if 'family' not in rule else {IPV4 if rule['family'] == 'ipv4' else IPV6}
    )
    if protocol in ICMP:
        families &= {IPV4 if protocol == 'icmp' else IPV6}
    return families


def _validate_ports(rule: dict, protocol: str) -> None:
    ports = rule.get('ports')
    if 'ports' in rule:
        bounded_list(ports, 64, 'Declare bounded destination ports.')
        require(
            protocol in ('tcp', 'udp', 'sctp')
            and all(type(port) is int and 1 <= port <= MAX_PORT for port in ports)
            and len(ports) == len(set(ports)),
            'Destination ports require a transport protocol and unique valid ports.',
        )


def _validate_state(rule: dict) -> list[str]:
    states = rule.get('states', ['new', 'established', 'related'])
    bounded_list(states, 5, 'Declare bounded connection states.')
    require(
        all(isinstance(state, str) and state in STATES for state in states)
        and len(states) == len(set(states)),
        'Invalid or duplicate connection state.',
    )
    require(
        'direction' not in rule or rule['direction'] in ('original', 'reply'),
        'Invalid connection direction.',
    )
    return states


def _validate_flags(rule: dict, protocol: str) -> None:
    flags = rule.get('tcp_flags')
    if 'tcp_flags' in rule:
        bounded_list(flags, 8, 'Declare bounded TCP flags.')
        require(
            protocol == 'tcp'
            and all(isinstance(flag, str) and flag in FLAGS for flag in flags)
            and len(flags) == len(set(flags)),
            'TCP flags require TCP and unique supported flags.',
        )


def _validate_icmp(rule: dict, protocol: str) -> None:
    types = rule.get('icmp_types')
    if 'icmp_types' in rule:
        bounded_list(types, 32, 'Declare bounded ICMP types.')
        require(
            protocol in ICMP
            and all(
                (type(kind) is int and 0 <= kind <= MAX_ICMP_FIELD)
                or (isinstance(kind, str) and kind in ICMP[protocol])
                for kind in types
            )
            and len(types) == len(set(types)),
            'ICMP types require the matching ICMP protocol.',
        )
    codes = rule.get('icmp_codes')
    if 'icmp_codes' in rule:
        bounded_list(codes, 32, 'Declare bounded ICMP codes.')
        require(
            protocol in ICMP
            and all(type(code) is int and 0 <= code <= MAX_ICMP_FIELD for code in codes)
            and len(codes) == len(set(codes)),
            'ICMP codes require the matching ICMP protocol.',
        )


def _matching_families(families: set[int], source: dict, destination: dict) -> list[int | None]:
    possible = families.copy()
    for endpoint in (source, destination):
        if endpoint['addresses'] is not None:
            possible &= {address.version for address in endpoint['addresses']}
    if not possible:
        return []
    # A family-neutral rule needs no duplicated IPv4/IPv6 form.
    return (
        [None]
        if possible == {IPV4, IPV6}
        and all(endpoint['addresses'] is None for endpoint in (source, destination))
        else sorted(possible)
    )


def _endpoint_conditions(source: dict, destination: dict, version: int | None) -> list[str]:
    conditions = []
    if version is not None:
        conditions.append('meta nfproto ' + ('ipv4' if version == IPV4 else 'ipv6'))
    for endpoint, direction in ((source, 'i'), (destination, 'o')):
        if endpoint['interface'] is not None:
            conditions.append(f'{direction}ifname "{endpoint["interface"]}"')
        if endpoint['addresses'] is not None:
            values = ', '.join(
                str(address) for address in endpoint['addresses'] if address.version == version
            )
            conditions.append(
                ('ip' if version == IPV4 else 'ip6')
                + (' saddr' if direction == 'i' else ' daddr')
                + ' { '
                + values
                + ' }'
            )
    if source['mac'] is not None:
        conditions.append('ether saddr ' + source['mac'])
    return conditions


def _protocol_conditions(rule: dict, protocol: str) -> list[str]:
    conditions = []
    ports = rule.get('ports')
    flags = rule.get('tcp_flags')
    types = rule.get('icmp_types')
    codes = rule.get('icmp_codes')

    if protocol != 'any':
        conditions.append('meta l4proto ' + ('ipv6-icmp' if protocol == 'icmpv6' else protocol))
    if ports:
        conditions.append(
            protocol + ' dport { ' + ', '.join(str(port) for port in sorted(ports)) + ' }'
        )
    if flags:
        value = '(' + ' | '.join(sorted(flags)) + ')'
        conditions.append('tcp flags & ' + value + ' == ' + value)
    if types:
        conditions.append(
            ('icmp' if protocol == 'icmp' else 'icmpv6')
            + ' type { '
            + ', '.join(str(kind) for kind in types)
            + ' }'
        )
    if codes:
        conditions.append(
            ('icmp' if protocol == 'icmp' else 'icmpv6')
            + ' code { '
            + ', '.join(str(code) for code in codes)
            + ' }'
        )
    return conditions


def _verdict(rule: dict, states: list[str]) -> list[str]:
    conditions = ['ct state { ' + ', '.join(states) + ' }']
    if rule.get('direction') is not None:
        conditions.append('ct direction ' + rule['direction'])
    if rule['action'] == 'deny':
        conditions.append('drop')
    elif rule.get('authorization') == 'directory':
        # Only the admitted policy agent can populate this chain.
        conditions.append('jump directory_grants')
    else:
        conditions.append('accept')
    return conditions


def _rule_lines(
    rule: dict,
    networks: dict,
    interfaces: dict,
    uplink: dict,
) -> Iterator[str]:
    protocol = rule.get('protocol', 'any')
    families = _families(rule, protocol)
    _validate_ports(rule, protocol)
    states = _validate_state(rule)
    _validate_flags(rule, protocol)
    _validate_icmp(rule, protocol)

    require(
        'description' not in rule
        or (
            isinstance(rule['description'], str)
            and len(rule['description']) <= MAX_DESCRIPTION
            and not any(character in rule['description'] for character in '\r\n\x00')
        ),
        'Invalid access description.',
    )
    sources = endpoints(rule['from'], networks, interfaces, uplink, source=True)
    destinations = endpoints(rule['to'], networks, interfaces, uplink, source=False)

    suffix = [*_protocol_conditions(rule, protocol), *_verdict(rule, states)]
    for source in sources:
        for destination in destinations:
            for version in _matching_families(families, source, destination):
                conditions = _endpoint_conditions(source, destination, version)
                yield '  ' + ' '.join([*conditions, *suffix])


def render(
    access: dict,
    networks: dict,
    interfaces: dict,
    uplink: dict,
    *,
    translated: Callable[[dict], bool] | None = None,
) -> list[str]:
    """Render routed access rules in declaration order."""
    fields(access, {'default', 'rules'})
    require(access.get('default', 'deny') == 'deny', 'The routed access default must remain deny.')
    require(
        not {'any', 'uplink'} & set(networks),
        'Network names conflict with reserved access endpoints.',
    )
    rules = access.get('rules', [])
    require(
        isinstance(rules, list) and len(rules) <= MAX_ACCESS_RULES, 'Declare bounded access rules.'
    )
    result = []
    names = set()
    for rule in rules:
        _validate_rule(rule, names)
        before = len(result)
        for line in _rule_lines(rule, networks, interfaces, uplink):
            result.append(line)
            require(len(result) <= MAX_GENERATED, 'Access policy exceeds its generated rule bound.')

        require(
            len(result) > before or (translated is not None and translated(rule)),
            'An access rule must select at least one supported packet family.',
        )
    return result
