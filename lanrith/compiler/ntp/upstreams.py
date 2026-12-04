"""Normalize Chrony sources and validate network bootstrap constraints."""

import ipaddress as ip
import re

from lanrith.compiler import intent
from lanrith.compiler.validation import domain, integer
from lanrith.contracts.release.release import require


def ntp_upstreams(value: dict) -> list[dict]:
    """Expand bare hostnames into Chrony pool declarations."""
    return [
        ({'type': 'pool', 'address': source} if isinstance(source, str) else source)
        for source in intent.sequence(value['services']['ntp'].get('upstreams', []), 16)
    ]


def validate(value: dict) -> None:
    """Check source capacity, address families and bootstrap reachability."""
    settings = value['services']['ntp']
    sources = ntp_upstreams(value)
    require(not settings['enabled'] or sources, 'Enabled NTP requires explicit site upstreams.')
    bootstrap = False
    total = 0
    for source in sources:
        intent.fields(source, {'type', 'address', 'family', 'maxsources'}, {'type', 'address'})
        kind, host = source['type'], source['address']
        require(kind in ('pool', 'server'), 'NTP source type must be pool or server.')
        family = source.get('family')
        require('family' not in source or family in ('ipv4', 'ipv6'), 'Invalid NTP address family.')
        require(isinstance(host, str), 'Invalid NTP source address.')
        try:
            literal = ip.ip_address(host)
        except ValueError:
            domain(host)
            require(
                not re.fullmatch(r'[0-9.]+', host) and not host.endswith('..'),
                'Invalid NTP hostname.',
            )
            literal = None
        else:
            intent.address(host)
            require(
                not literal.is_link_local and family in (None, 'ipv' + str(literal.version)),
                'NTP address must be routable and match its declared family.',
            )
            if value['uplink'].get('ipv' + str(literal.version)) != 'disabled':
                bootstrap = True
        if 'maxsources' in source:
            require(kind == 'pool', 'NTP maxsources applies only to pools.')
            integer(source['maxsources'], 1, 1 if literal else 16)
        total += 1 if kind == 'server' or literal else source.get('maxsources', 4)
    if 'total_sources' in settings:
        integer(settings['total_sources'], 1, 256)
        require(
            total == settings['total_sources'],
            'NTP total_sources must equal the configured member targets.',
        )
    require(
        not intent.boolean(settings.get('require_numeric_source', False)) or bootstrap,
        'DNS-independent NTP bootstrap requires a numeric site upstream on an enabled uplink '
        'family.',
    )
    if 'ratelimit' in settings:
        limits = settings['ratelimit']
        ranges = {'interval': (-19, 12), 'burst': (1, 255), 'leak': (1, 4)}
        intent.fields(limits, ranges)
        for key, number in limits.items():
            integer(number, *ranges[key])
