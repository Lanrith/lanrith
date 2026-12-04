"""Render the chrony configuration for the service namespace."""

import ipaddress as ip

from lanrith.compiler import intent
from lanrith.compiler.ntp import upstreams


def _source_line(source: dict) -> str:
    options = ['iburst']
    if 'family' in source:
        options.append(source['family'])
    if 'maxsources' in source:
        options.extend(['maxsources', str(source['maxsources'])])
    return ' '.join([source['type'], source['address'], *options]) + '\n'


def render(value: dict, plane: dict, clients: list[dict], files: dict[str, str]) -> None:
    """Write Chrony's upstreams, listener addresses, client ranges and namespace resolver."""
    text = ''.join(_source_line(source) for source in upstreams.ntp_upstreams(value))
    if 'ratelimit' in value['services']['ntp']:
        limits = value['services']['ntp']['ratelimit']
        text += (
            'ratelimit'
            + ''.join(
                f' {key} {limits[key]}' for key in ('interval', 'burst', 'leak') if key in limits
            )
            + '\n'
        )

    text += 'driftfile /var/lib/chrony/chrony.drift\nrtcsync\nmakestep 1 3\ncmdport 0\n'
    for endpoint in plane['endpoints']['ntp'][:2]:
        text += 'bindaddress ' + endpoint + '\n'
    for family in (4, 6):
        endpoint = next(
            a for a in reversed(plane['endpoints']['ntp']) if ip.ip_address(a).version == family
        )
        text += 'bindacqaddress ' + endpoint + '\n'

    for client in clients:
        for raw in client['addresses']:
            text += 'allow ' + raw + '\n'
    files['etc/chrony/chrony.conf'] = text

    # Resolve names inside the service namespace, including when its DNS service is disabled.
    if value['services']['dns']['enabled']:
        resolvers = ['127.0.0.1']
    else:
        resolvers = value['services']['dns'].get('upstreams', ['9.9.9.9', '2620:fe::fe'])
        for resolver in resolvers:
            intent.address(resolver)

    files['etc/lanrith/chrony-resolv.conf'] = ''.join(f'nameserver {addr}\n' for addr in resolvers)
    files['etc/systemd/system/chrony.service.d/60-lanrith-services.conf'] += (
        'BindReadOnlyPaths=/etc/lanrith/chrony-resolv.conf:/etc/resolv.conf\n'
    )
