"""Render the resolver configuration for the service namespace."""

import ipaddress as ip

from lanrith.compiler import intent
from lanrith.compiler.dns import authoritative, dns64
from lanrith.compiler.validation import domain
from lanrith.contracts.release.release import require


def validate(value: dict) -> None:
    """Check resolver forwarding, the local domain and blocked names."""
    dns = value['services']['dns']
    upstreams = []
    if 'tls_forwarding' in dns:
        tls = dns['tls_forwarding']
        intent.fields(tls, {'trust', 'upstreams'}, {'trust', 'upstreams'})
        require(
            dns['enabled'] and 'upstreams' not in dns and tls['trust'] == 'system',
            'TLS forwarding requires an enabled resolver, system trust and no plain upstreams.',
        )
        for peer in intent.sequence(tls['upstreams'], 16, 1):
            intent.fields(
                peer, {'address', 'authentication_name'}, {'address', 'authentication_name'}
            )
            addr = intent.address(peer['address'])
            name = domain(peer['authentication_name']).removesuffix('.')
            require(
                not addr.is_link_local
                and '_' not in name
                and not name.endswith('.')
                and not name.rsplit('.', 1)[-1].isdigit(),
                'TLS forwarding requires a routed address and certificate DNS name.',
            )
            upstreams.append(addr)
    else:
        upstreams = [intent.address(raw) for raw in intent.sequence(dns.get('upstreams', []), 16)]
    if upstreams:
        require(
            any(value['uplink'].get('ipv' + str(addr.version)) != 'disabled' for addr in upstreams),
            'DNS forwarding requires an upstream on an enabled address family.',
        )
    if 'domain' in dns:
        domain(dns['domain'])
    for blocked in intent.sequence(dns.get('blocked_domains', []), 1024):
        domain(blocked)


def _outgoing_interfaces(value: dict, plane: dict) -> str:
    text = ''
    for family in (4, 6):
        chosen = next(
            a for a in reversed(plane['endpoints']['dns']) if ip.ip_address(a).version == family
        )
        text += '  outgoing-interface: ' + chosen + '\n'
    if value['uplink'].get('ipv6', 'ra') == 'disabled':
        # Keep IPv6 LAN listeners while using IPv4 recursive transport.
        blocked = [ip.ip_network('::/0')]
        if value['uplink'].get('ipv4') == 'disabled':
            # With no upstream family, retain only the configured local IPv6 dependencies.
            local = {
                a
                for feature in ('authoritative', 'discovery')
                for a in plane['endpoints'].get(feature, [])
                if ':' in a
            }
            if dns64.private_active(value):
                local.add('::1')
            for address in sorted(local):
                host = ip.ip_network(address)
                blocked = [
                    p
                    for subnet in blocked
                    for p in (subnet.address_exclude(host) if host.subnet_of(subnet) else [subnet])
                ]
        text += ''.join(f'  do-not-query-address: {subnet}\n' for subnet in blocked)
    if value['uplink'].get('ipv4', 'dhcp') == 'disabled':
        text += '  do-not-query-address: 0.0.0.0/0\n'
    return text


def _forward_zone(dns: dict) -> str:
    text = ''
    if 'tls_forwarding' in dns:
        text += (
            '  tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"\n'
            'forward-zone:\n  name: "."\n  forward-tls-upstream: yes\n  forward-first: no\n'
        )
        for peer in dns['tls_forwarding']['upstreams']:
            name = peer['authentication_name'].removesuffix('.')
            text += f'  forward-addr: {peer["address"]}@853#{name}\n'
    elif dns.get('upstreams'):
        text += 'forward-zone:\n  name: "."\n'
        for upstream in dns['upstreams']:
            # Address literals avoid a bootstrap resolver dependency.
            intent.address(upstream)
            text += '  forward-addr: ' + upstream + '\n'
    return text


def render(
    value: dict, plane: dict, clients: list[dict], files: dict, host_addresses: tuple[str, str]
) -> None:
    """Add the Unbound configuration for the selected listeners and client networks."""
    dns = value['services']['dns']
    source, target = host_addresses
    files['etc/resolv.conf'] = 'nameserver ' + target + '\n'
    files['etc/unbound/unbound.conf'] = (
        'include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"\n'
        'remote-control:\n  control-enable: no\n'
    )
    text = (
        'server:\n  ip-freebind: yes\n  interface: 127.0.0.1\n  interface: ::1\n'
        '  access-control: 127.0.0.0/8 allow\n  access-control: ::1/128 allow\n'
        '  access-control: 0.0.0.0/0 refuse\n  access-control: ::/0 refuse\n'
    )
    if dns.get('upstreams') or dns.get('tls_forwarding'):
        # A cold or disconnected WAN can exhaust every forwarder. Continue
        # probing on demand and bound how long a failed path is remembered.
        text += '  infra-keep-probing: yes\n  infra-host-ttl: 30\n  infra-cache-max-rtt: 4000\n'
    text += f'  access-control: {source}/32 allow\n'
    for endpoint in plane['endpoints']['dns']:
        text += '  interface: ' + endpoint + '\n'
    for client in clients:
        for raw in client['addresses']:
            text += '  access-control: ' + raw + ' allow\n'
    for blocked in dns.get('blocked_domains', []):
        text += '  local-zone: "' + blocked.rstrip('.') + '." always_nxdomain\n'
    server, stubs = authoritative.resolver_zones(value)
    text += server + dns64.server(value)
    if dns64.private_active(value):
        stubs = dns64.forwards(value)
    text += _outgoing_interfaces(value, plane)
    text += _forward_zone(dns)
    text += stubs
    files['etc/unbound/unbound.conf.d/lanrith.conf'] = text
