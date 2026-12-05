#!/usr/bin/env python3
"""Private NAT64 readiness and callbacks on six synthetic VLANs in an offline guest."""

import argparse
import hashlib
import ipaddress as ip
import json
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import tests.support.translation.translation_reference as ref
from lanrith.runtime.translation import translation_runtime as runtime
from tests.native.boot import boot_health
from tests.native.translation.nat46_network_native import exchange
from tests.native.translation.nat46_pmtu_native import bound_socket
from tests.native.translation.translation_network_native import (
    command,
    expect_failure,
    install,
    unit,
)
from tests.support.checks import check_fixture
from tests.support.translation import routes as qual_routes

EXPECTED_MAPPED_LOOKUPS = 112


NAME = 'nat64-internal'
VLANS = (1, 11, 22, 23, 55, 98)
SUBNET = 'fd42:1234:5678:eeee::'
ACTIVE = {SUBNET + format(i, 'x'): '10.250.15.' + str(i) for i in range(132, 140)}
RETIRED = SUBNET + '8c'
RESERVED = {**ACTIVE, RETIRED: '10.250.15.140'}
ROUTED = '10.248.98.9'
PEERS = [(1, '10.240.1.2'), (98, ROUTED)]
PREFIXES = ('fd42:1234:5678:f000::/56', 'fd42:1234:5678:ff00::/60', 'fd42:9876:5432::/48')


def translation_evidence(contract: dict) -> str:
    """Probe live routes independently from the mapping hash compiled into the image."""
    entries = []
    for entry in contract['translation_manifests']:
        data = Path(entry['manifest']).read_bytes()
        qual_routes.status(json.loads(data))
        entries.append({**entry, 'sha256': hashlib.sha256(data).hexdigest()})
    encoded = json.dumps(
        {'schema_version': 1, 'translations': entries}, sort_keys=True, separators=(',', ':')
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def profile(raw: dict) -> None:
    """Declare the internal VLANs, routes and access policy used by the NAT64 fixture."""
    raw['hardware']['interfaces']['lan']['name'] = 'trunk'
    raw['uplink']['ipv6'] = {
        'address': '2001:db8:cafe::2/64',
        'gateway': '2001:db8:cafe::1',
        'downstream_prefix': '2001:db8:ac00::/48',
        'delivery': 'routed',
    }
    raw['networks'] = {
        'v' + str(v): {
            'interface': 'lan',
            'vlan': v,
            'ipv4': f'10.240.{v}.0/24',
            'ipv6': {'subnet_id': v, 'ra': True, 'gua': True},
        }
        for v in VLANS
    }
    raw['networks']['mgmt'] = {'interface': 'four', 'role': 'management', 'ipv4': '10.244.0.0/24'}
    raw['networks']['v23']['additional_subnets'] = [SUBNET + '60/124', SUBNET + '80/124']
    raw['networks']['v98']['routed_prefixes'] = [ROUTED + '/32']
    raw['groups'] = {name: [p] for name, p in zip(('work', 'vip', 'vpn'), PREFIXES, strict=False)}
    raw['routing'] = {
        'static_routes': [
            {'to': SUBNET + '/64', 'on_link': True, 'network': 'v23'},
            {'to': {'group': 'vip'}, 'on_link': True, 'network': 'v23'},
        ],
        'bgp': {
            'enabled': True,
            'asn': 64520,
            'network': 'v23',
            'peer_groups': {
                'nodes': {
                    'remote_asn': 64521,
                    'peers': {'n': 'fd42:1234:5678:17::20'},
                    'import': [
                        {'group': 'work', 'prefix_length': 64, 'purpose': 'network'},
                        {
                            'group': 'vip',
                            'prefix_length': 128,
                            'purpose': 'service',
                            'reply_mode': 'dsr',
                        },
                    ],
                    'maximum_prefixes': 65,
                },
                'vpn': {
                    'remote_asn': 64522,
                    'network': 'v1',
                    'peers': {'v': 'fd42:1234:5678:1::20'},
                    'import': [{'group': 'vpn', 'exact': True, 'purpose': 'network'}],
                    'maximum_prefixes': 1,
                },
            },
        },
    }
    raw['translation']['nat64']['private_pool'] = '10.250.0.0/20'
    del raw['translation']['nat46']
    raw['administration']['networks'] = ['mgmt']
    raw['identity']['directories']['devices']['url'] = 'ldaps://[fd42:1234:5678:17::30]:636'
    raw['identity']['policy']['networks'] = ['v22']
    raw['access']['rules'] = [
        {
            'action': 'allow',
            'from': {'network': 'v23', 'addresses': list(ACTIVE)},
            'to': ['v1', 'v98'],
            'protocol': ['tcp', 'udp'],
            'ports': [11111],
            'authorization': 'owner',
        },
        {
            'action': 'allow',
            'from': {'addresses': 'fd42:1234:5678:fd65::af0:102'},
            'to': 'v23',
            'protocol': 'udp',
            'ports': [33333],
            'authorization': 'directory',
        },
        {
            'action': 'allow',
            'from': ['v1', 'v98'],
            'to': {'network': 'v23', 'addresses': list(RESERVED)},
            'protocol': ['tcp', 'udp'],
            'ports': [22222],
            'authorization': 'directory',
        },
    ]


def links() -> None:
    """Connect the fixture VLANs and install the route to the internal peer."""
    ref.peer('p4', '93.184.216.0/24')
    ref.peer('c4', '10.244.0.0/24')
    command('ip', 'link', 'add', 'trunk', 'type', 'veth', 'peer', 'name', 'far')
    for name in ('trunk', 'far'):
        command('ip', 'link', 'set', name, 'up')
    for v in VLANS:
        host, ns = 'trunk.' + str(v), 'v' + str(v)
        command('ip', 'netns', 'add', ns)
        command('ip', 'link', 'add', 'link', 'trunk', 'name', host, 'type', 'vlan', 'id', str(v))
        command('ip', 'link', 'add', 'link', 'far', 'name', 'remote', 'type', 'vlan', 'id', str(v))
        command('ip', 'link', 'set', 'remote', 'netns', ns)
        command('ip', '-n', ns, 'link', 'set', 'remote', 'name', 'eth0')
        command('ip', '-n', ns, 'link', 'set', 'lo', 'up')
        command('ip', '-n', ns, 'link', 'set', 'eth0', 'up')
        command('ip', 'link', 'set', host, 'up')
        command('ip', 'addr', 'add', f'10.240.{v}.1/24', 'dev', host)
        command('ip', '-n', ns, 'addr', 'add', f'10.240.{v}.2/24', 'dev', 'eth0')
        command('ip', '-n', ns, 'route', 'add', 'default', 'via', f'10.240.{v}.1')
        for base in ('fd42:1234:5678:', '2001:db8:ac00:'):
            command('ip', '-6', 'addr', 'add', f'{base}{v:x}::1/64', 'dev', host, 'nodad')
        command(
            'ip',
            '-n',
            ns,
            '-6',
            'addr',
            'add',
            f'fd42:1234:5678:{v:x}::2/64',
            'dev',
            'eth0',
            'nodad',
        )
        command('ip', '-n', ns, '-6', 'route', 'add', 'default', 'via', f'fd42:1234:5678:{v:x}::1')
    for suffix in ('61', '81'):
        command('ip', '-6', 'addr', 'add', SUBNET + suffix + '/124', 'dev', 'trunk.23', 'nodad')
    for address in RESERVED:
        command('ip', '-n', 'v23', '-6', 'addr', 'add', address + '/124', 'dev', 'eth0', 'nodad')
    for prefix, vlan in zip((*PREFIXES, SUBNET + '/64'), (23, 23, 1, 23), strict=False):
        command('ip', '-6', 'route', 'add', prefix, 'dev', 'trunk.' + str(vlan))
    command('ip', '-n', 'v98', 'addr', 'add', ROUTED + '/32', 'dev', 'lo')
    command('ip', 'route', 'add', ROUTED + '/32', 'via', '10.240.98.2', 'dev', 'trunk.98')


def embedded(manifest: dict, ipv4: str) -> str:
    """Embed an IPv4 address in the NAT64 prefix selected by the manifest."""
    return str(ip.ip_network(manifest['prefix']).network_address + int(ip.ip_address(ipv4)))


def check_cases(manifest: dict) -> None:
    """Compare the installed route lookups with the generated NAT64 route contexts."""
    contexts = manifest['route_contexts']
    peers = {(f'trunk.{v}', f'10.240.{v}.2') for v in VLANS} | {('trunk.98', ROUTED)}
    check_fixture(set(map(tuple, contexts['peers'])) == peers)
    clients = {
        (f'trunk.{v}', f'{base}{v:x}::2')
        for base in ('fd42:1234:5678:', '2001:db8:ac00:')
        for v in VLANS
    }
    clients.update(('trunk.23', a) for a in [*ACTIVE, SUBNET + '62', SUBNET + '82'])
    clients.update(
        ('trunk.' + str(v), str(ip.ip_network(p).network_address + 1))
        for p, v in zip(PREFIXES, (23, 23, 1), strict=False)
    )
    check_fixture(set(map(tuple, contexts['clients'])) == clients)
    cases = set(qual_routes.forwarding_cases(manifest))
    mapped = {
        (embedded(manifest, peer), 'trunk.23', controller, 'forward')
        for _, peer in peers
        for controller in ACTIVE
    }
    mapped |= {
        (alias, device, peer, 'return') for device, peer in peers for alias in ACTIVE.values()
    }
    check_fixture(mapped <= cases and len(mapped) == EXPECTED_MAPPED_LOOKUPS)
    check_fixture(all(case[0] != RESERVED[RETIRED] and case[2] != RETIRED for case in cases))
    check_fixture(manifest['source_allocations'] == {'active': ACTIVE, 'reserved': RESERVED})
    maps = {
        line.split()[2]: line.split()[1]
        for line in Path(manifest['config']).read_text().splitlines()
        if line.startswith('map ')
    }
    check_fixture(maps == RESERVED)
    check_fixture(len(cases) == len(list(qual_routes.forwarding_cases(manifest))))
    sys.stdout.write(
        f'{len(cases)} route cases including {len(mapped)} '
        f'mapped lookups, {len(clients)} IPv6 clients and '
        f'{len(peers)} IPv4 peers. All nine TAYGA reservations match.\n'
    )
    sys.stdout.flush()


def readiness(manifest: dict) -> None:
    """Verify translation readiness as selected forward and return paths change."""
    plan = {'native_translation': True, 'probes': [NAME]}
    contract = {
        'translation_manifests': [
            {'kind': NAME, 'manifest': '/usr/share/lanrith/' + NAME + '.json'}
        ]
    }
    start = time.monotonic()
    boot_health.check_features(plan)
    sys.stdout.write(f'Private boot readiness seconds {time.monotonic() - start:.3f}\n')
    sys.stdout.flush()
    before = translation_evidence(contract)
    cases = [
        (ACTIVE[SUBNET + '8b'], 'trunk.98', ROUTED, 'return'),
        (embedded(manifest, ROUTED), 'trunk.23', SUBNET + '8b', 'forward'),
    ]
    for target, interface, source, direction in cases:
        family = '-4' if direction == 'return' else '-6'
        command('ip', family, 'route', 'add', target, 'dev', 'trunk.55', 'table', '143')
        command(
            'ip',
            family,
            'rule',
            'add',
            'pref',
            '113',
            'iif',
            interface,
            'from',
            source,
            'to',
            target,
            'table',
            '143',
        )
        try:
            check_fixture(all(runtime.owned_route(NAME, route) for route in manifest['routes']))
            message = f'{NAME} {direction} lookup for {target} from {source} on {interface} failed.'
            expect_failure(lambda: translation_evidence(contract), message)
            try:
                boot_health.check_features(plan)
            except boot_health.LocalRequirementError as error:
                if str(error.__cause__) != message:
                    raise AssertionError from error
            else:
                raise AssertionError(message)
            # Check the whole matrix in two real iproute2 batches with an independent expected
            # device.
            for version in (4, 6):
                checks = [
                    c
                    for c in qual_routes.forwarding_cases(manifest)
                    if c[-1] != 'local' and ip.ip_address(c[0]).version == version
                ]
                queries = ''.join(
                    f'route get {dst} from {src} iif {dev}\n' for dst, dev, src, _ in checks
                )
                rows = ref.command(
                    'ip', '-' + str(version), '-j', '-batch', '-', data=queries
                ).stdout.splitlines()
                check_fixture(len(checks) == len(rows))
                for case, row in zip(checks, rows, strict=False):
                    if json.loads(row)[0]['dev'] != (
                        'trunk.55' if case == (target, interface, source, direction) else NAME
                    ):
                        raise AssertionError(case)
            sys.stdout.write(
                f'{message!s} Both readiness callers rejected it. Other paths selected the TUN.\n'
            )
            sys.stdout.flush()
        finally:
            command('ip', family, 'rule', 'del', 'pref', '113')
            command('ip', family, 'route', 'flush', 'table', '143')
        boot_health.check_features(plan)
        check_fixture(translation_evidence(contract) == before)


def outbound(manifest: dict) -> None:
    """Exercise outbound connections from the declared client VLANs through NAT64."""
    for vlan, address in PEERS:
        destination = (embedded(manifest, address), 11111)
        with bound_socket('v' + str(vlan), address, 11111) as server:
            server.setsockopt(socket.SOL_SOCKET, 11, 1)  # Linux SO_NO_CHECK
            for controller, alias in ACTIVE.items():
                with bound_socket('v23', controller, 0) as client:
                    client.sendto(b'ordinary request', destination)
                    data, source = server.recvfrom(256)
                    if not (data == b'ordinary request' and source[0] == f'10.240.{vlan}.1'):
                        raise AssertionError(source)
                    # LAN postrouting masquerades the translated source. The
                    # original IPv4 conntrack tuple retains the actual TAYGA alias.
                    original = (
                        f'src={alias} dst={address} sport={client.getsockname()[1]} dport=11111 '
                    )
                    rows = command(
                        'conntrack',
                        '-L',
                        '-f',
                        'ipv4',
                        '-p',
                        'udp',
                        '--orig-src',
                        alias,
                        '--orig-dst',
                        address,
                    )
                    if original not in rows:
                        raise AssertionError(rows)
                    server.sendto(b'ordinary reply', source)
                    reply, remote = client.recvfrom(256)
                    check_fixture(reply == b'ordinary reply' and remote[:2] == destination)
    sys.stdout.write(
        'All 16 outbound datagrams used the expected pre-masquerade alias and received the '
        'translated SO_NO_CHECK reply.\n'
    )
    sys.stdout.flush()


def _denied(client: socket.socket, receiver: socket.socket, alias: str) -> None:
    client.sendto(b'callback', (alias, 22222))
    receiver.settimeout(0.35)
    try:
        receiver.recvfrom(256)
    except TimeoutError:
        return
    raise AssertionError('Unexpected callback to ' + alias)


def _identity() -> tuple:
    return (
        socket.if_nametoindex(NAME),
        int(unit('show', 'lanrith-' + NAME, '-p', 'MainPID', '--value')),
    )


def _connections() -> set:
    return {
        line.rsplit(' id=', 1)[1].strip()
        for family in ('ipv4', 'ipv6')
        for line in command('conntrack', '-L', '-f', family, '-o', 'id').splitlines()
        if 'dport=22222 ' in line and ' id=' in line
    }


def callbacks(manifest: dict) -> None:
    """Exercise scoped callback grants and connection tracking for the translated clients."""

    def grants(controllers: Iterable[str], protocols: list[str]) -> None:
        entries = [
            f'{embedded(manifest, peer)} . {controller} . {protocol} . 22222 timeout 120s'
            for _, peer in PEERS
            for controller in controllers
            for protocol in protocols
        ]
        ref.nft('add element inet lanrith tp_grants6 { ' + ', '.join(entries) + ' }')

    grants([RETIRED], ['udp'])
    first = next(iter(ACTIVE))
    with bound_socket('v1', PEERS[0][1], 0) as client:
        with bound_socket('v23', RETIRED, 22222) as retired:
            _denied(client, retired, RESERVED[RETIRED])
        with bound_socket('v23', first, 22222) as live:
            _denied(client, live, ACTIVE[first])
    grants(ACTIVE, ['tcp', 'udp'])

    with ExitStack() as stack:
        flows = []
        for controller, alias in ACTIVE.items():
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                listener = stack.enter_context(bound_socket('v23', controller, 22222, kind))
                if kind == socket.SOCK_STREAM:
                    listener.listen()
                for v, address in PEERS:
                    sender = stack.enter_context(bound_socket('v' + str(v), address, 0, kind))
                    sender.connect((alias, 22222))
                    remote = (embedded(manifest, address), sender.getsockname()[1])
                    peer = listener
                    if kind == socket.SOCK_STREAM:
                        connection, connected = listener.accept()
                        peer = stack.enter_context(connection)
                        peer.settimeout(2)
                        check_fixture(connected[:2] == remote)
                    flows.append((sender, peer, remote))
        exchange(flows)
        previous, tracked = _identity(), _connections()
        check_fixture(previous[1] > 1 and len(tracked) >= 2 * len(flows))
        unit('restart', 'systemd-networkd')
        check_fixture(_identity() == previous and tracked <= _connections())
        exchange(flows)
        qual_routes.status(manifest)
        sys.stdout.write(
            f'{len(flows)} live TCP/UDP callbacks to eight '
            'aliases retained delivery, PID, ifindex and '
            f'{len(tracked)} connection IDs. An absent grant '
            'and a retired alias with a grant denied delivery.\n'
        )
        sys.stdout.flush()


def timed(label: str, action: Callable[[], object]) -> None:
    """Run a fixture step and report its elapsed monotonic time."""
    started = time.monotonic()
    action()
    sys.stdout.write(f'{label} seconds {time.monotonic() - started:.3f}\n')
    sys.stdout.flush()


def run(root: Path, package: Path) -> None:
    """Exercise the internal NAT64 profile through setup, traffic and firewall shutdown."""
    manifest = install(root, package, configure=profile, retained=RESERVED)[NAME]
    unit('start', 'systemd-networkd')
    links()
    check_cases(manifest)
    timed('Clean TUN setup', lambda: runtime.configure(manifest, 'start'))
    command('ip', '-6', 'route', 'replace', manifest['prefix'], 'dev', 'trunk.55')
    timed('Cleanup with foreign aggregate', lambda: runtime.configure(manifest, 'stop'))
    runtime.configure(manifest, 'stop')
    check_fixture(not (runtime.routes(manifest['pool']) or Path('/sys/class/net', NAME).exists()))
    check_fixture(runtime.routes(manifest['prefix'])[0]['dev'] == 'trunk.55')
    expect_failure(lambda: runtime.configure(manifest, 'start'), 'Conflicting translation route')
    command('ip', '-6', 'route', 'del', manifest['prefix'], 'dev', 'trunk.55')
    timed('Recovered TUN setup', lambda: runtime.configure(manifest, 'start'))
    qual_routes.status(manifest)
    # The synthetic routing policy refers to the FRR service account.
    command('systemd-sysusers', '--inline', 'u frr - "Routing" /')
    subprocess.run(['/usr/sbin/nft', '-c', '-f', '/etc/nftables.conf'], check=True, timeout=30)
    unit('start', 'nftables')
    ref.command('nft', '-f', str(root / 'identity-egress.nft'))
    ref.nft('add element inet lanrith tp_started { 0 }')
    unit('start', manifest['unit'])
    readiness(manifest)
    outbound(manifest)
    callbacks(manifest)
    unit('stop', 'nftables')
    for name in (manifest['unit'], 'lanrith-' + NAME + '-network.service'):
        check_fixture(unit('show', name, '-p', 'ActiveState', '--value') == 'inactive')
    check_fixture(
        not Path('/sys/class/net', NAME).exists()
        and all(not runtime.routes(route) for route in manifest['routes'])
    )
    sys.stdout.write(
        'Firewall stop withdrew the daemon, setup unit, both aggregates and the TUN.\n'
    )
    sys.stdout.flush()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tayga-deb', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        run(Path(temporary) / 'lab', args.tayga_deb)
