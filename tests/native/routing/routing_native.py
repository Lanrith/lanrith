#!/usr/bin/env python3
"""Exercise the compiled import policy, peer capabilities and final kernel decisions offline."""

import argparse
import hashlib
import ipaddress
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.compiler import render as config
from tests.support.checks import check_fixture
from tests.support.routing.declarations import declaration

PROBE_DENIED = 10
VTY_TRAILER_BYTES = 4


LAN = 'fd42:1234:5678:10::'
WORK_A = 'fd42:1234:5678:401::/64'
WORK_B = 'fd42:1234:5678:402::/64'
VIP = 'fd42:1234:5678:610::42/128'
VPN = 'fd42:9876:5432::/48'
OUTSIDE = 'fd42:1234:5678:900::/64'
BAD_LENGTH = 'fd42:1234:5678:401::/65'
DIRECT = 'fd42:1234:5678:500::9'
DIRECT_VIP = 'fd42:1234:5678:500::42/128'
UNRELATED = '2001:db8:ffff::9'
PEERS = {'node-a': LAN + '20', 'node-b': LAN + '21', 'vpn': LAN + 'e101'}


def run(*args: str | bytes | Path) -> str:
    """Run a routing fixture command and return its text output."""
    result = subprocess.run(args, check=False, text=True, capture_output=True, timeout=30)
    if result.returncode:
        msg = f'{args}: {result.stderr[-2000:]}'
        raise RuntimeError(msg)
    return result.stdout


def ns(name: str, *args: str | Path) -> str:
    """Run a routing test command inside the specified network namespace."""
    return run('nsenter', '--net=/run/netns/' + name, '--', *args)


def eventually(check: Callable[[], object], description: str, timeout: int = 45) -> None:
    """Wait for the routing check and report the named condition on timeout."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.25)
    raise AssertionError('Timed out waiting for ' + description)


def scenario() -> dict:
    """Declare BGP peers and the routes each peer is permitted to originate."""
    value = declaration()
    value['services'] = {'dns': {'enabled': False}, 'ntp': {'enabled': False}}
    value['networks']['home']['dhcp4'] = {'enabled': False}
    value['hardware']['interfaces']['guest'] = {
        'name': 'lan.30',
        'match': {'mac': '02:00:00:00:30:01'},
    }
    value['networks']['guest'] = {
        'interface': 'guest',
        'ipv4': '192.168.30.0/24',
        'ipv6': {'subnet_id': 30, 'gua': False},
    }
    value['groups'].update(work_a=[WORK_A], work_b=[WORK_B], vips=['fd42:1234:5678:610::/120'])
    bgp = value['routing']['bgp']
    groups = bgp['peer_groups']
    del groups['nodes']
    for name, workload in [('node-a', 'work_a'), ('node-b', 'work_b')]:
        groups[name] = {
            'remote_asn': 64521,
            'hold_seconds': 9,
            'peers': {name: PEERS[name]},
            'import': [
                {'group': workload, 'purpose': 'network', 'exact': True, 'fallback': 'bgp_only'},
                {
                    'group': 'vips',
                    'purpose': 'service',
                    'prefix_length': 128,
                    'fallback': 'bgp_only',
                },
            ],
        }
    value['groups']['direct_vip'] = [DIRECT_VIP]
    groups['node-a']['import'].append(
        {'group': 'direct_vip', 'purpose': 'service', 'exact': True, 'fallback': 'routing_table'}
    )
    groups['vpn'].pop('services')
    groups['vpn']['import'][0]['fallback'] = 'bgp_only'
    bgp['import_ownership'] = [
        {'prefix': WORK_A, 'origins': [PEERS['node-a']]},
        {'prefix': WORK_B, 'origins': [PEERS['node-b']]},
        {'prefix': VIP, 'origins': [PEERS['node-a'], PEERS['node-b']]},
        {'prefix': OUTSIDE, 'origins': []},
        {'prefix': VPN, 'origins': [groups['vpn']['dynamic']['range']]},
    ]
    return value


def connect_peers() -> None:
    """Connect the router and its fixture peers on the synthetic LAN."""
    ns('router', 'ip', 'link', 'add', 'lan', 'type', 'bridge')
    for index, (name, address) in enumerate(PEERS.items()):
        port = 'port' + str(index)
        ns(
            'router',
            'ip',
            'link',
            'add',
            port,
            'type',
            'veth',
            'peer',
            'name',
            'eth0',
            'netns',
            name,
        )
        ns('router', 'ip', 'link', 'set', port, 'master', 'lan')
        ns('router', 'ip', 'link', 'set', port, 'up')
        ns(name, 'ip', '-6', 'addr', 'add', address + '/64', 'dev', 'eth0', 'nodad')
        ns(name, 'ip', 'link', 'set', 'eth0', 'up')
    ns('router', 'ip', 'link', 'set', 'lan', 'up')
    ns('router', 'ip', '-6', 'addr', 'add', LAN + '1/64', 'dev', 'lan', 'nodad')


def vty(directory: Path, *commands: str) -> str:
    """Issue commands through the fixture BGP daemon's local control socket."""
    output = ''
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(str(directory / 'bgpd.vty'))
        for command in ('enable', *commands):
            client.sendall(command.encode() + b'\0')
            reply = b''
            while len(reply) < VTY_TRAILER_BYTES or reply[-VTY_TRAILER_BYTES:-1] != b'\0\0\0':
                chunk = client.recv(65536)
                check_fixture(chunk, 'FRR control socket closed.')
                reply += chunk
            message, status = reply[:-VTY_TRAILER_BYTES], reply[-1]
            if status != 0:
                raise AssertionError((command, message, status))
            output += message.decode()
    return output


def peer_config(name: str, password: str) -> str:
    """Render the BGP configuration for a test peer and its optional password."""
    vpn = name == 'vpn'
    announcements = (
        [VPN, 'fd42:9876:5432:1::/64'] if vpn else [WORK_A, WORK_B, VIP, DIRECT_VIP, BAD_LENGTH]
    )
    router = LAN + '1'
    return '\n'.join(
        [
            'frr defaults traditional',
            f'hostname {name}',
            f'router bgp {64522 if vpn else 64521}',
            ' bgp router-id 192.0.2.' + str(20 + list(PEERS).index(name)),
            ' no bgp default ipv4-unicast',
            ' no bgp ebgp-requires-policy',
            ' no bgp network import-check',
            f' neighbor {router} remote-as 64520',
            f' neighbor {router} timers 3 9',
            f' neighbor {router} timers connect 1',
            f' neighbor {router} update-source {PEERS[name]}',
            *([f' neighbor {router} password {password}'] if vpn else []),
            ' address-family ipv6 unicast',
            f'  neighbor {router} activate',
            *('  network ' + p for p in [*announcements, OUTSIDE, '::/0']),
            ' exit-address-family',
            '',
        ]
    )


def _route_to(address: str) -> str | None:
    result = subprocess.run(
        [
            '/usr/bin/nsenter',
            '--net=/run/netns/router',
            '--',
            'ip',
            '-6',
            '-j',
            'route',
            'get',
            address,
        ],
        check=False,
        text=True,
        capture_output=True,
        timeout=10,
    )
    if result.returncode:
        if 'No route to host' not in result.stderr:
            raise AssertionError((address, result.stderr))
        return 'unreachable'
    row = json.loads(result.stdout)[0]
    return row.get('gateway', row['dev'])


def _lookup(prefix: str, allowed: list[str]) -> None:
    network = ipaddress.ip_network(prefix)
    address = (
        network.network_address
        if isinstance(network, ipaddress.IPv6Network) and network.num_addresses == 1
        else network.network_address + 9
    )
    eventually(
        lambda: _route_to(str(address)) in allowed,
        f'kernel lookup of {address} in {allowed}',
    )


def _check_routes(imported_routes_ready: Callable, work: Path, router: str) -> None:
    expected = {'node-a': {WORK_A, VIP, DIRECT_VIP}, 'node-b': {WORK_B, VIP}, 'vpn': {VPN}}
    for name, prefixes in expected.items():
        eventually(
            partial(imported_routes_ready, name, prefixes),
            name + ' import policy',
        )
        peer = work / (name + '-bgpd')
        exported = json.loads(vty(peer, f'show bgp ipv6 unicast neighbors {LAN}1 routes json'))
        if exported.get('routes'):
            raise AssertionError((name, exported))
        remote_info = json.loads(vty(peer, f'show bgp neighbors {LAN}1 json'))[LAN + '1']
        local_info = json.loads(vty(router, f'show bgp neighbors {PEERS[name]} json'))[PEERS[name]]
        remote_gr = remote_info['gracefulRestartInfo']
        local_gr = local_info['gracefulRestartInfo']
        check_fixture(
            remote_gr['nBit'] is False and local_gr['nBit'] is True,
            (
                remote_gr,
                local_gr,
            ),
        )
    _lookup(WORK_A, [PEERS['node-a']])
    _lookup(DIRECT_VIP, [PEERS['node-a']])
    _lookup(WORK_B, [PEERS['node-b']])
    _lookup(VPN, [PEERS['vpn']])
    _lookup(VIP, [PEERS['node-a'], PEERS['node-b']])


def _announce_prefix(work: Path, name: str, prefix: str, *, enabled: bool) -> None:
    peer = work / (name + '-bgpd')
    asn = 64522 if name == 'vpn' else 64521
    vty(
        peer,
        'configure terminal',
        f'router bgp {asn}',
        'address-family ipv6 unicast',
        ('network ' if enabled else 'no network ') + prefix,
        'end',
    )


def _check_pinned_sessions(router: str) -> dict:
    return {
        name: json.loads(vty(router, f'show bgp neighbors {PEERS[name]} json'))[PEERS[name]][
            'connectionsEstablished'
        ]
        for name in ('node-a', 'node-b')
    }


def _prepare_routing_environment(
    appliance: Path, *, systemd: bool
) -> tuple[dict, list, dict, list, list]:
    check_fixture(os.geteuid() == 0 and socket.if_nameindex() == [(1, 'lo')])
    if systemd:
        check_fixture(Path('/proc/1/comm').read_text().strip() == 'systemd')
        check_fixture(not Path('/usr/share/lanrith/installed.json').exists())
        check_fixture(
            not appliance
            or (
                appliance.is_mount()
                and (appliance / 'usr/share/lanrith/platform-version').is_file()
            )
        )
    else:
        mapped_root = Path('/proc/self/uid_map').read_text().splitlines()[0].split()
        check_fixture(
            Path('/run/.containerenv').exists()
            or (mapped_root[0] == '0' and int(mapped_root[1]) > 0)
        )
    package = ['chroot', str(appliance)] if appliance else []
    files = config.render(scenario())
    children, streams, namespaces = {}, [], []
    return files, package, children, streams, namespaces


def _stage_routing_package(
    appliance: Path, mounts: ExitStack, *, systemd: bool, work: Path
) -> tuple[str, str]:
    if appliance:
        check_fixture(systemd)
        for name in ('tmp', 'run', 'proc', 'sys', 'dev'):
            target = str(appliance / name)
            if name in ('tmp', 'run'):
                run('mount', '-t', 'tmpfs', 'tmpfs', target)
            else:
                run('mount', '--bind', '/' + name, target)
            mounts.callback(run, 'umount', target)
        target = appliance / str(work).lstrip('/')
        target.mkdir()
        run('mount', '--bind', str(work), str(target))
        mounts.callback(run, 'umount', str(target))
        run('chroot', str(appliance), 'install', '-d', '-o', 'frr', '-g', 'frr', '/run/frr')
        for binary in ('bgpd', 'zebra'):
            path = appliance / 'usr/lib/frr' / binary
            sys.stdout.write(f'{binary!s} {hashlib.sha256(path.read_bytes()).hexdigest()!s}\n')
            sys.stdout.flush()
    elif systemd:
        sys.stdout.write(f'FRR package {run("dpkg-query", "-W", "-f", "${Version}", "frr")!s}\n')
        sys.stdout.flush()
    credential_dir = work / 'credentials'
    credential_dir.mkdir(mode=0o700)
    password = secrets.token_hex(16)
    (credential_dir / 'vpn_bgp').write_text(password)
    (credential_dir / 'vpn_bgp').chmod(0o600)
    value = scenario()
    value['credentials'] = {'vpn_bgp': {'file': str(credential_dir / 'vpn_bgp')}}
    base = work / 'base.tar'
    base.touch()
    build.assembly(value, base, work / 'image', version='0.1.0', sequence=1)
    router_config = (work / 'image/mkosi.extra/etc/frr/frr.conf').read_text()
    return password, router_config


def _create_routing_networks(namespaces: list, *, systemd: bool) -> None:
    for name in ('router', *PEERS, 'wrong'):
        if name == 'router' and systemd:
            run('ip', 'netns', 'attach', name, str(os.getpid()))
        else:
            run('ip', 'netns', 'add', name)
        namespaces.append(name)
        ns(name, 'ip', 'link', 'set', 'lo', 'up')
    connect_peers()
    ns(
        'router',
        'ip',
        'link',
        'add',
        'lan.30',
        'type',
        'veth',
        'peer',
        'name',
        'eth0',
        'netns',
        'wrong',
    )
    ns('router', 'ip', 'link', 'set', 'lan.30', 'up')
    ns(
        'router',
        'ip',
        '-6',
        'addr',
        'add',
        'fd42:1234:5678:1e::1/64',
        'dev',
        'lan.30',
        'nodad',
    )
    ns('wrong', 'ip', 'link', 'set', 'eth0', 'up')
    ns(
        'wrong',
        'ip',
        '-6',
        'addr',
        'add',
        'fd42:1234:5678:1e::20/64',
        'dev',
        'eth0',
        'nodad',
    )
    ns('router', 'ip', 'link', 'add', 'wan', 'type', 'dummy')
    ns('router', 'ip', 'link', 'set', 'wan', 'up')
    ns('router', 'ip', '-6', 'addr', 'add', '2001:db8:1::1/64', 'dev', 'wan', 'nodad')
    ns('router', 'ip', '-6', 'route', 'add', 'default', 'dev', 'wan')
    ns('router', 'ip', '-6', 'route', 'add', 'fd42:1234:5678:500::/64', 'dev', 'lan')


def _install_routing_rules(files: dict, *, systemd: bool, work: Path, package: list) -> None:
    fallback = 'etc/systemd/network/10-bgp-fallback.network'
    if systemd:
        for path in (fallback, 'etc/systemd/networkd.conf.d/60-lanrith-route-owners.conf'):
            dest = Path('/') / path
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_text(files[path])
        run('systemctl', 'start', 'systemd-networkd')
    else:
        for section in files[fallback].split('[Route]')[1:]:
            route = dict(line.split('=', 1) for line in section.strip().splitlines())
            ns(
                'router',
                'ip',
                '-6',
                'route',
                'add',
                route['Type'],
                route['Destination'],
                'proto',
                'static',
                'metric',
                route['Metric'],
            )
    firewall = work / 'router.nft'
    firewall.write_text(files['etc/nftables.conf'])
    ns('router', *package, '/usr/sbin/nft', '-f', str(firewall))


def _check_prefix_withdrawals(established: Callable, work: Path) -> None:
    for name, prefix in [('node-a', WORK_A), ('vpn', VPN), ('node-a', DIRECT_VIP)]:
        _announce_prefix(work, name, prefix, enabled=False)
        _lookup(prefix, ['lan'] if prefix == DIRECT_VIP else ['unreachable'])
        _lookup(WORK_B, [PEERS['node-b']])
        check_fixture(
            established(name) and _route_to(DIRECT) == 'lan' and _route_to(UNRELATED) == 'wan'
        )
        _announce_prefix(work, name, prefix, enabled=True)
        _lookup(prefix, [PEERS[name]])
    _announce_prefix(work, 'node-a', VIP, enabled=False)
    _lookup(VIP, [PEERS['node-b']])
    _announce_prefix(work, 'node-b', VIP, enabled=False)
    _lookup(VIP, ['unreachable'])
    _announce_prefix(work, 'node-a', VIP, enabled=True)
    _lookup(VIP, [PEERS['node-a']])
    _announce_prefix(work, 'node-b', VIP, enabled=True)


def _check_failed_peer(stop: Callable, start: Callable, established: Callable) -> None:
    stop('vpn')
    _lookup(VPN, ['unreachable'])
    start('vpn', 'bgpd', peer_config('vpn', 'wrong-test-password'))
    eventually(
        lambda: 'e101' in ns('vpn', 'ss', '-H', '-nt', 'state', 'syn-sent'),
        'fresh connection with the retired key',
    )
    check_fixture(not established('vpn'))
    _lookup(WORK_A, [PEERS['node-a']])
    _lookup(DIRECT_VIP, [PEERS['node-a']])
    _lookup(WORK_B, [PEERS['node-b']])


def _check_closed_routing_policy(stop: Callable) -> None:
    program = (
        'import socket,sys;s=socket.socket(socket.AF_INET6);s.settimeout(.5)\n'
        'try:s.connect(("fd42:1234:5678:1e::1",179))\n'
        'except OSError:sys.exit(10)\n'
    )
    result = subprocess.run(
        ['/usr/bin/nsenter', '--net=/run/netns/wrong', '--', 'python3', '-c', program],
        check=False,
    )
    check_fixture(result.returncode == PROBE_DENIED, 'Undeclared peer reached BGP.')
    stop('router')


@dataclass
class _RoutingDaemons:
    """Manage the routing processes, logs and namespaces for one qualification."""

    work: Path
    package: list
    children: dict
    streams: list
    namespaces: list

    def start(self, name: str, binary: str, contents: str) -> Path:
        directory = self.work / (name + '-' + binary)
        directory.mkdir(exist_ok=True)
        directory.chmod(0o777)
        (directory / (binary + '.vty')).unlink(missing_ok=True)
        path = directory / 'daemon.conf'
        path.write_text(contents)
        log = (directory / 'daemon.log').open('a')
        self.streams.append(log)
        args = [
            'nsenter',
            '--net=/run/netns/' + name,
            '--',
            *self.package,
            '/usr/lib/frr/' + binary,
            '-f',
            str(path),
            '-i',
            str(directory / 'pid'),
            '--vty_socket',
            str(directory),
            '-z',
            str(self.work / (name + '-zebra') / 'zserv.api'),
            '-A',
            '127.0.0.1',
            '--limit-fds',
            '1024',
        ]
        if name != 'router':
            args += ['-S', '-Z']
        child = self.children[name, binary] = subprocess.Popen(args, stdout=log, stderr=log)
        eventually(
            lambda: (directory / (binary + '.vty')).exists() or child.poll() is not None,
            name + ' ' + binary,
        )
        if child.poll() is not None:
            raise AssertionError((directory / 'daemon.log').read_text())
        return directory

    def stop(self, name: str) -> None:
        child = self.children.pop((name, 'bgpd'))
        child.terminate()
        child.wait(timeout=10)

    @contextmanager
    def running(self) -> Iterator[None]:
        try:
            yield
        except BaseException:
            for path in self.work.glob('*/daemon.log'):
                sys.stdout.write(f'{path.parent.name!s} {path.read_text()[-1500:]!s}\n')
            sys.stdout.write(f'Kernel routes {ns("router", "ip", "-6", "route")!s}\n')
            raise
        finally:
            for child in reversed(list(self.children.values())):
                child.terminate()
            for child in self.children.values():
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            for stream in self.streams:
                stream.close()
            for name in reversed(self.namespaces):
                run('ip', 'netns', 'del', name)


def qualify(appliance: Path, *, systemd: bool) -> None:
    """Exercise the declared routing relationships against the fixture BGP daemons."""
    files, package, children, streams, namespaces = _prepare_routing_environment(
        appliance, systemd=systemd
    )
    with tempfile.TemporaryDirectory(prefix='routing.') as temporary, ExitStack() as mounts:
        work = Path(temporary)
        work.chmod(0o755)
        password, router_config = _stage_routing_package(
            appliance, mounts, systemd=systemd, work=work
        )

        daemons = _RoutingDaemons(work, package, children, streams, namespaces)

        def imported(name: str) -> set:
            output = vty(router, 'show bgp ipv6 unicast neighbors ' + PEERS[name] + ' routes json')
            return set(json.loads(output).get('routes', {}))

        def established(name: str) -> bool:
            peers = json.loads(vty(router, 'show bgp ipv6 unicast summary json')).get('peers', {})
            return peers.get(PEERS[name], {}).get('state') == 'Established'

        def imported_routes_ready(name: str, expected: set[str]) -> bool:
            return established(name) and imported(name) == expected

        with daemons.running():
            _create_routing_networks(namespaces, systemd=systemd)
            _install_routing_rules(files, systemd=systemd, work=work, package=package)
            for prefix in (WORK_A, WORK_B, VIP, VPN):
                _lookup(prefix, ['unreachable'])
            check_fixture(_route_to(UNRELATED) == 'wan' and _route_to(DIRECT) == 'lan')
            daemons.start('router', 'zebra', 'hostname synthetic-router\n')
            router = daemons.start('router', 'bgpd', router_config)
            for name in PEERS:
                daemons.start(name, 'bgpd', peer_config(name, password))
            _check_routes(imported_routes_ready, work, router)
            sys.stdout.write(
                'Three sessions established, router N-bit clear, peer N-bit set; exclusive '
                'and shared routes match.\n'
            )
            sys.stdout.flush()
            _check_prefix_withdrawals(established, work)

            before = _check_pinned_sessions(router)
            if systemd:
                run('systemctl', 'restart', 'systemd-networkd')
                _check_routes(imported_routes_ready, work, router)

            # A change at a single peer must preserve the other established routes.
            _check_failed_peer(daemons.stop, daemons.start, established)
            daemons.stop('vpn')
            daemons.start('vpn', 'bgpd', peer_config('vpn', password))
            _check_routes(imported_routes_ready, work, router)

            check_fixture(
                _check_pinned_sessions(router) == before,
                'An unrelated pinned BGP session restarted.',
            )

            _check_closed_routing_policy(daemons.stop)
            for prefix in (WORK_A, WORK_B, VIP, VPN):
                _lookup(prefix, ['unreachable'])
            router = daemons.start('router', 'bgpd', router_config)
            _check_routes(imported_routes_ready, work, router)
            ns('router', 'ip', 'link', 'set', 'lan', 'down')
            for prefix in (WORK_A, WORK_B, VIP, VPN):
                _lookup(prefix, ['unreachable'])
            check_fixture(_route_to(UNRELATED) == 'wan')
            sys.stdout.write(
                'Ordinary withdrawals, independent peer loss, MD5 rejection, default and '
                'direct fallback, and router restart passed.\n'
            )
            sys.stdout.flush()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(__doc__)
    parser.add_argument('--systemd', action='store_true')
    parser.add_argument('--appliance-root', type=Path)
    args = parser.parse_args()
    qualify(args.appliance_root, systemd=args.systemd)
