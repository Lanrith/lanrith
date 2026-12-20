#!/usr/bin/env python3
"""Exercise core service isolation in a disposable container with no network.

Run with NET_ADMIN and SYS_ADMIN in a rootless container. Refuse an existing
network topology; never use this fixture on a router or the controller host.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.compiler.translation import tun_policy
from lanrith.runtime.network import service_runtime
from tests.support.checks import check_fixture
from tests.support.network.intent import minimal
from tests.support.network.service_plane import stage_network_commands

if TYPE_CHECKING:
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


def run(
    *argv: str | bytes | Path, check: bool = False, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a platform fixture command with captured text diagnostics."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=20, check=check, **kwargs)
    if result.returncode:
        raise RuntimeError(str(argv[:2]) + ': ' + result.stderr)
    return result


def ns(name: str, *argv: str) -> subprocess.CompletedProcess:
    """Invoke a command inside the named platform fixture namespace."""
    return run('nsenter', '--net=/run/netns/' + name, '--', *argv)


class _ProbeSocket(NamedTuple):
    """Transport and source binding of the fixture connection."""

    protocol: str = 'tcp'
    user: str = ''
    source: str = ''
    source_port: int = 0


_PROBE_SOCKET_DEFAULTS = _ProbeSocket()


def probe(
    namespace: str,
    address: str,
    port: int,
    *,
    connection: _ProbeSocket = _PROBE_SOCKET_DEFAULTS,
    allowed: bool,
) -> None:
    """Check the expected connectivity between a namespace client and its endpoint."""
    program = """
import socket, sys, os, pwd

address, port, protocol, user, source, source_port = sys.argv[1:]
if user:
    account = pwd.getpwnam(user)
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
s = socket.socket(
    socket.AF_INET6 if ':' in address else socket.AF_INET,
    socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM,
)
s.settimeout(0.4)
try:
    if source:
        s.bind((source, int(source_port)))
    s.connect((address, int(port)))
    if protocol == 'udp':
        s.send(b'test')
    s.recv(256)
except OSError:
    sys.exit(10)
"""
    result = subprocess.run(
        [
            '/usr/bin/nsenter',
            '--net=/run/netns/' + namespace,
            '--',
            'python3',
            '-c',
            program,
            address,
            str(port),
            connection.protocol,
            connection.user,
            connection.source,
            str(connection.source_port),
        ],
        check=False,
        timeout=3,
        capture_output=True,
    )
    if (result.returncode == 0) != allowed or result.returncode not in (0, 10):
        sys.stdout.write(str(run('ip', '-j', 'route').stdout) + '\n')
        sys.stdout.write(str(ns('lanrith-services', 'ip', '-j', 'route').stdout) + '\n')
        sys.stdout.write(str(ns('lanrith-services', 'ss', '-lnptu').stdout) + '\n')
        sys.stdout.write(str(run('ip', '-j', 'neigh').stdout) + '\n')
        sys.stdout.write(str(ns('lanrith-services', 'ip', '-j', 'neigh').stdout) + '\n')
        msg = (
            f'Unexpected {namespace} {address} {connection.protocol}/{port} '
            f'result: {result.returncode}'
        )
        raise AssertionError(msg)


SERVER = """
import selectors, socket, sys

s = selectors.DefaultSelector()
for target in sys.argv[1:]:
    family = socket.AF_INET6 if ':' in target else socket.AF_INET
    for port in (53, 123, 8443):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            sock = socket.socket(family, kind)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((target, port))
            if kind == socket.SOCK_STREAM:
                sock.listen()
            sock.setblocking(False)
            s.register(sock, selectors.EVENT_READ, kind)
while True:
    for key, _ in s.select():
        if key.data == socket.SOCK_STREAM:
            c, _ = key.fileobj.accept()
            c.sendall(b'ok')
            c.close()
        else:
            data, a = key.fileobj.recvfrom(256)
            key.fileobj.sendto(b'ok', a)
"""


DHCP_CLIENT = r"""
import json, socket, struct, sys, time

mode = sys.argv[1]
gateway = sys.argv[2] if len(sys.argv) > 2 else '192.168.10.1'
addresses = (
    set(sys.argv[3:])
    if len(sys.argv) > 3
    else {'192.168.10.100', '192.168.10.101', '192.168.10.104', '192.168.10.105'}
)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'eth0\0')
s.bind(('', 68))
# An unconfigured DHCP client receives packets below the IPv4 address filter.
receiver = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
receiver.bind(('eth0', 0))


def exchange(index, kind, requested=None, server=None):
    xid = 0x70680000 + index * 10 + kind
    mac = bytes([2, 0, 0, 0, 1, index])
    packet = struct.pack(
        '!BBBBIHH4s4s4s4s16s64s128s',
        1,
        1,
        6,
        0,
        xid,
        0,
        0x8000,
        bytes(4),
        bytes(4),
        bytes(4),
        bytes(4),
        mac,
        bytes(64),
        bytes(128),
    )
    packet += bytes([99, 130, 83, 99, 53, 1, kind, 61, 7, 1]) + mac
    packet += bytes([55, 5, 1, 3, 6, 42, 51])
    if requested:
        packet += bytes([50, 4]) + socket.inet_aton(requested)
    if server:
        packet += bytes([54, 4]) + server
    packet += bytes([255])
    s.sendto(packet, ('255.255.255.255', 67))
    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline:
        receiver.settimeout(deadline - time.monotonic())
        try:
            frame, _ = receiver.recvfrom(4096)
        except TimeoutError:
            return None
        if len(frame) < 42 or frame[12:14] != b'\x08\x00' or frame[23] != 17:
            continue
        offset = 14 + (frame[14] & 15) * 4
        if frame[offset + 2 : offset + 4] != struct.pack('!H', 68):
            continue
        reply = frame[offset + 8 :]
        if len(reply) < 240 or reply[0] != 2 or reply[4:8] != struct.pack('!I', xid):
            continue
        assert reply[236:240] == bytes([99, 130, 83, 99])
        options = {}
        offset = 240
        while offset < len(reply):
            code = reply[offset]
            offset += 1
            if code == 255:
                break
            if code == 0:
                continue
            size = reply[offset]
            offset += 1
            options[code] = reply[offset : offset + size]
            offset += size
        return socket.inet_ntoa(reply[16:20]), options
    if mode == 'deny':
        return None
    raise AssertionError('No DHCP response')


if mode == 'deny':
    assert exchange(1, 1) is None
else:
    result = []
    for index in range(1, len(addresses) + 1):
        offer = exchange(index, 1)
        assert offer is not None
        address, options = offer
        assert options[53] == bytes([2])
        answer = exchange(index, 3, address, options[54])
        assert answer is not None
        leased, options = answer
        assert leased == address and options[53] == bytes([5])
        expected = {
            1: '255.255.255.0',
            3: gateway,
            6: '10.255.254.10',
            42: '10.255.254.40',
        }
        for code, target in expected.items():
            assert options[code] == socket.inet_aton(target), (code, options)
        assert 0 < struct.unpack('!I', options[51])[0] <= 3600
        result.append(address)
    assert set(result) == addresses
    assert exchange(len(addresses) + 1, 1) is None, (
        'DHCP allocated outside its exhausted pools'
    )
    print(json.dumps(result))
"""


def _service_plane_declaration(args: argparse.Namespace) -> dict:
    value = minimal()
    value['uplink'] = {
        'interface': 'wan',
        'ipv4': {'address': '198.51.100.1/24', 'gateway': '198.51.100.2'},
        'ipv6': 'disabled',
    }
    value['services'] = {'ntp': {'upstreams': ['198.51.100.2']}}
    value['networks']['home']['ipv6'] = {'subnet_id': 16, 'ra': False, 'gua': False}
    if args.gua:
        value['uplink']['ipv6'] = {
            'address': '2001:db8:200::2/48',
            'gateway': '2001:db8:200::1',
            'downstream_prefix': '2001:db8:200::/48',
            'delivery': 'on_link',
        }
        value['networks']['home']['ipv6']['gua'] = True
        value['networks']['home']['ipv6_delivery'] = 'local'
    value['networks']['home']['dhcp4']['pools'] = [
        '192.168.10.100-192.168.10.101',
        '192.168.10.104-192.168.10.105',
    ]
    value['hardware']['interfaces']['guest'] = {'match': {'mac': '02:00:00:00:02:01'}}
    value['networks']['guest'] = {
        'interface': 'guest',
        'ipv4': '172.20.0.0/24',
        'dns': False,
        'ntp': False,
    }
    return config.normalize(value)


def _assemble_service_plane(files: dict, root: Path, value: dict, args: argparse.Namespace) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    base = root / 'base.tar'
    base.write_bytes(b'synthetic-assembly-input')
    build.assembly(
        value,
        base,
        root / 'assembly',
        version='0.1.0',
        sequence=9,
        access_backend=args.access_backend,
    )
    compiled = root / 'assembly/mkosi.extra'
    Path('/etc/lanrith').mkdir(exist_ok=True)
    Path('/etc/lanrith/services.nft').write_text(files['etc/lanrith/services.nft'])
    return compiled


def _configure_service_interfaces(root: Path, args: argparse.Namespace) -> None:
    for name, router, client in (
        ('lan', '192.168.10.1/24', '192.168.10.2/24'),
        ('guest', '172.20.0.1/24', '172.20.0.2/24'),
        ('wan', '198.51.100.1/24', '198.51.100.2/24'),
    ):
        run('ip', 'netns', 'add', name + '-test')
        run(
            'ip',
            'link',
            'add',
            name,
            'type',
            'veth',
            'peer',
            'name',
            'eth0',
            'netns',
            name + '-test',
        )
        run('ip', 'address', 'add', router, 'dev', name)
        run('ip', 'link', 'set', name, 'up')
        ns(name + '-test', 'ip', 'address', 'add', client, 'dev', 'eth0')
        ns(name + '-test', 'ip', 'link', 'set', 'eth0', 'up')
        ns(name + '-test', 'ip', 'link', 'set', 'lo', 'up')
        ns(name + '-test', 'ip', 'route', 'add', 'default', 'via', router.split('/')[0])
    run('ip', '-6', 'address', 'add', 'fd42:1234:5678:10::1/64', 'dev', 'lan', 'nodad')
    ns(
        'lan-test',
        'ip',
        '-6',
        'address',
        'add',
        'fd42:1234:5678:10::2/64',
        'dev',
        'eth0',
        'nodad',
    )
    ns('lan-test', 'ip', '-6', 'route', 'add', 'default', 'via', 'fd42:1234:5678:10::1')
    run('ip', '-4', 'route', 'add', 'default', 'via', '198.51.100.2', 'dev', 'wan')
    if args.gua:
        run('ip', '-6', 'address', 'add', '2001:db8:200:10::1/64', 'dev', 'lan', 'nodad')
        ns(
            'lan-test',
            'ip',
            '-6',
            'address',
            'add',
            '2001:db8:200:10::2/64',
            'dev',
            'eth0',
            'nodad',
        )
        run('ip', '-6', 'address', 'add', '2001:db8:200::2/48', 'dev', 'wan', 'nodad')
        ns(
            'wan-test',
            'ip',
            '-6',
            'address',
            'add',
            '2001:db8:200::1/48',
            'dev',
            'eth0',
            'nodad',
        )
        run('ip', '-6', 'route', 'add', 'default', 'via', '2001:db8:200::1', 'dev', 'wan')
    # The isolated runner may be a fresh VM instead of a preconfigured container.
    run('sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1')
    check_fixture(run('sysctl', '-n', 'net.ipv4.ip_forward').stdout.strip() == '1')
    check_fixture(run('sysctl', '-n', 'net.ipv6.conf.all.forwarding').stdout.strip() == '1')
    run('nft', '--check', '-f', str(root / 'etc/nftables.conf'))
    run('nft', '-f', str(root / 'etc/nftables.conf'))


def _check_runtime_configuration(root: Path, compiled: Path, checks: list) -> None:
    owner_input = root / 'owner.yaml'
    owner_input.write_text('schema: 1\n')
    owner_input.unlink()
    run(
        'python3',
        '-I',
        '-S',
        '-c',
        """
import importlib, json, pathlib, sys

sys.path.insert(0, sys.argv[1])
for path in pathlib.Path(sys.argv[1], 'lanrith').rglob('*.py'):
    name = '.'.join(path.relative_to(sys.argv[1]).with_suffix('').parts)
    importlib.import_module(name.removesuffix('.__init__'))
assert not any(name == 'yaml' or name.startswith('yaml.') for name in sys.modules)
assert not any(
    name in sys.modules
    for name in ('lanrith.compiler.render', 'lanrith.compiler.intent', 'lanrith.build.assembly')
)
import runpy
probe = runpy.run_path(sys.argv[3])

# This preliminary stage has only built the interfaces. The systemd guest
# exercises the complete acceptance decision with named, Unbound and Kea.
plan = json.loads(pathlib.Path(sys.argv[2]).read_bytes())
for interface in plan['interfaces']:
    probe['check_interface'](interface, lambda args, label: probe['command'](args))
""",
        str(compiled / 'usr/lib/lanrith'),
        str(compiled / 'usr/share/lanrith/health.json'),
        str(Path(__file__).resolve().parents[1] / 'boot/boot_health.py'),
    )
    checks.append(
        'installed boot runtime imports and inspects real gateways without source YAML or compiler'
    )

    run('unbound-checkconf', str(root / 'etc/unbound/unbound.conf.d/lanrith.conf'))
    run('kea-dhcp4', '-t', str(root / 'etc/kea/kea-dhcp4.conf'))
    run('chronyd', '-p', '-f', str(root / 'etc/chrony/chrony.conf'))
    checks.append('Unbound Kea and Chrony native parsers')


def _check_service_admission(plane: dict, checks: list) -> None:
    for target in plane['endpoints']['dns']:
        probe('lan-test', target, 53, allowed=True)
        probe('lan-test', target, 53, allowed=True, connection=_ProbeSocket(protocol='udp'))
        probe('lan-test', target, 8443, allowed=False)
    for target in plane['endpoints']['ntp']:
        probe('lan-test', target, 123, allowed=True, connection=_ProbeSocket(protocol='udp'))
    probe('guest-test', plane['endpoints']['dns'][0], 53, allowed=False)
    probe(
        'guest-test',
        plane['endpoints']['ntp'][0],
        123,
        allowed=False,
        connection=_ProbeSocket(protocol='udp'),
    )
    probe('wan-test', plane['endpoints']['dns'][0], 53, allowed=False)
    probe('lan-test', '192.168.10.1', 53, allowed=False)
    checks.append('dual-stack services allowed; disabled LAN and WAN denied; extra ports denied')


def _check_service_egress(plane: dict, checks: list) -> None:
    time.sleep(0.2)
    probe(
        plane['namespace'],
        '198.51.100.2',
        53,
        allowed=True,
        connection=_ProbeSocket(user='unbound', source=plane['endpoints']['dns'][0]),
    )
    probe(
        plane['namespace'],
        '198.51.100.2',
        53,
        allowed=False,
        connection=_ProbeSocket(user='nobody', source=plane['endpoints']['dns'][0]),
    )
    probe(
        plane['namespace'],
        '198.51.100.2',
        53,
        allowed=False,
        connection=_ProbeSocket(user='unbound', source=plane['endpoints']['ntp'][0]),
    )

    probe(
        plane['namespace'],
        '198.51.100.2',
        53,
        allowed=True,
        connection=_ProbeSocket(
            protocol='udp',
            user='unbound',
            source=plane['endpoints']['dns'][0],
            source_port=49555,
        ),
    )
    for other in ('nobody', '_chrony'):
        probe(
            plane['namespace'],
            '198.51.100.2',
            53,
            allowed=False,
            connection=_ProbeSocket(
                protocol='udp',
                user=other,
                source=plane['endpoints']['dns'][0],
                source_port=49555,
            ),
        )
    probe(
        plane['namespace'],
        '198.51.100.2',
        123,
        allowed=True,
        connection=_ProbeSocket(
            protocol='udp',
            user='_chrony',
            source=plane['endpoints']['ntp'][0],
            source_port=49556,
        ),
    )
    probe(
        plane['namespace'],
        '198.51.100.2',
        123,
        allowed=False,
        connection=_ProbeSocket(
            protocol='udp',
            user='unbound',
            source=plane['endpoints']['ntp'][0],
            source_port=49556,
        ),
    )
    checks.append(
        'fresh and established socket traffic requires the package account and its '
        'assigned source; other users cannot reuse an admitted UDP tuple'
    )


def _check_live_unbound(root: Path, plane: dict, processes: list, checks: list) -> None:
    dns_path = root / 'etc/unbound/unbound.conf.d/lanrith.conf'
    dns_path.write_text(
        dns_path.read_text()
        + '  local-zone: "phase-b.test." static\n  local-data: "phase-b.test. A '
        '192.0.2.90"\n'
    )
    daemon = subprocess.Popen(
        [
            '/usr/bin/nsenter',
            '--net=/run/netns/' + plane['namespace'],
            '--',
            'unbound',
            '-d',
            '-p',
            '-c',
            str(dns_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    processes.append(daemon)
    time.sleep(0.4)
    for target in plane['endpoints']['dns']:
        answer = ns(
            'lan-test',
            'dig',
            '+time=1',
            '+tries=1',
            '+short',
            '@' + target,
            'phase-b.test',
            'A',
        ).stdout.strip()
        check_fixture(answer == '192.0.2.90', answer)
    checks.append('real Unbound answers through all managed addresses')


def _check_live_chrony(root: Path, plane: dict, processes: list, checks: list) -> None:
    resolver_path = root / 'etc/lanrith/chrony-resolv.conf'
    resolver_path.write_text(resolver_path.read_text() + 'options timeout:1 attempts:1\n')
    resolver_probe = """
import os, pwd, socket, subprocess, sys

subprocess.run(['mount', '--bind', sys.argv[1], '/etc/resolv.conf'], check=True)
account = pwd.getpwnam('_chrony')
os.setgroups([])
os.setgid(account.pw_gid)
os.setuid(account.pw_uid)
addresses = socket.getaddrinfo('phase-b.test', 123, socket.AF_INET, socket.SOCK_DGRAM)
assert addresses and {item[4][0] for item in addresses} == {'192.0.2.90'}
"""
    ns(
        plane['namespace'],
        'unshare',
        '--mount',
        '--propagation',
        'private',
        'python3',
        '-c',
        resolver_probe,
        str(resolver_path),
    )
    checks.append(
        'the NTP package account resolves pool names through its generated private resolver'
    )
    chrony = subprocess.Popen(
        [
            '/usr/bin/nsenter',
            '--net=/run/netns/' + plane['namespace'],
            '--',
            'chronyd',
            '-x',
            '-d',
            '-f',
            str(root / 'etc/chrony/chrony.conf'),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    processes.append(chrony)
    time.sleep(0.3)
    ntp_query = """
import socket, sys

address = sys.argv[1]
s = socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(bytes([0x23]) + bytes(47), (address, 123))
response, _ = s.recvfrom(512)
assert len(response) >= 48 and response[0] & 7 == 4
"""
    for target in plane['endpoints']['ntp']:
        ns('lan-test', 'python3', '-c', ntp_query, target)
    checks.append('real Chrony serves its managed addresses with clock control disabled')


def _check_live_kea(root: Path, processes: list, checks: list) -> None:
    ns('lan-test', 'ip', '-4', 'address', 'flush', 'dev', 'eth0')
    ns('lan-test', 'ip', '-4', 'route', 'add', '255.255.255.255/32', 'dev', 'eth0')
    # Package runtime directories normally created during systemd startup.
    Path('/run/kea').mkdir(parents=True, exist_ok=True)
    Path('/var/lib/kea').mkdir(parents=True, exist_ok=True)
    kea_path = str(root / 'etc/kea/kea-dhcp4.conf')
    leases = None
    for _attempt in range(2):
        kea = subprocess.Popen(
            ['/usr/sbin/kea-dhcp4', '-c', kea_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        processes.append(kea)
        time.sleep(0.3)
        if kea.poll() is not None:
            raise AssertionError('Kea did not start: ' + kea.communicate()[0].decode())
        try:
            acquired = json.loads(ns('lan-test', 'python3', '-c', DHCP_CLIENT, 'acquire').stdout)
        except Exception:
            kea.terminate()
            sys.stderr.write(str(kea.communicate(timeout=5)[0].decode()) + '\n')
            raise
        check_fixture(
            not (leases is not None and acquired != leases),
            'DHCP leases changed after a daemon restart',
        )
        leases = acquired
        ns('guest-test', 'python3', '-c', DHCP_CLIENT, 'deny')
        kea.terminate()
        kea.communicate(timeout=5)
        processes.remove(kea)
    checks.append(
        'real DHCP leases include gateway DNS and NTP; pool gaps and leases survive '
        'restart; disabled LAN gets no offer'
    )


def main() -> None:
    """Verify the core services and their isolated networking inside the offline fixture."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gua', action='store_true')
    parser.add_argument('--access-backend', choices=('legacy', 'tun'), default='legacy')
    args = parser.parse_args()
    check_fixture(os.geteuid() == 0)
    check_fixture(
        {item['ifname'] for item in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'},
        'Refusing to use an existing network topology.',
    )
    value = _service_plane_declaration(args)
    files = config.render(value, access_backend=args.access_backend)
    processes = []
    checks = []
    with tempfile.TemporaryDirectory(prefix='phase-b-native.') as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        compiled = _assemble_service_plane(files, root, value, args)
        _configure_service_interfaces(root, args)
        if args.access_backend == 'tun':
            guards = root / 'identity-egress.nft'
            guards.write_text(tun_policy.identity_egress(value))
            run('nft', '-f', str(guards))
        plane = json.loads(files['usr/share/lanrith/service-plane.json'])
        started = False
        try:
            stage_network_commands(plane)
            service_runtime.start(plane)
            started = True
            checks.append('generated namespace and host firewalls loaded')
            # Use only the installed standard-library runtime, after removing a
            # disposable input file. The fixture has no systemd PID 1: unit
            # activation is checked separately; gateway inspection is real ip.
            _check_runtime_configuration(root, compiled, checks)
            # A fixture intentionally offers extra ports on every service endpoint; the firewall
            # must still restrict each managed endpoint and network.
            server = subprocess.Popen(
                [
                    '/usr/bin/nsenter',
                    '--net=/run/netns/' + plane['namespace'],
                    '--',
                    'python3',
                    '-c',
                    SERVER,
                    *[a for addresses in plane['endpoints'].values() for a in addresses],
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            processes.append(server)
            time.sleep(0.2)
            _check_service_admission(plane, checks)
            upstream = subprocess.Popen(
                [
                    '/usr/bin/nsenter',
                    '--net=/run/netns/wan-test',
                    '--',
                    'python3',
                    '-c',
                    SERVER,
                    '198.51.100.2',
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            processes.append(upstream)
            _check_service_egress(plane, checks)
            server.terminate()
            server.communicate(timeout=5)
            processes.remove(server)
            # Run real Unbound, then query both managed address families.
            _check_live_unbound(root, plane, processes, checks)
            # Match the unit's private resolv.conf mount and package UID. A
            # client query must not depend on the controller's resolver or a
            # permissive service-subnet ACL in Unbound.
            _check_live_chrony(root, plane, processes, checks)

            # Acquire leases with an unconfigured client, then restart the daemon
            # against its original database and confirm leases and gaps survive.
            _check_live_kea(root, processes, checks)

        finally:
            for process in processes:
                process.terminate()
                process.communicate(timeout=5)
            if started:
                service_runtime.stop(plane)
    sys.stdout.write(
        (
            json.dumps(
                {
                    'result': 'pass',
                    'checks': checks,
                    'access_backend': args.access_backend,
                    'image_boot_qualified': False,
                },
                indent=2,
            )
        )
        + '\n'
    )


if __name__ == '__main__':
    main()
