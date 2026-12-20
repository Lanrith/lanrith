#!/usr/bin/env python3
"""Qualify compiled TUN policy with stock TAYGA and no runtime YAML/compiler.

Prepare on the build host, then mount only this file, translation_reference.py,
the compiled fixture directory and the pinned TAYGA binary in an offline packet
container. --run never imports Lanrith or reads an owner configuration.
"""

import argparse
import grp
import ipaddress as ip
import json
import os
import pwd
import select
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import tests.support.translation.translation_reference as ref
from tests.support.translation.translation_reference import FOUR, SERVERS, SIX, UPPER, WAN


def asymmetric_checks(root: Path, checks: list[str]) -> None:
    """Observe delivery of replies whose requests never crossed this router."""
    # The general matrix gives p6 this address for a wrong-interface spoof.
    # Remove that test-only local route so these replies reach the router.
    ref.command(*ref.inside('p6', 'ip', '-6', 'addr', 'del', SIX + '3/128', 'dev', 'eth0'))
    receiver = """import pathlib, socket, sys, time

fd = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86DD))
fd.bind(('eth0', 0))
fd.settimeout(0.25)
pathlib.Path(sys.argv[1]).touch()
token = sys.argv[2].encode()
found = False
end = time.monotonic() + 0.3
while time.monotonic() < end:
    try:
        if token in fd.recv(65535):
            found = True
            break
    except TimeoutError:
        break
print(int(found), flush=True)
"""
    sender = """import socket, struct, sys

source, target, kind, flags, token = sys.argv[1:]
tcp = kind == 'tcp'
fd = socket.socket(
    socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_TCP if tcp else socket.IPPROTO_ICMPV6
)
if tcp:
    fd.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_CHECKSUM, 16)
fd.bind((source, 0))
header = (
    struct.pack('!HHIIBBHHH', 44444, 22222, 1, 1, 80, int(flags), 1024, 0, 0)
    if tcp
    else struct.pack('!BBHHH', int(flags), 0, 0, 1234, 1)
)
fd.sendto(header + token.encode(), (target, 0))
"""
    cases = [
        ('TCP ACK reply', SERVERS + '14', SIX + '3', 'tcp', 16, True),
        ('TCP SYN start', SERVERS + '14', SIX + '3', 'tcp', 2, False),
        ('TCP SYN ACK', SERVERS + '14', SIX + '3', 'tcp', 18, False),
        ('TCP reset', SERVERS + '14', SIX + '3', 'tcp', 20, False),
        ('wrong IPv6 source', SERVERS + '15', SIX + '3', 'tcp', 16, False),
        ('wrong IPv6 destination', SERVERS + '14', SIX + '2', 'tcp', 16, False),
        ('IPv6 echo reply', SERVERS + '14', SIX + '3', 'icmp', 129, True),
        ('IPv6 echo request', SERVERS + '14', SIX + '3', 'icmp', 128, False),
    ]
    for index, (label, source, target, protocol, flags, allowed) in enumerate(cases):
        token = 'asymmetric-' + str(index)
        ready = root / (token + '.ready')
        child = subprocess.Popen(
            ref.inside('c6', sys.executable, '-c', receiver, str(ready), token),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ref.await_file(ready, child)
            ref.command(
                *ref.inside(
                    'p6', sys.executable, '-c', sender, source, target, protocol, str(flags), token
                )
            )
            output, diagnostic = child.communicate(timeout=2)
            if not (child.returncode == 0 and output.strip() == str(int(allowed))):
                raise AssertionError(
                    (
                        label,
                        output,
                        diagnostic,
                    )
                )
            checks.append('asymmetric ' + label + (' delivered' if allowed else ' denied'))
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2)


def mtu_checks(components: dict, checks: list[str]) -> None:
    """Require actual translated too-big errors and continued small traffic."""
    client = """import errno, json, socket, sys

source, target = sys.argv[1:]
six = ':' in source
fd = socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_DGRAM)
fd.settimeout(1)
fd.bind((source, 0))
fd.setsockopt(socket.IPPROTO_IPV6 if six else socket.IPPROTO_IP, 23 if six else 10, 2)
fd.connect((target, 11111))
fd.send(b'large-pmtu-probe' + b'x' * 1400)
try:
    fd.recv(4096)
    raise AssertionError('oversized datagram did not report its path MTU')
except OSError as e:
    assert e.errno == errno.EMSGSIZE, repr(e)
mtu = fd.getsockopt(socket.IPPROTO_IPV6 if six else socket.IPPROTO_IP, 24 if six else 14)
assert 1000 < mtu < 1500, mtu
fd.send(b'small-pmtu-probe' + b'x' * 900)
assert fd.recv(4096) == b'small-pmtu-probe' + b'x' * 900
print(json.dumps({'mtu': mtu}))
"""
    for interface in ('p4', 'p6'):
        ref.command('ip', 'link', 'set', interface, 'mtu', '1280')
    for name, component in components.items():
        if name == 'nat46':
            network, source, target = 'c4', FOUR, '10.251.0.2'
        else:
            network, source = 'c6', SIX + '3'
            target = str(
                ip.ip_network(component['prefix']).network_address + int(ip.ip_address(WAN))
            )
        result = ref.command(*ref.inside(network, sys.executable, '-c', client, source, target))
        checks.append(
            name
            + ' translated path MTU '
            + str(json.loads(result.stdout)['mtu'])
            + ' and small datagram reply'
        )


def _publisher_request(child: subprocess.Popen[str], command: str, **fields: object) -> None:
    child.stdin.write(json.dumps({'command': command, **fields}) + '\n')
    child.stdin.flush()
    end, output = time.monotonic() + 3, []
    while time.monotonic() < end:
        if not select.select([child.stdout], [], [], max(0, end - time.monotonic()))[0]:
            break
        line = child.stdout.readline()
        output.append(line)
        if line.strip() == 'ACK ' + command:
            return
        if not line:
            break
    raise AssertionError('Publisher ' + command + ' failed: ' + ''.join(output))


def _connections(component: dict) -> list:
    scopes = [ip.ip_network(component[key]) for key in ('pool', 'prefix')]
    rows = []
    for family in ('ipv4', 'ipv6'):
        text = ref.command('/usr/sbin/conntrack', '-L', '-f', family).stdout
        for row in text.splitlines():
            addresses = [
                ip.ip_address(field.split('=', 1)[1])
                for field in row.split()
                if field.startswith(('src=', 'dst='))
            ]
            if any(address in scope for address in addresses for scope in scopes):
                rows.append(row)
    return rows


@dataclass
class _PolicyFixture:
    root: Path
    temporary: Path
    components: dict
    children: list[subprocess.Popen] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)
    denied_tokens: list[str] = field(default_factory=list)
    translators: dict[str, subprocess.Popen] = field(default_factory=dict)

    def flow(
        self, path: tuple[str, str, str], port: int, protocol: str, *, allowed: bool = True
    ) -> ref.Flow:
        obj = ref.Flow(*path, port, protocol)
        self.children.append(obj.child)
        obj.check(allowed=allowed)
        if not allowed and obj.ready:
            token = f'reference-{obj.child.pid}-{obj.sequence}'
            self.denied_tokens.append(token)
            if not all(token not in path.read_text() for path in self.temporary.glob('*.received')):
                msg = 'Denied payload reached a server despite the missing round trip'
                raise AssertionError(msg)
        return obj

    def probe(
        self,
        label: str,
        path: tuple[str, str, str],
        port: int,
        protocol: str,
        *,
        allowed: bool = True,
    ) -> None:
        connection = self.flow(path, port, protocol, allowed=allowed)
        connection.close()
        self.checks.append(f'{label} {protocol}')

    def grant(self, protocol: str, timeout: int | None = None) -> None:
        text = ''.join(
            f'flush set inet lanrith tp_{kind}{family}\n'
            for family in (4, 6)
            for kind in ('grants', 'echo')
        )
        if timeout is not None:
            peer = str(
                ip.ip_network(self.components['nat64-internal']['prefix']).network_address
                + int(ip.ip_address(WAN))
            )
            for family, a, b in ((6, peer, SIX + '2'), (4, '10.251.0.2', FOUR)):
                kind = 'echo' if protocol == 'icmp' else 'grants'
                tuple_text = f'{a} . {b}'
                if kind == 'grants':
                    tuple_text += f' . {protocol} . 22222'
                text += (
                    f'add element inet lanrith tp_{kind}{family} '
                    f'{{ {tuple_text} timeout {timeout}s }}\n'
                )
        ref.nft(text)

    @contextmanager
    def services(self) -> Iterator[None]:
        try:
            yield
        except Exception:
            sys.stderr.write(json.dumps({'completed_checks': self.checks}) + '\n')
            sys.stderr.write(
                str(ref.command('nft', 'list', 'ruleset', check=False).stdout[-12000:]) + '\n'
            )
            for path in self.temporary.glob('*.log'):
                sys.stderr.write(str(path.name + ': ' + path.read_text()[-2000:]) + '\n')
            raise
        finally:
            for child in reversed(self.children):
                if child.poll() is None:
                    child.terminate()
                child.wait(timeout=2)
            for name in ('c6', 'p6', 'c4', 'p4'):
                ref.command('ip', 'netns', 'del', name, check=False)

    def start_peers(self) -> None:
        ref.command('ip', 'link', 'set', 'lo', 'up')
        for name, prefix in (
            ('c6', SIX + '/64'),
            ('p6', SERVERS + '/64'),
            ('c4', '10.240.40.0/24'),
            ('p4', '93.184.216.0/24'),
        ):
            address = ref.peer(name, prefix)
            addresses = [address]
            if name == 'c6':
                for extra in (SIX + '3', SIX + '90', UPPER + '3'):
                    ref.command(
                        *ref.inside(
                            name,
                            'ip',
                            '-6',
                            'addr',
                            'add',
                            extra + '/64',
                            'dev',
                            'eth0',
                            'nodad',
                        )
                    )
                    addresses.append(extra)
            if name == 'p6':
                for mapping in self.components['nat46']['mappings'].values():
                    ref.command(
                        *ref.inside(
                            name,
                            'ip',
                            '-6',
                            'addr',
                            'add',
                            mapping['ipv6'] + '/64',
                            'dev',
                            'eth0',
                            'nodad',
                        )
                    )
                    addresses.append(mapping['ipv6'])
                ref.command(
                    *ref.inside(
                        name, 'ip', '-6', 'addr', 'add', SIX + '3/128', 'dev', 'eth0', 'nodad'
                    )
                )
            if name == 'c4':
                ref.command(
                    *ref.inside(name, 'ip', '-4', 'addr', 'add', '10.240.40.90/24', 'dev', 'eth0')
                )
                ref.command(
                    *ref.inside(name, 'ip', '-4', 'addr', 'add', WAN + '/32', 'dev', 'eth0')
                )
                addresses.append(WAN)
            observed = str(self.temporary / (name + '.received'))
            ready = self.temporary / (name + '.ready')
            child = subprocess.Popen(
                ref.inside(
                    name,
                    sys.executable,
                    '-c',
                    ref.SERVER,
                    str(ready),
                    '--record',
                    observed,
                    *addresses,
                ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            self.children.append(child)
            ref.await_file(ready, child)
        ref.ipv6_ready()

    def start_translators(self, tayga: str | Path) -> None:
        ref.command('nft', '-f', str(self.root / 'policy.nft'))
        ref.command('nft', '-f', str(self.root / 'identity-egress.nft'))
        account = pwd.getpwnam('nobody')
        for name, manifest in self.components.items():
            state = self.temporary / name
            state.mkdir(mode=0o700)
            os.chown(state, account.pw_uid, account.pw_gid)
            text = manifest['text'].replace(manifest['state_directory'], str(state))
            path = self.temporary / (name + '.conf')
            path.write_text(text)
            ref.command(
                'ip', 'tuntap', 'add', 'dev', name, 'mode', 'tun', 'user', str(account.pw_uid)
            )
            ref.command('ip', 'link', 'set', name, 'up')
            for route in manifest['routes']:
                ref.command(
                    'ip',
                    '-' + str(ip.ip_network(route).version),
                    'route',
                    'add',
                    route,
                    'dev',
                    name,
                )
            log = (self.temporary / (name + '.log')).open('w')
            child = subprocess.Popen(
                [
                    tayga,
                    '-d',
                    '--config',
                    str(path),
                    '--user',
                    'nobody',
                    '--group',
                    grp.getgrgid(account.pw_gid).gr_name,
                ],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
            )
            log.close()
            self.children.append(child)
            self.translators[name] = child
        time.sleep(0.1)
        if not all(p.poll() is None for p in self.children):
            msg = 'Fixture daemon startup failed'
            raise AssertionError(msg)

    def check_privileges(self) -> None:
        for child in self.children[-len(self.components) :]:
            status = Path('/proc', str(child.pid), 'status').read_text()
            if (
                next(line.split()[1] for line in status.splitlines() if line.startswith('CapEff:'))
            ) != '0000000000000000':
                raise AssertionError
        for argv in (
            ['nft', 'flush', 'ruleset'],
            [
                'nft',
                'add',
                'element',
                'inet',
                'lanrith',
                'tp_echo4',
                '{ 10.240.40.2 . 93.184.216.2 }',
            ],
            ['ip', 'route', 'add', '203.0.113.0/24', 'dev', 'c4'],
        ):
            attempt = subprocess.run(
                argv,
                check=False,
                user=61000,
                group=61000,
                extra_groups=[],
                capture_output=True,
                timeout=2,
            )
            if attempt.returncode == 0:
                msg = 'Unprivileged mutation succeeded'
                raise AssertionError(msg)
        self.checks.append(
            'TAYGA has no capabilities; unprivileged rules grants routes mutations denied'
        )

    def check_startup(self) -> str:
        # With no helper or usable clock, only static owner grants can open.
        target = str(
            ip.ip_network(self.components['nat64']['prefix']).network_address
            + int(ip.ip_address(WAN))
        )
        self.probe(
            'static owner NAT64 works before policy startup',
            ('c6', target, SIX + '3'),
            11111,
            'udp',
        )
        self.probe(
            'static deny still applies before policy startup',
            ('c6', target, SIX + '90'),
            11111,
            'udp',
            allowed=False,
        )
        self.probe(
            'managed traffic waits for policy startup',
            ('c4', '10.251.0.2', FOUR),
            11111,
            'udp',
            allowed=False,
        )
        return target

    def check_ownership(self, target: str) -> str:
        ref.nft('add element inet lanrith tp_started { 0 }')
        self.probe(
            'owner permission does not bypass missing managed binding',
            ('c4', '10.251.0.2', FOUR),
            11111,
            'udp',
            allowed=False,
        )
        link = json.loads(
            ref.command(*ref.inside('c4', 'ip', '-j', 'link', 'show', 'eth0')).stdout
        )[0]
        physical_mac = link['address']

        def binding(timeout: int = 60, mac: str = physical_mac) -> None:
            ref.nft(
                'flush set inet lanrith tp_bound4\nflush set inet lanrith tp_dest4\n'
                f'add element inet lanrith tp_bound4 {{ "c4" '
                f'. {mac} . {FOUR} timeout {timeout}s }}\n'
                f'add element inet lanrith tp_dest4 {{ "c4" . {FOUR} timeout {timeout}s }}\n'
                'flush set netdev lanrith_identity tp_bound4\n'
                'add element netdev lanrith_identity tp_bound4 '
                f'{{ "c4" . {mac} . {FOUR} timeout {timeout}s }}'
            )

        binding()
        ref.nft('flush set inet lanrith tp_started')
        self.probe(
            'a stale binding cannot authorize a managed client after policy stops',
            ('c4', '10.251.0.2', FOUR),
            11111,
            'udp',
            allowed=False,
        )
        self.probe('static NAT64 survives policy stop', ('c6', target, SIX + '3'), 11111, 'udp')
        ref.nft('add element inet lanrith tp_started { 0 }')
        binding(mac='02:ff:ff:ff:ff:ff')
        self.probe(
            'owner permission does not bypass wrong binding MAC',
            ('c4', '10.251.0.2', FOUR),
            11111,
            'udp',
            allowed=False,
        )
        binding(1)
        bound_flow = self.flow(('c4', '10.251.0.2', FOUR), 11111, 'udp')
        time.sleep(1.05)
        bound_flow.check(allowed=False)
        bound_flow.close()
        self.checks.append('existing owner flow stops when physical binding expires')
        binding()
        # A formerly managed identity cannot escape by using another LAN.
        ref.nft(
            'add element inet lanrith tp_history_mac { '
            + physical_mac
            + ' }\n'
            + 'add element inet lanrith tp_history6 { '
            + SIX
            + '3 }\n'
            + 'add element netdev lanrith_identity tp_history_mac { '
            + physical_mac
            + ' }\n'
            + 'add element netdev lanrith_identity tp_history6 { '
            + SIX
            + '3 }'
        )
        self.probe(
            'historical address requires fresh ownership on unmanaged LAN',
            ('c6', target, SIX + '3'),
            11111,
            'udp',
            allowed=False,
        )
        six_mac = json.loads(
            ref.command(*ref.inside('c6', 'ip', '-j', 'link', 'show', 'eth0')).stdout
        )[0]['address']
        ref.nft(
            f'add element inet lanrith tp_bound6 {{ "c6" . {six_mac} . {SIX}3 timeout 60s }}\n'
            f'add element inet lanrith tp_dest6 {{ "c6" . {SIX}3 timeout 60s }}\n'
            'add element netdev lanrith_identity tp_bound6 '
            f'{{ "c6" . {six_mac} . {SIX}3 timeout 60s }}'
        )
        return physical_mac

    def owner_flows(self, protocol: str) -> list[ref.Flow]:
        owners = []
        for name in ('nat64', 'nat64-internal'):
            component = self.components[name]
            target = str(
                ip.ip_network(component['prefix']).network_address + int(ip.ip_address(WAN))
            )
            for suffix in ('2', '3'):
                obj = self.flow(('c6', target, SIX + suffix), 11111, protocol)
                owners.append(obj)
                self.checks.append(name + ' owner request/reply ' + suffix + ' ' + protocol)
            self.probe(
                name + ' ordered source deny',
                ('c6', target, SIX + '90'),
                11111,
                protocol,
                allowed=False,
            )
            self.probe(
                name + ' wrong source group denied',
                ('c6', target, UPPER + '3'),
                11111,
                protocol,
                allowed=False,
            )
        private = self.components['nat64-internal']
        target = str(ip.ip_network(private['prefix']).network_address + int(ip.ip_address(FOUR)))
        self.probe(
            'private correct source group to LAN',
            ('c6', target, UPPER + '3'),
            11111,
            protocol,
        )
        self.probe(
            'private wrong source group to LAN denied',
            ('c6', target, SIX + '3'),
            11111,
            protocol,
            allowed=False,
        )
        for mapping in self.components['nat46']['mappings'].values():
            self.probe(
                'NAT46 mapping ' + mapping['ipv4'],
                ('c4', mapping['ipv4'], FOUR),
                11111,
                protocol,
            )
        self.probe(
            'NAT46 denied client',
            ('c4', '10.251.0.2', '10.240.40.90'),
            11111,
            protocol,
            allowed=False,
        )
        self.probe(
            'NAT46 unmapped destination',
            ('c4', '10.251.0.99', FOUR),
            11111,
            protocol,
            allowed=False,
        )
        if protocol != 'icmp':
            self.probe(
                'undeclared NAT46 port denied',
                ('c4', '10.251.0.2', FOUR),
                33333,
                protocol,
                allowed=False,
            )
        target = str(ip.ip_network(private['prefix']).network_address + int(ip.ip_address(WAN)))
        self.probe(
            'spoofed source on wrong interface',
            ('p6', target, SIX + '3'),
            11111,
            protocol,
            allowed=False,
        )
        # An unexpected Linux route must not turn a WAN permission into
        # delivery through a LAN. Server receipts also reject one-way
        # disclosure that a round-trip-only negative could miss.
        ref.command('ip', '-4', 'route', 'replace', WAN + '/32', 'via', FOUR, 'dev', 'c4')
        self.probe(
            'unexpected physical route denied',
            ('c6', target, SIX + '3'),
            11111,
            protocol,
            allowed=False,
        )
        ref.command('ip', '-4', 'route', 'del', WAN + '/32', 'via', FOUR, 'dev', 'c4')
        self.probe('restored physical route works', ('c6', target, SIX + '3'), 11111, protocol)
        return owners

    def check_neighbour(self, callback6: str, physical_mac: str, protocol: str) -> None:
        changed_mac = '02:ff:ff:ff:ff:fe'
        ref.command(*ref.inside('c4', 'ip', 'link', 'set', 'eth0', 'address', changed_mac))
        ref.command(
            'ip',
            'neigh',
            'replace',
            FOUR,
            'lladdr',
            changed_mac,
            'nud',
            'permanent',
            'dev',
            'c4',
        )
        self.probe(
            'wrong final Ethernet neighbour denied',
            ('p6', callback6, SERVERS + '10'),
            22222,
            protocol,
            allowed=False,
        )
        ref.command(*ref.inside('c4', 'ip', 'link', 'set', 'eth0', 'address', physical_mac))
        ref.command(
            'ip',
            'neigh',
            'replace',
            FOUR,
            'lladdr',
            physical_mac,
            'nud',
            'permanent',
            'dev',
            'c4',
        )
        self.probe(
            'restored final Ethernet neighbour works',
            ('p6', callback6, SERVERS + '10'),
            22222,
            protocol,
        )

    def check_callbacks(self, owners: list[ref.Flow], protocol: str, physical_mac: str) -> None:
        callback6 = str(
            ip.ip_network(self.components['nat46']['prefix']).network_address
            + int(ip.ip_address(FOUR))
        )
        callbacks = [('p4', '10.250.0.200', WAN), ('p6', callback6, SERVERS + '10')]
        for client, target, source in callbacks:
            self.probe(
                'callback denied before broader owner permit',
                (client, target, source),
                22222,
                protocol,
                allowed=False,
            )
        self.grant(protocol, 30)
        flows = [
            self.flow((client, target, source), 22222, protocol)
            for client, target, source in callbacks
        ]
        self.checks.append('fresh callbacks in both directions ' + protocol)
        if protocol == 'udp':
            self.check_neighbour(callback6, physical_mac, protocol)
        self.grant(protocol)
        for obj in flows:
            obj.check(allowed=False)
            obj.close()
        for obj in owners:
            obj.check(allowed=True)
            obj.close()
        self.checks.append('existing callbacks revoked; owner replies survive ' + protocol)
        self.grant(protocol, 1)
        obj = self.flow(callbacks[0], 22222, protocol)
        time.sleep(1.05)
        obj.check(allowed=False)
        obj.close()
        self.grant(protocol)
        self.checks.append('natural callback expiry ' + protocol)

    def check_receipts(self) -> None:
        if not (
            all(
                token not in path.read_text()
                for token in self.denied_tokens
                for path in self.temporary.glob('*.received')
            )
        ):
            msg = 'Delayed denied payload reached a server'
            raise AssertionError(msg)

    def _check_publisher_revocation(
        self, call: Callable[..., None], target: str, callbacks: list[tuple[str, str, str]]
    ) -> None:
        for protocol in ('tcp', 'udp'):
            owners = [
                self.flow(('c6', target, SIX + '2'), 11111, protocol),
                self.flow(('c4', '10.251.0.2', FOUR), 11111, protocol),
            ]
            for args in callbacks:
                self.probe(
                    'real publisher no grant denies callback', args, 22222, protocol, allowed=False
                )
            call('grant', protocol=protocol)
            flows = [self.flow(args, 22222, protocol) for args in callbacks]
            self.checks.append('real publisher grants both translated callbacks ' + protocol)
            call('revoke')
            for obj in flows:
                obj.check(allowed=False)
                obj.close()
            for obj in owners:
                obj.check(allowed=True)
                obj.close()
            self.checks.append(
                'real revocation stops live callbacks and retains owner flows ' + protocol
            )

    def _check_publisher_rotation(
        self, call: Callable[..., None], callback6: str, callbacks: list[tuple[str, str, str]]
    ) -> None:
        call('grant', protocol='udp')
        flows = [self.flow(args, 22222, 'udp') for args in callbacks]
        # Inspect real kernel connections, not only denied delivery. Retirement
        # must cover both local halves while leaving unrelated owner flows alone.
        labelled = ref.command('/usr/sbin/conntrack', '-L', '--label', 'lanrith-identity').stdout
        for address in (FOUR, SIX + '2', '10.250.0.200', callback6):
            if not (('src=' + address + ' ') in labelled or ('dst=' + address + ' ') in labelled):
                raise AssertionError(labelled)
        controls = [('198.18.0.10', '198.18.0.11'), ('fd42:ffff::10', 'fd42:ffff::11')]
        for source, destination in controls:
            ref.command(
                '/usr/sbin/conntrack',
                '-I',
                '-p',
                'udp',
                '--orig-src',
                source,
                '--orig-dst',
                destination,
                '--sport',
                '23456',
                '--dport',
                '23457',
                '-t',
                '60',
                '--mark',
                '0x4c520001',
            )
        call('rotate')
        if ref.command('/usr/sbin/conntrack', '-L', '--label', 'lanrith-identity').stdout:
            raise AssertionError
        for source, _destination in controls:
            if not ref.command('/usr/sbin/conntrack', '-L', '--orig-src', source).stdout:
                raise AssertionError
        self.checks.append(
            'identity rotation deletes labelled real and translated entries in both families; '
            'unrelated owner entries survive'
        )
        call('replay')
        for obj in flows:
            obj.check(allowed=False)
            obj.close()
        self.checks.append(
            'binding rotation deletes connections and rejects replay of old evidence'
        )

    def publisher_checks(self, publisher: str | Path) -> None:
        """Exercise actual helper-local evidence and kernel publication/deletion."""
        child = subprocess.Popen(
            [publisher, '-test.run=^TestTUNPacketPublisher$', '-test.timeout=35s'],
            env={**os.environ, 'LANRITH_TUN_PACKET_FIXTURE': str(self.root)},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.children.append(child)

        call = partial(_publisher_request, child)
        bindings = []
        for interface, addresses in (('c4', [FOUR]), ('c6', [SIX + '2', SIX + '3'])):
            mac = json.loads(
                ref.command(*ref.inside(interface, 'ip', '-j', 'link', 'show', 'eth0')).stdout
            )[0]['address']
            bindings.append({'interface': interface, 'mac': mac, 'addresses': addresses})
        call('initialize', bindings=bindings)
        self.checks.append(
            'real publisher restores history, bindings and startup; '
            'empty conntrack deletion succeeds'
        )
        callback6 = str(
            ip.ip_network(self.components['nat46']['prefix']).network_address
            + int(ip.ip_address(FOUR))
        )
        # The private NAT64 delegation contract admits private IPv4 peers. Its
        # public counterpart is independently scoped; test the actual LAN callback.
        callbacks = [('c4', '10.250.0.200', FOUR), ('p6', callback6, SERVERS + '10')]
        target = str(
            ip.ip_network(self.components['nat64']['prefix']).network_address
            + int(ip.ip_address(WAN))
        )

        self._check_publisher_revocation(call, target, callbacks)
        self._check_publisher_rotation(call, callback6, callbacks)

        call('grant', protocol='udp', lease_ms=3500)
        flows = [self.flow(args, 22222, 'udp') for args in callbacks]
        time.sleep(1.3)
        for obj in flows:
            obj.check(allowed=False)
            obj.close()
        self.checks.append('actual grant elements expire without a revocation message')
        call('close')
        self.probe(
            'publisher shutdown seals previously classified clients',
            ('c6', target, SIX + '2'),
            11111,
            'udp',
            allowed=False,
        )
        child.stdin.close()
        if child.wait(timeout=2) != 0:
            raise AssertionError(child.stdout.read())

    def _restart_translator(
        self, name: str, component: dict, reset_connections: Callable[[dict], None]
    ) -> None:
        if not _connections(component):
            raise AssertionError('missing positive connection control for ' + name)
        other = next(c for key, c in self.components.items() if key != name)
        if not _connections(other):
            msg = 'missing unrelated connection control'
            raise AssertionError(msg)
        child = self.translators[name]
        child.terminate()
        if child.wait(timeout=2) != 0:
            msg = 'translator did not stop cleanly'
            raise AssertionError(msg)
        state = self.temporary / name / 'dynamic.map'
        saved = state.read_bytes() if component['component'] == 'nat64' else None
        if saved is not None and not (saved and (SIX + '3').encode() in saved):
            msg = 'native allocation was not saved'
            raise AssertionError(msg)
        reset_connections(component)
        if _connections(component):
            msg = 'old component connections survived retirement'
            raise AssertionError(msg)
        if not _connections(other):
            msg = 'restart retired unrelated component connections'
            raise AssertionError(msg)
        self.checks.append('restart retires only ' + name + ' connections')
        log = (self.temporary / (name + '.log')).open('a')
        restarted = subprocess.Popen(child.args, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        log.close()
        self.children.append(restarted)
        self.translators[name] = restarted
        time.sleep(0.1)
        if restarted.poll() is not None:
            msg = 'translator restart failed'
            raise AssertionError(msg)
        if saved is not None and state.read_bytes() != saved:
            msg = 'native saved allocation changed during restart'
            raise AssertionError(msg)

    def lifecycle_checks(self, reset_connections: Callable[[dict], None]) -> None:
        """Verify translator service state and connectivity across lifecycle transitions."""
        paths = {}
        for name, component in self.components.items():
            if name == 'nat46':
                paths[name] = ('c4', '10.251.0.2', FOUR)
            else:
                target = str(
                    ip.ip_network(component['prefix']).network_address + int(ip.ip_address(WAN))
                )
                paths[name] = ('c6', target, SIX + '3')
        flows = [self.flow(path, 11111, 'udp') for path in paths.values()]
        for name, component in self.components.items():
            self._restart_translator(name, component, reset_connections)
            for protocol in ('tcp', 'udp', 'icmp'):
                self.probe(
                    'traffic after native ' + name + ' restart', paths[name], 11111, protocol
                )
        for obj in flows:
            obj.close()

    def report(self, **evidence: object) -> None:
        report = {'status': 'pass', 'checks': self.checks, 'count': len(self.checks), **evidence}
        sys.stdout.write(json.dumps(report, sort_keys=True) + '\n')


def run(
    root: Path,
    tayga: str | Path,
    publisher: str | Path | None = None,
    *,
    scenario: str = 'traffic',
    reset_connections: Callable[[dict], None] | None = None,
) -> None:
    """Exercise the staged translation policy with the selected guest checks enabled."""
    if not (os.geteuid() == 0 and Path('/dev/net/tun').is_char_device()):
        raise AssertionError
    if {row['ifname'] for row in json.loads(ref.command('ip', '-j', 'link').stdout)} != {'lo'}:
        raise AssertionError
    lab = json.loads((root / 'lab.json').read_text())
    components = {c['interface']: c for c in lab['components']}

    with tempfile.TemporaryDirectory() as directory:
        temporary = Path(directory)
        temporary.chmod(0o755)
        fixture = _PolicyFixture(root, temporary, components)
        with fixture.services():
            fixture.start_peers()
            fixture.start_translators(tayga)
            fixture.check_privileges()
            target = fixture.check_startup()
            if publisher:
                fixture.publisher_checks(publisher)
                fixture.report(runtime_yaml=False, real_policy_publisher=True)
                return

            physical_mac = fixture.check_ownership(target)
            if scenario == 'asymmetric':
                asymmetric_checks(temporary, fixture.checks)
            elif scenario == 'lifecycle':
                if reset_connections is None:
                    msg = 'Lifecycle checks need the staged runtime.'
                    raise ValueError(msg)
                fixture.lifecycle_checks(reset_connections)
            elif scenario == 'mtu':
                mtu_checks(components, fixture.checks)
            else:
                for protocol in ('tcp', 'udp', 'icmp'):
                    owners = fixture.owner_flows(protocol)
                    fixture.check_callbacks(owners, protocol, physical_mac)
                fixture.check_receipts()
                fixture.report(
                    runtime_yaml=False,
                    runtime_compiler=False,
                    access_rules=lab['policy']['access_rules'],
                )
                return

            fixture.report()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare', type=Path)
    parser.add_argument('--run', type=Path)
    parser.add_argument('--tayga')
    parser.add_argument('--publisher')
    parser.add_argument('--asymmetric', action='store_true')
    parser.add_argument('--lifecycle', action='store_true')
    parser.add_argument('--mtu', action='store_true')
    args = parser.parse_args()
    if bool(args.prepare) == bool(args.run):
        raise AssertionError
    if args.prepare:
        from tests.support.translation.tun_policy import prepare

        prepare(args.prepare)
    else:
        if not args.tayga:
            raise AssertionError
        scenario = next(
            (name for name in ('asymmetric', 'lifecycle', 'mtu') if getattr(args, name)),
            'traffic',
        )
        reset = None
        if scenario == 'lifecycle' and not args.publisher:
            sys.path.insert(0, str(args.run / 'runtime'))
            from lanrith.runtime.translation.translation_runtime import reset_connections as reset

        run(args.run, args.tayga, args.publisher, scenario=scenario, reset_connections=reset)
