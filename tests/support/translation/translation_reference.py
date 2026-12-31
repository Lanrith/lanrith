#!/usr/bin/env python3
"""Acceptance gate for stock TAYGA, conntrack and current directory grants.

Run only in a disposable, offline network namespace. This fixture deliberately
does not import Lanrith's existing translation/firewall implementations.
"""

import argparse
import grp
import ipaddress
import json
import os
import pwd
import selectors
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

SIX = 'fd42:1234:5678:10::'
UPPER = 'fd42:1234:5678:10:8000::'
SERVERS = 'fd42:1234:5678:20::'
WAN = '93.184.216.2'
FOUR = '10.240.40.2'


SERVER = """
import os
import selectors
import socket
import sys
from pathlib import Path

ready = Path(sys.argv[1])
addresses = sys.argv[2:]
receipts = None
if addresses[:1] == ['--record']:
    receipts = Path(addresses[1])
    addresses = addresses[2:]


def record(data):
    if receipts is not None:
        with receipts.open('ab') as stream:
            stream.write(data)


s = selectors.DefaultSelector()
for address in addresses:
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        for port in (11111, 22222, 33333):
            fd = socket.socket(family, kind)
            fd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                fd.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            if (
                family == socket.AF_INET
                and kind == socket.SOCK_DGRAM
                and os.getenv('LANRITH_TEST_UDP_NO_CHECK')
            ):
                fd.setsockopt(socket.SOL_SOCKET, 11, 1)  # Linux SO_NO_CHECK
            fd.bind((address, port))
            if kind == socket.SOCK_STREAM:
                fd.listen()
            fd.setblocking(False)
            s.register(
                fd,
                selectors.EVENT_READ,
                ('listen' if kind == socket.SOCK_STREAM else 'udp'),
            )
ready.touch(exist_ok=False)
while True:
    for k, _ in s.select():
        fd = k.fileobj
        if k.data == 'listen':
            client, _ = fd.accept()
            client.setblocking(False)
            s.register(client, selectors.EVENT_READ, 'tcp')
        elif k.data == 'udp':
            data, peer = fd.recvfrom(4096)
            record(data)
            fd.sendto(data, peer)
        else:
            data = fd.recv(4096)
            if data:
                record(data)
                fd.sendall(data)
            else:
                s.unregister(fd)
                fd.close()
"""

CLIENT = r"""
import json, os, socket, struct, sys, time

target, source, port, proto = sys.argv[1:]
family = socket.AF_INET6 if ':' in target else socket.AF_INET
fd = socket.socket(
    family,
    socket.SOCK_RAW
    if proto == 'icmp'
    else socket.SOCK_STREAM
    if proto == 'tcp'
    else socket.SOCK_DGRAM,
    (socket.IPPROTO_ICMPV6 if family == socket.AF_INET6 else socket.IPPROTO_ICMP)
    if proto == 'icmp'
    else 0,
)
fd.settimeout(0.35)
fd.bind((source, 0))
try:
    fd.connect((target, 0 if proto == 'icmp' else int(port)))
    print(json.dumps({'ready': True}), flush=True)
except OSError:
    print(json.dumps({'ready': False}), flush=True)
    sys.exit(0)
for sequence, line in enumerate(sys.stdin, 1):
    token = line.strip().encode() + b'\n'
    ok = False
    end = time.monotonic() + 0.35
    data = b''
    error = None
    try:
        packet = token
        if proto == 'icmp':
            packet = (
                struct.pack(
                    '!BBHHH',
                    128 if family == socket.AF_INET6 else 8,
                    0,
                    0,
                    os.getpid() & 65535,
                    sequence,
                )
                + token
            )
            padded = packet + b'\0' * (len(packet) % 2)
            total = sum(struct.unpack('!%dH' % (len(padded) // 2), padded))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            packet = packet[:2] + struct.pack('!H', ~total & 65535) + packet[4:]
        fd.sendall(packet)
        while time.monotonic() < end:
            data += fd.recv(4096)
            if token in data:
                ok = True
                break
    except OSError as exc:
        error = str(exc)
    print(json.dumps({'ok': ok, 'error': error}), flush=True)
fd.close()
"""


def command(
    *argv: str | bytes | Path, data: str | None = None, check: bool = True, timeout: int = 2
) -> subprocess.CompletedProcess:
    """Run a reference translator command with a short timeout and optional input."""
    result = subprocess.run(
        argv, check=False, input=data, text=True, capture_output=True, timeout=timeout
    )
    if check and result.returncode:
        msg = f'{Path(argv[0]).name}: {result.stderr[-1200:]}'
        raise RuntimeError(msg)
    return result


def nft(text: str) -> None:
    """Apply a batch of nftables commands to the reference fixture."""
    command('nft', '-f', '-', data=text)


def inside(name: str, *argv: str) -> list:
    """Construct the command prefix for the selected reference network namespace."""
    return ['nsenter', '--net=/run/netns/' + name, '--', *argv]


def await_file(path: Path, process: subprocess.Popen) -> None:
    """Wait for the readiness file while checking that the child remains alive."""
    end = time.monotonic() + 2
    while not path.exists():
        if process.poll() is not None or time.monotonic() >= end:
            msg = 'reference server failed to become ready'
            raise RuntimeError(msg)
        time.sleep(0.01)


def peer(name: str, prefix: str) -> str:
    """Build a reference peer namespace with an address and default route."""
    network = ipaddress.ip_network(prefix)
    router, client = network.network_address + 1, network.network_address + 2
    command('ip', 'netns', 'add', name)
    command('ip', 'link', 'add', name, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', name)
    flags = ['nodad'] if isinstance(network, ipaddress.IPv6Network) else []
    command('ip', 'addr', 'add', f'{router}/{network.prefixlen}', 'dev', name, *flags)
    command('ip', 'link', 'set', name, 'up')
    command(*inside(name, 'ip', 'link', 'set', 'lo', 'up'))
    command(
        *inside(name, 'ip', 'addr', 'add', f'{client}/{network.prefixlen}', 'dev', 'eth0', *flags)
    )
    command(*inside(name, 'ip', 'link', 'set', 'eth0', 'up'))
    command(
        *inside(
            name, 'ip', '-' + str(network.version), 'route', 'add', 'default', 'via', str(router)
        )
    )
    return str(client)


def ipv6_ready() -> None:
    """Wait for IPv6 address configuration to finish on the reference interfaces."""
    end = time.monotonic() + 2
    while True:
        pending = False
        for name in (None, 'c6', 'p6', 'c4', 'p4'):
            argv = ['ip', '-6', '-j', 'addr', 'show']
            rows = json.loads(command(*(inside(name, *argv) if name else argv)).stdout)
            for row in rows:
                for address in row.get('addr_info', []):
                    if address.get('dadfailed'):
                        message = 'reference duplicate IPv6 address'
                        raise AssertionError(message)
                    pending |= bool(address.get('tentative'))
        if not pending:
            return
        if time.monotonic() >= end:
            message = 'reference IPv6 address readiness deadline'
            raise AssertionError(message)
        time.sleep(0.01)


def create_tun(name: str, uid: int) -> None:
    """Create a persistent multi-queue TUN for the pinned TAYGA binary."""
    command(
        'ip', 'tuntap', 'add', 'dev', name, 'mode', 'tun', 'pi', 'multi_queue', 'user', str(uid)
    )
    command('ip', 'link', 'set', name, 'up')


class TranslatorAddresses(NamedTuple):
    """IPv4 pool, IPv6 translation prefix and static mapping for a reference translator."""

    pool: str
    prefix: str
    mapping: str


def start_translator(
    root: Path,
    name: str,
    addresses: TranslatorAddresses,
    executable: str | Path,
    *,
    static_control: bool = False,
) -> subprocess.Popen:
    """Launch the reference translator with the selected address pool and mappings."""
    account = pwd.getpwnam('nobody')
    group = grp.getgrgid(account.pw_gid).gr_name
    state = root / (name + '-state')
    state.mkdir(mode=0o700)
    os.chown(state, account.pw_uid, account.pw_gid)
    config = root / (name + '.conf')
    config.write_text(
        f'tun-device {name}\nipv4-addr {addresses.pool}.1\n'
        f'ipv6-addr fd42:ff::{64 if name == "n64" else 46}\n'
        f'prefix {addresses.prefix}\nmap {addresses.pool}.2 {addresses.mapping}\n'
        + (
            f'map {addresses.pool}.3 fd42:100::3\nmap {addresses.pool}.4 fd42:100:0:0:8000::3\n'
            if name == 'n64' and static_control
            else ''
        )
        + (f'dynamic-pool {addresses.pool}.0/24\ndata-dir {state}\n' if name == 'n64' else '')
        + 'udp-cksum-mode calc\n'
    )
    create_tun(name, account.pw_uid)
    command('ip', '-6', 'route', 'add', addresses.prefix, 'dev', name)
    command('ip', '-4', 'route', 'add', addresses.pool + '.0/24', 'dev', name)
    log = (root / (name + '.log')).open('w')
    child = subprocess.Popen(
        [executable, '-d', '--config', str(config), '--user', account.pw_name, '--group', group],
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=log,
    )
    log.close()
    return child


def _fresh_rules() -> str:
    rows = []
    families = ((4, 'ip', 'icmp'), (6, 'ip6', 'ipv6-icmp'))
    for version, family, protocol in families:
        rows.append(
            f'  meta nfproto ipv{version} ct protocol {protocol} '
            f'ct original {family} saddr . ct original {family} daddr @echo{version} accept'
        )
    for version, family, _ in families:
        rows.append(
            f'  meta nfproto ipv{version} ct original {family} saddr . ct original {family} daddr '
            f'. ct protocol . ct original proto-dst @grants{version} accept'
        )
    return '\n'.join(rows) + '\n'


def _forward_rules() -> str:
    paths = (
        ('c6', 'ip6', '{fd42:100::2,fd42:100::3}', 'fd42:64::c633:6402', 11111, 'goto owner'),
        ('n64', 'ip', '10.250.0.0/24', '198.51.100.2', 11111, 'ct mark set 3 accept'),
        ('p4', 'ip', '198.51.100.2', '10.250.0.2', 22222, 'goto directory'),
        ('n64', 'ip6', 'fd42:64::c633:6402', 'fd42:100::2', 22222, 'goto directory'),
        ('c4', 'ip', '192.0.2.2', '10.251.0.2', 11111, 'goto owner'),
        ('n46', 'ip6', 'fd42:46::c000:202', 'fd42:200::2', 11111, 'goto owner'),
        ('p6', 'ip6', 'fd42:200::2', 'fd42:46::c000:202', 22222, 'goto directory'),
        ('n46', 'ip', '10.251.0.2', '192.0.2.2', 22222, 'goto directory'),
    )
    transport, echo = [], []
    for interface, family, source, destination, port, verdict in paths:
        addresses = f'  iifname "{interface}" {family} saddr {source} {family} daddr {destination}'
        transport.append(f'{addresses} meta l4proto {{tcp,udp}} th dport {port} {verdict}')
        protocol = 'icmpv6' if family == 'ip6' else 'icmp'
        echo.append(f'{addresses} {protocol} type echo-request {verdict}')
    return '\n'.join(transport + echo) + '\n'


def rules(*, egress_scope: bool = False, static_control: bool = False) -> str:
    """Render the reference firewall policy for the requested egress and control modes."""
    # Marks belong to each kernel connection only: 1=owner, 2=directory,
    # 3=translator transit. No packet mark or cross-family lifetime token.
    text = (
        """table inet reference {
 set grants4 {type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags timeout; timeout 30s;}
 set grants6 {type ipv6_addr . ipv6_addr . inet_proto . inet_service; flags timeout; timeout 30s;}
 set echo4 {type ipv4_addr . ipv4_addr; flags timeout; timeout 30s;}
 set echo6 {type ipv6_addr . ipv6_addr; flags timeout; timeout 30s;}
 chain fresh {
"""
        + _fresh_rules()
        + """  drop
 }
 chain owner { ct mark set 1 accept; }
 chain directory { ct mark set 2 jump fresh; }
 chain forward {type filter hook forward priority 0; policy drop;
  ct state invalid,untracked drop
  ct status & 512 != 0 drop
  iifname "c6" ip6 saddr != fd42:100::/64 drop
  iifname "p6" ip6 saddr != fd42:200::/64 drop
  iifname "c4" ip saddr != 192.0.2.0/24 drop
  iifname "p4" ip saddr != 198.51.100.0/24 drop
  iifname "n64" ip saddr != 10.250.0.0/24 drop
  iifname "n64" ip6 saddr != fd42:64::/96 drop
  iifname "n46" ip saddr != 10.251.0.2 drop
  iifname "n46" ip6 saddr != fd42:46::/96 drop
  ct mark 2 goto fresh
  ct state established,related ct mark {1,3} accept
"""
        + _forward_rules()
        + """ }
}
table ip reference_nat {
 chain post {type nat hook postrouting priority srcnat; policy accept;
  oifname "p4" ip saddr 10.250.0.0/24 masquerade
 }
}
"""
    )
    if egress_scope:
        # Two owner permissions share one native dynamic pool. The first /65
        # may use p4; the second /65 may use p6. Both select the same encoded
        # IPv4 destination; Linux decides its actual route after translation.
        # No source assignment is supplied to this independent reference.
        text = text.replace('ip6 saddr {fd42:100::2,fd42:100::3}', 'ip6 saddr fd42:100::/64')
        text = text.replace(
            'iifname "n64" ip saddr 10.250.0.0/24 ip daddr 198.51.100.2',
            'iifname "n64" oifname {"p4","p6"} ip saddr 10.250.0.0/24 ip daddr 198.51.100.2',
        )
        text = text.replace(
            'oifname "p4" ip saddr 10.250.0.0/24 masquerade',
            'oifname {"p4","p6"} ip saddr 10.250.0.0/24 masquerade',
        )
    if static_control:
        # Positive control: with known source assignments a plain data set
        # suffices to retain each source's permitted physical egress.
        text = text.replace(
            'table inet reference {',
            """table inet reference {
 set egress4 {type ipv4_addr . ifname;
  elements = {10.250.0.2 . "p4",10.250.0.3 . "p4",10.250.0.4 . "p6"};}
""",
        )
        text = text.replace(
            '  ct mark 2 goto fresh',
            '  iifname "n64" meta nfproto ipv4 ip saddr . oifname != @egress4 drop\n'
            '  ct mark 2 goto fresh',
        )
    return text


def grants(operation: str, protocol: str, timeout: int = 30) -> None:
    """Update the reference grants for the selected protocol and timeout."""
    text = 'flush set inet reference grants4\nflush set inet reference grants6\n'
    text += 'flush set inet reference echo4\nflush set inet reference echo6\n'
    if operation == 'allow':
        for family, entries in (
            (4, [('198.51.100.2', '10.250.0.2'), ('10.251.0.2', '192.0.2.2')]),
            (6, [('fd42:64::c633:6402', 'fd42:100::2'), ('fd42:200::2', 'fd42:46::c000:202')]),
        ):
            if protocol == 'icmp':
                rows = ','.join(f'{a} . {b} timeout {timeout}s' for a, b in entries)
                text += f'add element inet reference echo{family} {{ {rows} }}\n'
            else:
                rows = ','.join(
                    f'{a} . {b} . {protocol} . 22222 timeout {timeout}s' for a, b in entries
                )
                text += f'add element inet reference grants{family} {{ {rows} }}\n'
    nft(text)


def start_translators(temporary: Path, components: dict, tayga: str | Path, children: list) -> None:
    """Start each configured translator and register its process for fixture cleanup."""
    account = pwd.getpwnam('nobody')
    for name, component in components.items():
        state = temporary / name
        state.mkdir(mode=0o700)
        os.chown(state, account.pw_uid, account.pw_gid)
        path = temporary / (name + '.conf')
        path.write_text(component['text'].replace(component['state_directory'], str(state)))
        create_tun(name, account.pw_uid)
        for route in component['routes']:
            command(
                'ip',
                '-' + str(ipaddress.ip_network(route).version),
                'route',
                'add',
                route,
                'dev',
                name,
            )
        with (temporary / (name + '.log')).open('w') as log:
            child = subprocess.Popen(
                [
                    str(tayga),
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
        children.append(child)
    time.sleep(0.1)
    if any(child.poll() is not None for child in children):
        raise AssertionError


class Flow:
    """Retain a reference connection across successive translation policy checks."""

    def __init__(self, name: str, target: str, source: str, port: int, protocol: str) -> None:
        """Start the flow client in its namespace and read its connection result."""
        self.child = subprocess.Popen(
            inside(name, sys.executable, '-u', '-c', CLIENT, target, source, str(port), protocol),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.sequence = 0
        self.description = f'{name}: {source} -> {target}:{port}/{protocol}'
        self.ready = self.read().get('ready')

    def read(self) -> dict:
        """Read the next client response within the fixture timeout."""
        with selectors.DefaultSelector() as selector:
            selector.register(self.child.stdout, selectors.EVENT_READ)
            if not selector.select(2):
                msg = 'reference client response deadline'
                raise AssertionError(msg)
        line = self.child.stdout.readline()
        if not line:
            raise AssertionError('reference client exited: ' + self.child.stderr.read()[-512:])
        return json.loads(line)

    def check(self, *, allowed: bool) -> None:
        """Compare the client's observed traffic result with the expected admission decision."""
        if not self.ready:
            if allowed:
                message = 'allowed reference TCP connection failed'
                raise AssertionError(message)
            return
        self.sequence += 1
        self.child.stdin.write(f'reference-{self.child.pid}-{self.sequence}\n')
        self.child.stdin.flush()
        result = self.read()
        if result['ok'] != allowed:
            message = f'{self.description} expected allowed={allowed}: {result}'
            raise AssertionError(message)

    def close(self) -> None:
        """Reap the flow client and close its streams."""
        if self.child.poll() is None:
            self.child.terminate()
        self.child.wait(timeout=2)
        for stream in (self.child.stdin, self.child.stdout, self.child.stderr):
            stream.close()


class FlowRoute(NamedTuple):
    """Client namespace and endpoint addresses for a reference flow."""

    name: str
    target: str
    source: str


def exercise(children: list[subprocess.Popen], checks: list[str]) -> None:
    """Exercise the reference translation flows and collect their policy checks."""

    def flow(route: FlowRoute, port: int, protocol: str, *, allowed: bool = True) -> Flow:
        obj = Flow(route.name, route.target, route.source, port, protocol)
        children.append(obj.child)
        obj.check(allowed=allowed)
        return obj

    for protocol in ('tcp', 'udp', 'icmp'):
        owners, callbacks = [], []
        for label, client, target, source in (
            ('nat64', 'c6', 'fd42:64::c633:6402', 'fd42:100::2'),
            ('nat64-dynamic', 'c6', 'fd42:64::c633:6402', 'fd42:100::3'),
            ('nat46', 'c4', '10.251.0.2', '192.0.2.2'),
        ):
            owners.append(
                flow(
                    FlowRoute(name=client, target=target, source=source),
                    port=11111,
                    protocol=protocol,
                )
            )
            checks.append(label + ' ' + protocol + ' owner request/reply')
            if protocol != 'icmp':
                denied = flow(
                    FlowRoute(name=client, target=target, source=source),
                    port=33333,
                    protocol=protocol,
                    allowed=False,
                )
                denied.close()
                checks.append(label + ' ' + protocol + ' undeclared port denied')
        for label, client, target, source in (
            ('nat64', 'p4', '10.250.0.2', '198.51.100.2'),
            ('nat46', 'p6', 'fd42:46::c000:202', 'fd42:200::2'),
        ):
            denied = flow(
                FlowRoute(name=client, target=target, source=source),
                port=22222,
                protocol=protocol,
                allowed=False,
            )
            denied.close()
            checks.append(label + ' ' + protocol + ' callback denied without grant')
        grants('allow', protocol)
        for label, client, target, source in (
            ('nat64', 'p4', '10.250.0.2', '198.51.100.2'),
            ('nat46', 'p6', 'fd42:46::c000:202', 'fd42:200::2'),
        ):
            callbacks.append(
                flow(
                    FlowRoute(name=client, target=target, source=source),
                    port=22222,
                    protocol=protocol,
                )
            )
            checks.append(label + ' ' + protocol + ' fresh callback request/reply')
        grants('deny', protocol)
        for obj in callbacks:
            obj.check(allowed=False)
            obj.close()
        for obj in owners:
            obj.check(allowed=True)
            obj.close()
        checks.append(protocol + ' existing callbacks revoked; owner replies remain allowed')
        grants('allow', protocol, timeout=1)
        expiring = flow(
            FlowRoute(name='p4', target='10.250.0.2', source='198.51.100.2'),
            port=22222,
            protocol=protocol,
        )
        time.sleep(1.05)
        expiring.check(allowed=False)
        expiring.close()
        checks.append(protocol + ' natural callback grant expiry')
        grants('deny', protocol)


def exercise_egress_scope(children: list[subprocess.Popen]) -> None:
    """Require source permission and actual egress to belong to the same rule.

    This is a normal trusted translator and legitimate route change. No forged
    translator packets, mark attacks or allocation manipulation are involved.
    """
    results = []
    for protocol in ('tcp', 'udp', 'icmp'):
        for source, interface, allowed in (
            ('fd42:100::3', 'p4', True),
            ('fd42:100:0:0:8000::3', 'p6', True),
            ('fd42:100:0:0:8000::3', 'p4', False),
            ('fd42:100::3', 'p6', False),
        ):
            gateway = '198.51.100.2' if interface == 'p4' else '198.51.101.2'
            command(
                'ip', '-4', 'route', 'replace', '198.51.100.2/32', 'via', gateway, 'dev', interface
            )
            obj = Flow('c6', 'fd42:64::c633:6402', source, 11111, protocol)
            children.append(obj.child)
            observed = obj.ready
            if observed:
                obj.sequence += 1
                obj.child.stdin.write(f'scope-{obj.child.pid}\n')
                obj.child.stdin.flush()
                observed = obj.read()['ok']
            obj.close()
            results.append(
                {
                    'protocol': protocol,
                    'source': source,
                    'actual_egress': interface,
                    'expected_allowed': allowed,
                    'observed_allowed': observed,
                }
            )
    sys.stdout.write(
        (
            json.dumps(
                {
                    'declared_policy': [
                        {
                            'from': 'fd42:100::/65',
                            'egress': 'p4',
                            'action': 'allow',
                            'authorization': 'owner',
                        },
                        {
                            'from': 'fd42:100:0:0:8000::/65',
                            'egress': 'p6',
                            'action': 'allow',
                            'authorization': 'owner',
                        },
                    ],
                    'egress_scope': results,
                },
                sort_keys=True,
            )
        )
        + '\n'
    )
    sys.stdout.flush()
    if not all(row['expected_allowed'] == row['observed_allowed'] for row in results):
        message = (
            'Source-specific egress policy is not preserved across the shared native dynamic pool'
        )
        raise AssertionError(message)


def _start_peers(args: argparse.Namespace, root: Path, children: list[subprocess.Popen]) -> None:
    command('ip', 'link', 'set', 'lo', 'up')
    for name, prefix in (
        ('c6', 'fd42:100::/64'),
        ('p6', 'fd42:200::/64'),
        ('c4', '192.0.2.0/24'),
        ('p4', '198.51.100.0/24'),
    ):
        address = peer(name, prefix)
        addresses = [address]
        if name == 'c6':
            command(
                *inside(
                    name,
                    'ip',
                    '-6',
                    'addr',
                    'add',
                    'fd42:100::3/64',
                    'dev',
                    'eth0',
                    'nodad',
                )
            )
            addresses.append('fd42:100::3')
            if args.egress_scope:
                command(
                    *inside(
                        name,
                        'ip',
                        '-6',
                        'addr',
                        'add',
                        'fd42:100:0:0:8000::3/64',
                        'dev',
                        'eth0',
                        'nodad',
                    )
                )
        if name == 'p6' and args.egress_scope:
            command('ip', '-4', 'addr', 'add', '198.51.101.1/24', 'dev', name)
            command(*inside(name, 'ip', '-4', 'addr', 'add', '198.51.101.2/24', 'dev', 'eth0'))
            command(*inside(name, 'ip', '-4', 'addr', 'add', '198.51.100.2/32', 'dev', 'eth0'))
            command(*inside(name, 'ip', '-4', 'route', 'add', 'default', 'via', '198.51.101.1'))
            addresses.append('198.51.100.2')
        ready = root / (name + '.ready')
        child = subprocess.Popen(
            inside(name, sys.executable, '-c', SERVER, str(ready), *addresses),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        children.append(child)
        await_file(ready, child)
    ipv6_ready()


def _start_translators(
    args: argparse.Namespace, root: Path, children: list[subprocess.Popen]
) -> None:
    children.append(
        start_translator(
            root,
            'n64',
            TranslatorAddresses(pool='10.250.0', prefix='fd42:64::/96', mapping='fd42:100::2'),
            executable=args.tayga,
            static_control=args.static_egress_control,
        )
    )
    children.append(
        start_translator(
            root,
            'n46',
            TranslatorAddresses(pool='10.251.0', prefix='fd42:46::/96', mapping='fd42:200::2'),
            executable=args.tayga,
        )
    )


def _install_packet_rules(
    args: argparse.Namespace, root: Path, children: list[subprocess.Popen]
) -> None:
    observed_rules = []
    for rule in rules(
        egress_scope=args.egress_scope, static_control=args.static_egress_control
    ).splitlines():
        line = rule
        if 'policy ' not in rule:
            for verdict in ('accept', 'drop', 'goto', 'masquerade'):
                line = line.replace(' ' + verdict, ' counter ' + verdict)
        observed_rules.append(line)
    nft('\n'.join(observed_rules) + '\n')
    if os.environ.get('REFERENCE_TRACE') == '1':
        trace = (root / 'trace.log').open('w')
        children.append(
            subprocess.Popen(['/usr/sbin/nft', 'monitor', 'trace'], stdout=trace, stderr=trace)
        )
        trace.close()
        nft(
            'add table inet reference_trace\nadd chain inet reference_trace observe '
            '{type filter hook prerouting priority -301;policy accept;}\nadd rule inet '
            'reference_trace observe meta nftrace set 1\n'
        )


def _check_startup(children: list[subprocess.Popen]) -> None:
    time.sleep(0.1)
    if not all(child.poll() is None for child in children):
        message = 'Reference process failed at startup'
        raise AssertionError(message)


def _reference_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tayga', required=True)
    parser.add_argument(
        '--egress-scope',
        action='store_true',
        help='Also require different source groups to retain their distinct egress permissions.',
    )
    parser.add_argument(
        '--static-egress-control',
        action='store_true',
        help='Positive control with fixed source assignments and an ordinary egress set.',
    )
    args = parser.parse_args()
    if not (not args.static_egress_control or args.egress_scope):
        message = 'Control requires the egress matrix'
        raise AssertionError(message)
    if not (os.geteuid() == 0 and Path('/dev/net/tun').is_char_device()):
        message = 'The reference fixture requires root and a TUN device.'
        raise AssertionError(message)
    if {row['ifname'] for row in json.loads(command('ip', '-j', 'link').stdout)} != {'lo'}:
        message = 'Disposable namespace required'
        raise AssertionError(message)
    return args


def main() -> None:
    """Exercise the reference translator against the active access grants and conntrack state."""
    args = _reference_arguments()
    children, checks = [], []
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        try:
            _start_peers(args, root, children)
            _start_translators(args, root, children)
            _install_packet_rules(args, root, children)
            _check_startup(children)
            exercise(children, checks)
            if args.egress_scope:
                exercise_egress_scope(children)
            sys.stdout.write(
                (
                    json.dumps(
                        {
                            'status': 'pass',
                            'checks': checks,
                            'count': len(checks),
                            'static_egress_control': args.static_egress_control,
                            'witness_maps': 0,
                            'cross_family_metadata': False,
                            'custom_allocation_supervisor': False,
                        },
                        sort_keys=True,
                    )
                )
                + '\n'
            )
        except Exception:
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
                child.wait(timeout=2)
            sys.stderr.write(json.dumps({'completed_checks': checks}) + '\n')
            sys.stderr.write(str(command('nft', 'list', 'ruleset', check=False).stdout) + '\n')
            for path in root.glob('*.log'):
                sys.stderr.write(str(path.name + ': ' + path.read_text()[-18000:]) + '\n')
            for path in root.glob('*-state/*'):
                sys.stderr.write(str(path.name + ': ' + path.read_text()[-2048:]) + '\n')
            raise
        finally:
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
                child.wait(timeout=2)
            for name in ('c6', 'p6', 'c4', 'p4'):
                command('ip', 'netns', 'del', name, check=False)


if __name__ == '__main__':
    main()
