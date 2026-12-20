#!/usr/bin/env python3
"""Exercise generated policy with real packets in private network namespaces."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time
from ipaddress import IPv4Address
from pathlib import Path
from socket import INADDR_ANY
from typing import TYPE_CHECKING, NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import pwd

from lanrith.compiler import intent
from lanrith.compiler import render as config
from lanrith.compiler.extensions import extension_network
from lanrith.compiler.firewall import firewall
from lanrith.compiler.network import service_plane
from tests.support.checks import check_fixture
from tests.support.policy.policy_agent import declaration as policy_declaration

UNSPECIFIED_IPV4 = str(IPv4Address(INADDR_ANY))

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence
    from subprocess import Popen
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


PROBE_DENIED = 10
MIN_CLIENTS = 2


SERVER = """
import json,selectors,socket,sys
selector=selectors.DefaultSelector()
for family in (socket.AF_INET,socket.AF_INET6):
    for protocol in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
        for port in (22,23,53,67,123,161,5353,8888,8889,9100,12345):
            stream=socket.socket(family,protocol)
            stream.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            if family==socket.AF_INET6:stream.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
            stream.bind(('::' if family==socket.AF_INET6 else '0.0.0.0',port))
            if protocol==socket.SOCK_STREAM:stream.listen(32)
            stream.setblocking(False)
            selector.register(stream,selectors.EVENT_READ,protocol)
open(sys.argv[1],'x').close()
while True:
    for key,_ in selector.select():
        if key.data==socket.SOCK_STREAM:
            connection,peer=key.fileobj.accept()
            with connection:connection.sendall(json.dumps({'peer':peer[0]}).encode())
        else:
            data,peer=key.fileobj.recvfrom(4096)
            with open(sys.argv[1]+'.events','a') as events:
                events.write(json.dumps({'peer':peer[0],'data':data.decode()})+'\\n')
            key.fileobj.sendto(json.dumps({'peer':peer[0],'data':data.decode()}).encode(),peer)
"""

CLIENT = """
import json, socket, sys

address, port, protocol = sys.argv[1:4]
family = socket.AF_INET6 if ':' in address else socket.AF_INET
with socket.socket(
    family, socket.SOCK_STREAM if protocol == 'tcp' else socket.SOCK_DGRAM
) as stream:
    stream.settimeout(0.6)
    try:
        if len(sys.argv) > 4:
            stream.bind((sys.argv[4], 0))
        stream.connect((address, int(port)))
        if protocol == 'udp':
            stream.send(b'lanrith-packet-test')
        result = json.loads(stream.recv(4096))
        print(json.dumps(result))
    except (TimeoutError, ConnectionError, OSError):
        sys.exit(10)
"""

RAW = """
import ipaddress,socket,struct,sys
source,destination,router_mac,client_mac,token,sport,dport=sys.argv[1:]
source,destination=ipaddress.ip_address(source),ipaddress.ip_address(destination)
def checksum(value):
    if len(value)%2:value+=b'\\0'
    total=sum(struct.unpack('!%dH'%(len(value)//2),value))
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535
payload=token.encode()
udp=struct.pack('!HHHH',int(sport),int(dport),8+len(payload),0)+payload
if source.version==4:
    header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),0,0,32,17,0,source.packed,destination.packed)
    header=header[:10]+struct.pack('!H',checksum(header))+header[12:]
    kind=0x0800
else:
    pseudo=source.packed+destination.packed+struct.pack('!I3xB',len(udp),17)
    udp=udp[:6]+struct.pack('!H',checksum(pseudo+udp) or 65535)+udp[8:]
    header=struct.pack('!IHBB16s16s',6<<28,len(udp),17,32,source.packed,destination.packed)
    kind=0x86dd
ethernet=bytes.fromhex(router_mac.replace(':',''))+bytes.fromhex(client_mac.replace(':',''))+struct.pack('!H',kind)
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW) as stream:
    stream.bind(('eth0',0));stream.send(ethernet+header+udp)
"""


def run(
    *arguments: str | bytes | Path, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a packet fixture command and collect its text output."""
    result = subprocess.run(
        arguments,
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=kwargs.pop('timeout', 20),
        **kwargs,
    )
    if result.returncode:
        raise RuntimeError(Path(arguments[0]).name + ' failed: ' + result.stderr[-1024:])
    return result


def ns(name: str, *arguments: str) -> subprocess.CompletedProcess:
    """Run a command in the named firewall fixture namespace."""
    return run('nsenter', '--net=/run/netns/' + name, '--', *arguments)


def load_router_policy(path: Path, policy: str) -> None:
    """Start each image policy with empty nftables in the fixture's private router namespace."""
    path.write_text('flush ruleset\n' + policy)
    ns('router', 'nft', '--file', str(path))


def ipv6_ready(attachments: Iterable[tuple[str, str]], seconds: int = 5) -> None:
    """Wait for kernel DAD before starting a fixture's packet deadlines."""
    deadline = time.monotonic() + seconds
    while True:
        states = []
        for namespace, interface in attachments:
            command = ('ip', '-6', '-j', 'address', 'show', 'dev', interface)
            rows = json.loads(
                (run(*command) if namespace is None else ns(namespace, *command)).stdout
            )
            states.extend(item for row in rows for item in row.get('addr_info', []))
        check_fixture(
            not any(item.get('dadfailed') for item in states), 'Fixture IPv6 address DAD failed.'
        )
        if not any(item.get('tentative') for item in states):
            return
        check_fixture(time.monotonic() < deadline, 'Fixture IPv6 address readiness expired.')
        time.sleep(0.05)


class ProbeTraffic(NamedTuple):
    """Transport, peer and optional source identity for a fixture connection."""

    protocol: str = 'tcp'
    peer: str | None = None
    user: str | None = None
    source: str | None = None


_PROBE_TRAFFIC_DEFAULTS = ProbeTraffic()


def probe(
    namespace: str,
    address: str,
    port: int,
    *,
    allowed: bool,
    traffic: ProbeTraffic = _PROBE_TRAFFIC_DEFAULTS,
) -> None:
    """Verify that the namespace observes the expected transport policy for an endpoint."""
    client = CLIENT
    if traffic.user is not None:
        # Synthetic package-account check; never run against a real router.
        client = (
            'import os,pwd; account=pwd.getpwnam('
            + repr(traffic.user)
            + '); os.setgroups([]); os.setgid(account.pw_gid); os.setuid(account.pw_uid)\n'
            + client
        )
    result = subprocess.run(
        [
            '/usr/bin/nsenter',
            '--net=/run/netns/' + namespace,
            '--',
            sys.executable,
            '-c',
            client,
            address,
            str(port),
            traffic.protocol,
            *([traffic.source] if traffic.source else []),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=5,
    )
    if result.returncode not in (0, 10) or (result.returncode == 0) != allowed:
        msg = (
            f'{namespace} to {address}:{port}/{traffic.protocol}: expected allowed={allowed}; '
            f'exit={result.returncode}; diagnostic={result.stderr[-1024:]}'
        )
        raise AssertionError(msg)
    check_fixture(
        not (traffic.peer is not None and json.loads(result.stdout)['peer'] != traffic.peer),
        'NAT or source-address preservation differs from the compiled policy.',
    )


class PacketRoute(NamedTuple):
    """Fixture topology and addresses for the source-identity check."""

    sender: str
    source: str
    destination: str
    router_interface: str


class PacketPorts(NamedTuple):
    """Transport ports of the fixture packet."""

    sport: int = 40000
    dport: int = 8888


_PACKET_PORTS_DEFAULTS = PacketPorts()


def reject_forgery(
    route: PacketRoute,
    marker: str,
    observer: str,
    work: Path,
    *,
    ports: PacketPorts = _PACKET_PORTS_DEFAULTS,
) -> None:
    """Verify that the firewall rejects traffic with an invalid source identity."""
    router_mac = json.loads(
        ns('router', 'ip', '-json', 'link', 'show', route.router_interface).stdout
    )[0]['address']
    client_mac = json.loads(ns(route.sender, 'ip', '-json', 'link', 'show', 'eth0').stdout)[0][
        'address'
    ]
    ns(
        route.sender,
        sys.executable,
        '-c',
        RAW,
        route.source,
        route.destination,
        router_mac,
        client_mac,
        marker,
        str(ports.sport),
        str(ports.dport),
    )
    time.sleep(0.1)
    path = work / (observer + '.ready.events')
    check_fixture(
        not (path.exists() and marker in path.read_text()),
        'A forged packet bypassed the mandatory source/forwarding guards.',
    )


def connection(router_name: str, client_name: str, addresses: Sequence[str], number: int) -> list:
    """Connect a client namespace to the fixture router and configure its addresses."""
    run('ip', 'netns', 'add', client_name)
    run('ip', 'link', 'add', router_name, 'type', 'veth', 'peer', 'name', 'peer' + str(number))
    run('ip', 'link', 'set', router_name, 'netns', 'router')
    run('ip', 'link', 'set', 'peer' + str(number), 'netns', client_name)
    ns(client_name, 'ip', 'link', 'set', 'peer' + str(number), 'name', 'eth0')
    for namespace, interface in (('router', router_name), (client_name, 'eth0')):
        ns(namespace, 'ip', 'link', 'set', 'lo', 'up')
        ns(namespace, 'ip', 'link', 'set', interface, 'up')
    peers = []
    for address in addresses:
        gateway = ipaddress.ip_interface(address)
        client = ipaddress.ip_address(int(gateway.network.network_address) + 2)
        if client == gateway.ip:
            client += 1
        flags = ['nodad'] if isinstance(gateway, ipaddress.IPv6Interface) else []
        ns('router', 'ip', 'address', 'add', address, 'dev', router_name, *flags)
        ns(
            client_name,
            'ip',
            'address',
            'add',
            str(client) + '/' + str(gateway.network.prefixlen),
            'dev',
            'eth0',
            *flags,
        )
        ns(
            client_name,
            'ip',
            '-' + str(gateway.version),
            'route',
            'add',
            'default',
            'via',
            str(gateway.ip),
        )
        peers.append((str(gateway.ip), str(client), gateway.version))
    return peers


def server(namespace: str, path: Path, uid: int | None = None) -> Popen:
    """Start a fixture server in the selected namespace and wait for its readiness signal."""
    ready = path / (namespace + '.ready')
    code = SERVER
    if uid is not None:
        path.chmod(0o755)
        events = Path(str(ready) + '.events')
        events.touch()
        os.chown(events, uid, uid)
        code = code.replace(
            'while True:',
            'import os; os.setgroups([]); os.setgid('
            + str(uid)
            + '); os.setuid('
            + str(uid)
            + ')\nwhile True:',
            1,
        )
    process = subprocess.Popen(
        [
            '/usr/bin/nsenter',
            '--net=/run/netns/' + namespace,
            '--',
            sys.executable,
            '-c',
            code,
            str(ready),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 5
    while not ready.exists():
        if process.poll() is not None or time.monotonic() > deadline:
            process.terminate()
            raise AssertionError(
                'Synthetic listener could not start: ' + process.communicate(timeout=5)[1][-1024:]
            )
        time.sleep(0.02)
    return process


def reject_extension_tuple_reuse(work: Path, gateway: str, client: str) -> None:
    """Check isolation between service traffic and an extension using the same tuple."""
    ready = work / 'extension-tuple-ready'
    code = """
import socket, sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
    stream.bind((sys.argv[1], 40000))
    stream.settimeout(2)
    stream.sendto(b'legitimate-extension-flow', (sys.argv[2], 8888))
    stream.recvfrom(4096)
    open(sys.argv[3], 'x').close()
    try:
        data, peer = stream.recvfrom(4096)
    except TimeoutError:
        sys.exit(0)
    sys.exit(20)
"""
    process = subprocess.Popen(
        [
            '/usr/bin/nsenter',
            '--net=/run/netns/extension-client',
            '--',
            sys.executable,
            '-c',
            code,
            client,
            gateway,
            str(ready),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 4
        while not ready.exists():
            check_fixture(
                not (process.poll() is not None or time.monotonic() > deadline),
                'The legitimate extension tuple was not established.',
            )
            time.sleep(0.02)
        ns(
            'router',
            sys.executable,
            '-c',
            'import os,socket,sys; os.setgroups([]); os.setgid(1802); os.setuid(1802); '
            's=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); '
            's.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((sys.argv[1],8888)); '
            '\ntry:s.sendto(b"wrong-uid-stale-tuple",(sys.argv[2],40000))\n'
            'except PermissionError:pass',
            gateway,
            client,
        )
        _, diagnostic = process.communicate(timeout=5)
        if process.returncode != 0:
            raise AssertionError(
                'Another UID reused an extension tuple: ' + diagnostic.decode()[-512:]
            )
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=5)


def _extension_probe_policy() -> tuple[dict, dict, dict]:
    value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
    value['services']['dns'] = {'enabled': False}
    value['services']['ntp'] = {'enabled': False}
    value['observability'] = {'metrics': {'enabled': True, 'clients': [{'network': 'home'}]}}
    value = config.normalize(value)
    value['networks']['rescue'] = {
        'name': 'rescue0',
        'addresses': ['198.18.0.11/24'],
        'forwarding': False,
        'ra': False,
    }
    plane = service_plane.topology(value)
    listeners = [
        {
            'user': 'example-agent',
            'network': 'home',
            'address': address,
            'sources': [prefix],
            'protocol': protocol,
            'port': 8888,
        }
        for address, prefix in (
            ('192.168.10.1', '192.168.10.0/24'),
            ('fd42:1000:1000:10::1', 'fd42:1000:1000:10::/64'),
        )
        for protocol in ('tcp', 'udp')
    ]
    listeners.append(
        {
            'user': 'example-agent',
            'network': 'rescue',
            'address': '198.18.0.11',
            'sources': ['198.18.0.0/24'],
            'protocol': 'tcp',
            'port': 8888,
        }
    )
    plan = extension_network.resolve(
        value,
        [
            extension_network.declarations(
                {
                    'listeners': listeners,
                    'services': [
                        {'user': 'example-agent', 'service': 'metrics', 'family': family}
                        for family in (4, 6)
                    ],
                },
                {'users': [{'name': 'example-agent', 'uid': 1801, 'gid': 1801}], 'groups': []},
            )
        ],
    )
    return value, plane, plan


def _check_extension_ingress(client: list, oob: list, wan: str, work: Path) -> None:
    for gateway, address, family in client:
        probe('extension-client', gateway, 8888, allowed=True)
        probe(
            'extension-client',
            gateway,
            8888,
            allowed=True,
            traffic=ProbeTraffic(protocol='udp'),
        )
        probe('extension-client', gateway, 8889, allowed=False)
        probe('extension-client', oob[0][0], 8888, allowed=False)
        reject_forgery(
            PacketRoute(
                sender='upstream', source=address, destination=gateway, router_interface=wan
            ),
            marker='extension-wrong-ingress-' + str(family),
            observer='router',
            work=work,
        )
    probe('extension-oob', oob[0][0], 8888, allowed=True)


def _check_extension_metrics_access(plane: dict, plan: dict, work: Path) -> None:
    for address in plane['endpoints']['metrics']:
        for uid, allowed in ((1801, True), (1802, False), (65534, False)):
            code = (
                'import os; os.setgroups([]); os.setgid('
                + str(uid)
                + '); os.setuid('
                + str(uid)
                + ')\n'
                + CLIENT
            )
            result = subprocess.run(
                [
                    '/usr/bin/nsenter',
                    '--net=/run/netns/router',
                    '--',
                    sys.executable,
                    '-c',
                    code,
                    address,
                    '9100',
                    'tcp',
                ],
                check=False,
                capture_output=True,
                timeout=5,
            )
            if result.returncode not in (0, 10) or (result.returncode == 0) != allowed:
                raise AssertionError(
                    'Managed metrics access differs for extension UID '
                    + str(uid)
                    + ': '
                    + result.stderr.decode()[-512:]
                )
        probe('router', address, 8888, allowed=False)
        reject_forgery(
            PacketRoute(
                sender='extension-client',
                source=plan['services'][0 if ':' not in address else 1]['source'],
                destination=address,
                router_interface='lan',
            ),
            marker='extension-host-source-forgery-' + str(':' in address),
            observer='services',
            work=work,
            ports=PacketPorts(dport=9100),
        )


def _check_extension_egress(uplink: list, client: list, work: Path) -> None:
    for _, remote, _ in uplink:
        code = 'import os; os.setgroups([]); os.setgid(1801); os.setuid(1801)\n' + CLIENT
        result = subprocess.run(
            [
                '/usr/bin/nsenter',
                '--net=/run/netns/router',
                '--',
                sys.executable,
                '-c',
                code,
                remote,
                '8888',
                'tcp',
            ],
            check=False,
            capture_output=True,
            timeout=5,
        )
        check_fixture(
            result.returncode == PROBE_DENIED,
            'Extension obtained undeclared external access.',
        )
    reject_extension_tuple_reuse(work, client[0][0], client[0][1])


def _install_extension_accounts(work: Path) -> None:
    passwd = Path('/etc/passwd').read_text()
    if not any(line.startswith('lanrith-metrics:') for line in passwd.splitlines()):
        passwd += 'lanrith-metrics:*:1803:1803:Fixture:/nonexistent:/usr/sbin/nologin\n'
    for uid in (1801, 1802):
        try:
            pwd.getpwuid(uid)
        except KeyError:
            continue
        msg = 'Synthetic extension UID is occupied.'
        raise AssertionError(msg)
    (work / 'passwd').write_text(passwd)
    run('mount', '--bind', str(work / 'passwd'), '/etc/passwd')


def exercise_extensions() -> None:
    """Use arbitrary extension names/UIDs; no private application is installed."""
    value, plane, plan = _extension_probe_policy()
    with tempfile.TemporaryDirectory(prefix='lanrith-extension-packets.') as temporary:
        work = Path(temporary)
        # Give the namespace parser its generated service identity through a
        # private bind mount; never edit the host account registry.

        _install_extension_accounts(work)
        processes, namespaces = (
            [],
            ['router', 'extension-client', 'extension-oob', 'upstream', 'services'],
        )
        try:
            run('ip', 'netns', 'add', 'router')
            client = connection(
                'lan', 'extension-client', value['networks']['home']['addresses'], 1
            )
            oob = connection(
                'rescue0', 'extension-oob', value['networks']['rescue']['addresses'], 2
            )
            wan = value['hardware']['interfaces'][value['uplink']['interface']]['name']
            uplink = connection(wan, 'upstream', ['198.51.100.1/24', '2001:db8:ffff::1/64'], 3)
            connection(plane['host_link'], 'services', plane['host_addresses'], 4)
            ns('services', 'ip', 'link', 'set', 'eth0', 'name', plane['service_link'])
            for address in plane['endpoints']['metrics']:
                ns(
                    'services',
                    'ip',
                    'address',
                    'add',
                    address + ('/32' if ':' not in address else '/128'),
                    'dev',
                    plane['service_link'],
                    *(['nodad'] if ':' in address else []),
                )
            for _, remote, family in uplink:
                ns('router', 'ip', '-' + str(family), 'route', 'add', 'default', 'via', remote)
            sysctls = work / 'routing.conf'
            activation = firewall.activation(value)
            sysctls.write_text(
                activation['usr/lib/lanrith/firewall-forwarding.conf'] + firewall.sysctls()
            )
            host_rules, peer_rules = work / 'host.nft', work / 'peer.nft'
            load_router_policy(host_rules, firewall.render(value, extension_rules=plan))
            peer_rules.write_text(
                service_plane.namespace_firewall(value, plane, extension_rules=plan)
            )
            ns('router', '/usr/lib/systemd/systemd-sysctl', str(sysctls))
            ns('services', 'nft', '--file', str(peer_rules))
            processes.append(server('router', work, uid=1801))
            processes.append(server('services', work))
            processes.append(server('upstream', work))
            _check_extension_ingress(client, oob, wan, work)
            _check_extension_metrics_access(plane, plan, work)
            _check_extension_egress(uplink, client, work)
            # Removing the declarations removes every new listener/dependency;
            # fresh connections cannot inherit their previous permission.
            load_router_policy(host_rules, firewall.render(value))
            peer_rules.write_text(service_plane.namespace_firewall(value, plane))
            ns('router', '/usr/lib/systemd/systemd-sysctl', str(sysctls))
            ns('services', 'nft', '--file', str(peer_rules))
            for gateway, _, _ in client:
                probe('extension-client', gateway, 8888, allowed=False)
        finally:
            for process in processes:
                process.terminate()
                try:
                    process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate(timeout=5)
            for namespace in reversed(namespaces):
                subprocess.run(
                    ['/usr/bin/ip', 'netns', 'delete', namespace], check=False, capture_output=True
                )
            run('umount', '/etc/passwd')
    sys.stdout.write(
        'Generic extension listeners, managed metrics UID access, OOB, spoof/stale-tuple '
        'denial and removal passed.\n'
    )


def _check_client_services(clients: list, uplink: list, value: dict, work: Path) -> None:
    for namespace, key, addresses in clients:
        for gateway, _address, family in addresses:
            probe(
                namespace,
                gateway,
                value['administration'].get('ssh_port', 22),
                allowed=key in value['administration']['networks'],
            )
            probe(namespace, gateway, 23, allowed=False)
            probe(
                namespace,
                gateway,
                53,
                allowed=bool(value['networks'][key].get('dns')),
                traffic=ProbeTraffic(protocol='udp'),
            )
            for port in (123, 161, 5353, 12345):
                probe(
                    namespace,
                    gateway,
                    port,
                    allowed=False,
                    traffic=ProbeTraffic(protocol='udp'),
                )
            remote = next(peer for _, peer, version in uplink if version == family)
            # Both examples provide IPv4 masquerading and local-only IPv6.
            # The upstream has a return route even for the denied IPv6 probe.
            allowed = family == intent.IPV4
            peer = '198.51.100.1' if allowed else None
            probe(namespace, remote, 8888, allowed=allowed, traffic=ProbeTraffic(peer=peer))
            probe(
                namespace,
                remote,
                8888,
                allowed=allowed,
                traffic=ProbeTraffic(protocol='udp', peer=peer),
            )
            # Observe the upstream receiver, so asymmetric replies cannot
            # make an admitted spoof look like a correctly rejected packet.
            spoof = '203.0.113.99' if family == intent.IPV4 else '2001:db8:dead::99'
            ns(
                namespace,
                'ip',
                'address',
                'add',
                spoof + ('/32' if family == intent.IPV4 else '/128'),
                'dev',
                'eth0',
                *(['nodad'] if family == intent.IPV6 else []),
            )
            token = 'spoof-' + namespace + '-' + str(family)
            ns(
                namespace,
                sys.executable,
                '-c',
                'import socket,sys; s=socket.socket(socket.AF_INET6 if ":" in '
                'sys.argv[1] else '
                'socket.AF_INET,socket.SOCK_DGRAM); s.bind((sys.argv[1],0)); '
                's.sendto(sys.argv[3].encode(),(sys.argv[2],8888))',
                spoof,
                remote,
                token,
            )
            time.sleep(0.05)
            events = (work / 'upstream.ready.events').read_text()
            check_fixture(
                token not in events,
                'A source outside the declared network reached the uplink.',
            )
            # A synthetic global IPv6 source would otherwise remain
            # preferred for later UDP replies to the upstream peer.
            ns(
                namespace,
                'ip',
                'address',
                'del',
                spoof + ('/32' if family == intent.IPV4 else '/128'),
                'dev',
                'eth0',
            )


def _check_inter_network_access(first: tuple, second: tuple, value: dict, rules: Path) -> None:
    for left, right in ((first, second), (second, first)):
        for _, address, _ in right[2]:
            probe(left[0], address, 8888, allowed=False)
    value['access']['rules'] += [
        {
            'action': 'allow',
            'from': first[1],
            'to': second[1],
            'protocol': 'tcp',
            'ports': [8888],
        }
    ]
    load_router_policy(rules, config.render(value)['etc/nftables.conf'])
    for _, address, family in second[2]:
        probe(
            first[0],
            address,
            8888,
            allowed=True,
            traffic=ProbeTraffic(
                peer=next(peer for _, peer, version in first[2] if version == family)
            ),
        )
        probe(first[0], address, 8889, allowed=False)
    for _, address, _ in first[2]:
        probe(second[0], address, 8888, allowed=False)


def _check_host_port_selection(first: tuple, second: tuple, value: dict, rules: Path) -> None:
    target = next(address for _, address, version in second[2] if version == intent.IPV4)
    scoped = {
        'action': 'deny',
        'from': first[1],
        'to': {'network': second[1], 'addresses': target},
        'protocol': 'tcp',
        'ports': [8888],
    }
    value['access']['rules'].insert(0, scoped)
    load_router_policy(rules, config.render(value)['etc/nftables.conf'])
    probe(first[0], target, 8888, allowed=False)
    for _, address, version in second[2]:
        if version == intent.IPV6:
            probe(first[0], address, 8888, allowed=True)
    value['access']['rules'][0]['action'] = 'allow'
    value['access']['rules'].pop()
    load_router_policy(rules, config.render(value)['etc/nftables.conf'])
    probe(first[0], target, 8888, allowed=True)
    probe(first[0], target, 8888, allowed=False, traffic=ProbeTraffic(protocol='udp'))
    probe(first[0], target, 8889, allowed=False)


def _check_client_forwarding(first: tuple, value: dict, wan: str, work: Path) -> None:
    for _, address, family in first[2]:
        try:
            probe(
                'upstream',
                address,
                8888,
                allowed=True,
                traffic=ProbeTraffic(protocol='udp'),
            )
        except AssertionError:
            sys.stdout.write(
                ('Synthetic route diagnostic: ' + ns('router', 'ip', '-6', 'route').stdout) + '\n'
            )
            sys.stdout.flush()
            sys.stdout.write(
                (
                    'Synthetic upstream route diagnostic: '
                    + ns('upstream', 'ip', '-6', 'route').stdout
                )
                + '\n'
            )
            sys.stdout.flush()
            sys.stdout.write(
                ('Synthetic client route diagnostic: ' + ns(first[0], 'ip', '-6', 'route').stdout)
                + '\n'
            )
            sys.stdout.flush()
            raise
        subnet = next(
            ipaddress.ip_interface(item).network
            for item in value['networks'][first[1]]['addresses']
            if ipaddress.ip_interface(item).version == family
        )
        fake = str(ipaddress.ip_address(int(subnet.network_address) + 99))
        reject_forgery(
            PacketRoute(
                sender='upstream',
                source=fake,
                destination=address,
                router_interface=wan,
            ),
            marker='wan-forgery-' + str(family),
            observer=first[0],
            work=work,
        )


def _check_disabled_forwarding(
    second: tuple, first: tuple, uplink: list, value: dict, work: Path
) -> None:
    for _, address, family in second[2]:
        probe(first[0], address, 8888, allowed=False)
        probe('upstream', address, 8888, allowed=False)
        other = next(peer for _, peer, version in first[2] if version == family)
        remote = next(peer for _, peer, version in uplink if version == family)
        probe(second[0], other, 8888, allowed=False)
        probe(second[0], remote, 8888, allowed=False)
    source_interface = value['networks'][first[1]]['name']
    remote4 = next(peer for _, peer, version in uplink if version == intent.IPV4)
    remote6 = next(peer for _, peer, version in uplink if version == intent.IPV6)
    reject_forgery(
        PacketRoute(
            sender=first[0],
            source=UNSPECIFIED_IPV4,
            destination=remote4,
            router_interface=source_interface,
        ),
        marker='dhcp-source-forward',
        observer='upstream',
        work=work,
        ports=PacketPorts(sport=68, dport=67),
    )
    reject_forgery(
        PacketRoute(
            sender=first[0],
            source='fe80::99',
            destination=remote6,
            router_interface=source_interface,
        ),
        marker='link-local-forward',
        observer='upstream',
        work=work,
    )


def _check_upstream_ingress(uplink: list) -> None:
    for _, remote, _family in uplink:
        probe('router', remote, 8888, allowed=False)
        probe(
            'router',
            remote,
            53,
            allowed=False,
            traffic=ProbeTraffic(protocol='udp', user='unbound'),
        )
        probe(
            'router',
            remote,
            53,
            allowed=False,
            traffic=ProbeTraffic(protocol='udp', user='nobody'),
        )


def _configure_packet_network(
    work: Path, value: dict, namespaces: list
) -> tuple[list, str, list, Path]:
    sysctls = work / 'routing.conf'
    activation = firewall.activation(value)
    sysctls.write_text(activation['usr/lib/lanrith/firewall-forwarding.conf'] + firewall.sysctls())
    wan = value['hardware']['interfaces'][value['uplink']['interface']]['name']
    uplink = connection(wan, 'upstream', ['198.51.100.1/24', '2001:db8:ffff::1/64'], 0)
    for _gateway, remote, family in uplink:
        ns('router', 'ip', '-' + str(family), 'route', 'add', 'default', 'via', remote)
    clients = []
    for index, (key, network) in enumerate(value['networks'].items(), 1):
        namespace = 'client' + str(index)
        namespaces.append(namespace)
        clients.append(
            (
                namespace,
                key,
                connection(network['name'], namespace, network['addresses'], index),
            )
        )
    return uplink, wan, clients, sysctls


def _check_upstream_routes(uplink: list, first_client: tuple, value: dict, rules: Path) -> str:
    remote6 = next(peer for _, peer, family in uplink if family == intent.IPV6)
    client6 = next(peer for _, peer, family in first_client[2] if family == intent.IPV6)
    network = value['networks'][first_client[1]]
    network['ipv6_upstream_routes'] = [remote6 + '/128']
    load_router_policy(rules, config.render(value)['etc/nftables.conf'])
    for protocol in ('tcp', 'udp'):
        probe(
            first_client[0],
            remote6,
            8888,
            allowed=True,
            traffic=ProbeTraffic(protocol=protocol, peer=client6),
        )
    del network['ipv6_upstream_routes']
    load_router_policy(rules, config.render(value)['etc/nftables.conf'])
    return remote6


def _stop_packet_guests(processes: list, namespaces: list) -> None:
    for process in processes:
        process.terminate()
        try:
            process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)
    for namespace in reversed(namespaces):
        subprocess.run(
            ['/usr/bin/ip', 'netns', 'delete', namespace], check=False, capture_output=True
        )


def _packet_fixture_declaration(example: str) -> dict:
    value = config.load(Path(__file__).resolve().parents[3] / 'examples' / example)
    # Core services have a separate native namespace/daemon fixture.
    # This topology isolates routed access, NAT44 and source validation.
    value['services']['dns'] = {'enabled': False}
    value['services']['ntp'] = {'enabled': False}
    value = config.normalize(value)
    next(iter(value['networks'].values()))['routed_prefixes'] = ['10.30.0.0/16']
    return value


def _check_cold_dns_paths(files: dict, work: Path, clients: tuple[str, ...]) -> None:
    """Test both DNS transports through the host firewall without a warm neighbour cache."""
    plane = json.loads(files['usr/share/lanrith/service-plane.json'])
    host, peer = plane['host_link'], plane['service_link']
    host_mac, peer_mac = plane['macs']
    processes = []
    run('ip', 'netns', 'add', 'services')
    try:
        ns(
            'router',
            'ip',
            'link',
            'add',
            host,
            'address',
            host_mac,
            'type',
            'veth',
            'peer',
            'name',
            peer,
            'address',
            peer_mac,
            'netns',
            'services',
        )
        for namespace, side in (('router', 'host'), ('services', 'peer')):
            batch = work / (side + '.ip')
            batch.write_text(files['etc/lanrith/service-network/' + side + '.ip'])
            ns(namespace, 'ip', '-batch', str(batch))

        processes.append(server('services', work))
        ns('router', 'ip', '-6', 'addr', 'del', 'fe80::1/64', 'dev', host)
        ns('router', 'ip', '-6', 'neigh', 'flush', 'dev', host)
        ns('services', 'ip', '-6', 'neigh', 'flush', 'dev', peer)
        for client in clients:
            for target in plane['endpoints']['dns']:
                for protocol in ('tcp', 'udp'):
                    probe(client, target, 53, allowed=True, traffic=ProbeTraffic(protocol=protocol))
    finally:
        _stop_packet_guests(processes, ['services'])


def _check_policy_outage(clients: list, upstream: str, rules: Path) -> None:
    """Route static traffic before startup and after loss of policy readiness."""
    value = config.load(Path(__file__).resolve().parents[3] / 'examples/segmented.yaml')
    value['uplink']['ipv4'] = {'address': '198.51.100.1/24', 'gateway': upstream}
    value['uplink']['ipv6'] = 'disabled'
    value['identity'] = policy_declaration()['identity']
    value['identity']['directories']['directory']['url'] = 'ldaps://[fd42:1000:1000:10::30]:636'
    value['identity']['policy']['networks'] = ['guest']
    value['access']['rules'] = [
        {'action': 'deny', 'from': 'home', 'to': 'uplink', 'protocol': 'tcp', 'ports': [8889]},
        {
            'action': 'allow',
            'from': 'home',
            'to': 'uplink',
            'protocol': 'tcp',
            'ports': [12345],
            'authorization': 'directory',
        },
        {'action': 'allow', 'from': ['home', 'guest'], 'to': 'uplink', 'authorization': 'owner'},
    ]
    files = config.render(value)
    # This isolated router has no packaged directory reader account.
    policy = files['etc/nftables.conf'].replace('"router-policy-reader"', '65534')
    load_router_policy(rules, policy + files['usr/lib/lanrith-build/policy-egress.nft'])
    home, guest = (client[0] for client in clients)

    def check_access(*, ready: bool) -> None:
        probe(home, upstream, 8888, allowed=True, traffic=ProbeTraffic(peer='198.51.100.1'))
        probe(home, upstream, 8889, allowed=False)
        probe(home, upstream, 12345, allowed=ready)
        probe(guest, upstream, 8888, allowed=False)

    check_access(ready=False)
    _check_cold_dns_paths(files, rules.parent, (home, guest))
    ns(
        'router',
        'nft',
        'add element inet lanrith tp_grants4 '
        f'{{ 192.168.10.2 . {upstream} . tcp . 12345 timeout 60s }}',
    )
    ns('router', 'nft', 'add element inet lanrith tp_started { 0 }')
    check_access(ready=True)
    # Leave the grant in place to prove that a stale permit is insufficient.
    ns('router', 'nft', 'flush set inet lanrith tp_started')
    check_access(ready=False)
    ns('router', 'nft', 'add element inet lanrith tp_history4 { 192.168.10.2 }')
    probe(home, upstream, 8888, allowed=False)


def exercise(example: str) -> None:
    """Exercise the example's rendered firewall policy between isolated fixture networks."""
    value = _packet_fixture_declaration(example)
    with tempfile.TemporaryDirectory(prefix='lanrith-packets.') as temporary:
        work = Path(temporary)
        run('ip', 'netns', 'add', 'router')
        processes, namespaces = [], ['router', 'upstream']
        try:
            uplink, wan, clients, sysctls = _configure_packet_network(work, value, namespaces)
            rules = work / 'policy.nft'
            load_router_policy(rules, config.render(value)['etc/nftables.conf'])
            ns('router', '/usr/lib/systemd/systemd-sysctl', str(sysctls))
            processes.extend(server(namespace, work) for namespace in namespaces)
            first_client = clients[0]
            next_hop = next(
                address for _, address, family in first_client[2] if family == intent.IPV4
            )
            ns(first_client[0], 'ip', 'address', 'add', '10.30.0.2/16', 'dev', 'eth0')
            ns('router', 'ip', 'route', 'add', '10.30.0.0/16', 'via', next_hop)
            upstream = next(address for _, address, family in uplink if family == intent.IPV4)
            probe(
                first_client[0],
                upstream,
                8888,
                allowed=True,
                traffic=ProbeTraffic(peer='198.51.100.1', source='10.30.0.2'),
            )
            _check_client_services(clients, uplink, value, work)
            # A private upstream route makes the named IPv6 destination reachable
            # under the same access rule, preserving the client's source address.
            remote6 = _check_upstream_routes(uplink, first_client, value, rules)
            for gateway, _remote, family in uplink:
                probe('upstream', gateway, 22, allowed=False)
                for _, _, addresses in clients:
                    for _, address, version in addresses:
                        if family == version:
                            probe('upstream', address, 8888, allowed=False)
            if len(clients) >= MIN_CLIENTS:
                first, second = clients[:2]
                _check_inter_network_access(first, second, value, rules)
                # The same generic selector narrows a routed exception to
                # one host and one protocol; list ordering can deny it again.
                _check_host_port_selection(first, second, value, rules)
                # Even an explicit wildcard permit cannot override isolation,
                # internal-source validation on WAN, or DHCP/link-local guards.
                # Allow the first LAN to return traffic to the private upstream peer.
                value['networks'][first[1]]['ipv6_upstream_routes'] = [remote6 + '/128']
                value['networks'][second[1]]['forwarding'] = False
                value['access'] = {'rules': [{'action': 'allow', 'from': 'any', 'to': 'any'}]}
                load_router_policy(rules, config.render(value)['etc/nftables.conf'])
                _check_client_forwarding(first, value, wan, work)
                _check_disabled_forwarding(second, first, uplink, value, work)
            # Host output uses generated service permissions, not the access list.
            _check_upstream_ingress(uplink)
            # An undeclared attachment must not inherit even wildcard owner
            # permission or impersonate sources from a declared LAN.
            namespaces.append('unconfigured')
            connection('unexpected0', 'unconfigured', ['172.31.99.1/24', 'fd42:ffff::1/64'], 100)
            value['access'] = {
                'rules': [{'action': 'allow', 'from': 'any', 'to': 'any', 'authorization': 'owner'}]
            }
            load_router_policy(rules, config.render(value)['etc/nftables.conf'])
            for _, address, family in first_client[2]:
                remote = next(peer for _, peer, version in uplink if version == family)
                reject_forgery(
                    PacketRoute(
                        sender='unconfigured',
                        source=address,
                        destination=remote,
                        router_interface='unexpected0',
                    ),
                    marker='undeclared-interface-' + str(family),
                    observer='upstream',
                    work=work,
                )
            if example == 'segmented.yaml':
                _check_policy_outage(clients, upstream, rules)
        finally:
            _stop_packet_guests(processes, namespaces)
    sys.stdout.write(
        (
            str(
                example + ': management, ordered host/port policy, '
                'isolation, NAT44, IPv4/IPv6 spoof guards '
                'and denied host egress passed.'
            )
        )
        + '\n'
    )


def main() -> None:
    """Send the fixture traffic through the generated rules in private network namespaces."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--isolated', action='store_true')
    args = parser.parse_args()
    if not args.isolated:
        if os.geteuid() != 0:
            msg = 'Packet checks require an isolated root namespace.'
            raise SystemExit(msg)
        run(
            'unshare',
            '--mount',
            '--net',
            '--fork',
            '--propagation',
            'private',
            '--',
            sys.executable,
            str(Path(__file__).resolve()),
            '--isolated',
            timeout=180,
        )
        sys.stdout.write('Both synthetic topologies passed native IPv4 and IPv6 packet checks.\n')
        return
    Path('/run/netns').mkdir(parents=True, exist_ok=True)
    run('mount', '-t', 'tmpfs', '-o', 'mode=0700', 'tmpfs', '/run/netns')
    for example in ('minimal.yaml', 'segmented.yaml'):
        exercise(example)
    exercise_extensions()


if __name__ == '__main__':
    main()
