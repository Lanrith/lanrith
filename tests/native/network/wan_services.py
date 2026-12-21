"""Check the exact source and return path through both service firewalls."""

import ipaddress as ip
import json
import os
import pwd
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from lanrith.runtime.network import service_runtime
from tests.native.network.networkd_native import namespaced, run
from tests.support.checks import check_fixture

SERVICES = 'lanrith-services'
DNS = 'fd42:1234:5678:fe02::10'
NTP = 'fd42:1234:5678:fe02::40'
GATEWAY = 'fd42:1234:5678:fe02::1'
PROBE = 'from tests.native.network.wan_services import probe; probe()'


def probe() -> None:
    """Echo the observed source over UDP, using the service identity for its sockets."""
    mode, namespace, source, port, *targets = sys.argv[1:]
    if namespace == SERVICES:
        os.setuid(pwd.getpwnam('_chrony' if source == NTP else 'unbound').pw_uid)

    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
        client.settimeout(8)
        if mode == 'listen':
            client.bind((source, int(port)))
            _, peer = client.recvfrom(64)
            client.sendto(peer[0].encode(), peer)
        else:
            client.bind((source, 0))
            client.connect((targets[0], int(port)))
            client.send(b'test')
            sys.stdout.write(client.recv(64).decode())


def exchange(namespace: str, source: str, peer: str, listener: str, target: str) -> str:
    """Require a reply from the same address that the client contacted."""
    port = '123' if listener == NTP else '53'
    with ThreadPoolExecutor(max_workers=1) as servers:
        server = servers.submit(
            namespaced, peer, sys.executable, '-c', PROBE, 'listen', peer, listener, port
        )
        end = time.monotonic() + 5
        while not server.done() and time.monotonic() < end:
            if listener in namespaced(peer, 'ss', '-u', '-l', '-n', 'sport', '=', ':' + port):
                break
            time.sleep(0.1)
        response = namespaced(
            namespace, sys.executable, '-c', PROBE, 'send', namespace, source, port, target
        )
        server.result()
        return response


def start() -> None:
    """Set up the service firewall with the DNS and NTP listener identities."""
    for user in ('unbound', '_chrony'):
        run('useradd', '-Mr', user)
    service_runtime.start(json.loads(Path('/usr/share/lanrith/service-plane.json').read_bytes()))
    namespaced(SERVICES, 'sysctl', '-qw', 'net.ipv4.ip_unprivileged_port_start=53')


def verify_managed_clients() -> None:
    """Exercise delegated DNS and NTP replies through the managed VLAN egress guard."""
    run('useradd', '-Mr', 'freerad')
    start()
    source = '2001:db8:200:1022::24'
    subscriber = ('ip', '-n', 'subscriber')
    run(*subscriber, 'link', 'add', 'link', 'eth0', 'name', 'test22', 'type', 'vlan', 'id', '22')
    run(*subscriber, 'link', 'set', 'test22', 'up')
    run(*subscriber, 'addr', 'add', source + '/64', 'dev', 'test22', 'nodad')
    run(
        *subscriber,
        '-6',
        'route',
        'replace',
        'fd42:1234:5678:fe02::/64',
        'via',
        '2001:db8:200:1022::1',
        'dev',
        'test22',
    )

    for address in (DNS, NTP):
        check_fixture(exchange('subscriber', source, SERVICES, address, address) == GATEWAY)


def verify(state: dict, source: str, router: str, peer: str, upstream: str) -> None:
    """Route DNS through a dedicated service /64 or the narrower lease's fallback."""
    start()
    translated = state['service_sources'][DNS]
    if state['service_targets']:
        check_fixture(translated == '2001:db8:200:fe02::10')
        prefix = str(ip.IPv6Interface(translated + '/64').network)
        run('ip', '-n', 'isp', '-6', 'route', 'replace', prefix, 'via', router, 'dev', peer)
        check_fixture(exchange('subscriber', source, SERVICES, DNS, translated) == GATEWAY)
        check_fixture(exchange('subscriber', source, SERVICES, NTP, upstream) == GATEWAY)
    else:
        check_fixture(translated in state['ipv6'] or translated == '2001:db8:200::1')

    check_fixture(exchange('subscriber', source, SERVICES, DNS, DNS) == GATEWAY)
    check_fixture(exchange(SERVICES, DNS, 'isp', upstream, upstream) == translated)
