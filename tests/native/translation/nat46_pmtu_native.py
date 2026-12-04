"""Downstream IPv6 PMTU checks for the offline translator systemd fixture."""

import errno
import ipaddress as ip
import json
import os
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import tests.support.translation.translation_reference as ref
from tests.support.checks import check_fixture
from tests.support.translation.translation_reference import FOUR, SERVERS, SIX

ETHERNET_MTU = 1500


def bound_socket(
    namespace: str, address: str, port: int, kind: int = socket.SOCK_DGRAM
) -> socket.socket:
    """Create and bind a socket inside the selected fixture namespace."""
    with (
        Path('/proc/self/ns/net').open('rb') as original,
        Path('/run/netns/' + namespace).open('rb') as selected,
    ):
        os.setns(selected.fileno(), 0)
        try:
            fd = socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, kind)
        finally:
            os.setns(original.fileno(), 0)
    fd.settimeout(2)
    fd.bind((address, port))
    return fd


def small_round_trip(sender: socket.socket, peer: socket.socket) -> None:
    """Exchange a small request and reply across the translated path."""
    sender.send(b'small request')
    check_fixture(peer.recv(256) == b'small request')
    peer.send(b'small reply')
    check_fixture(sender.recv(256) == b'small reply')


def fragmentation_needed(sender: socket.socket, gateway: str) -> None:
    """Check the IPv4 fragmentation-needed response and discovered path MTU."""
    # Linux IP_MTU_DISCOVER / IP_PMTUDISC_DO, IP_RECVERR and IP_MTU.
    sender.setsockopt(socket.IPPROTO_IP, 10, 2)
    sender.setsockopt(socket.IPPROTO_IP, 11, 1)
    check_fixture(sender.getsockopt(socket.IPPROTO_IP, 14) == ETHERNET_MTU)
    payload = b'ordinary UDP data ' * 80
    sender.send(payload)
    try:
        sender.recv(2048)
    except OSError as error:
        if error.errno != errno.EMSGSIZE:
            raise AssertionError(repr(error)) from error
    else:
        msg = 'Expected fragmentation-needed on the IPv4 socket'
        raise AssertionError(msg)
    data, ancillary, _, _ = sender.recvmsg(2048, 128, socket.MSG_ERRQUEUE)
    check_fixture(data and payload.startswith(data))
    (message,) = (
        entry for level, kind, entry in ancillary if (level, kind) == (socket.IPPROTO_IP, 11)
    )
    number, origin, kind, code, _, mtu, _ = struct.unpack_from('=IBBBBII', message)
    check_fixture((number, origin, kind, code, mtu) == (errno.EMSGSIZE, 2, 3, 4, 1260))
    check_fixture(socket.inet_ntoa(message[20:24]) == gateway)
    check_fixture(sender.getsockopt(socket.IPPROTO_IP, 14) == mtu)


def _prepare_pmtu_routes(command: Callable, backend_link: str) -> None:
    for namespace, device, suffix in (('p6', 'small', '1'), ('backend6', 'eth0', '2')):
        command('ip', '-n', namespace, 'link', 'set', device, 'mtu', '1280', 'up')
        command(
            'ip',
            '-n',
            namespace,
            'addr',
            'add',
            backend_link + suffix + '/64',
            'dev',
            device,
            'nodad',
        )
    command('ip', '-n', 'backend6', 'link', 'set', 'lo', 'up')
    command('ip', '-n', 'backend6', '-6', 'route', 'add', 'default', 'via', backend_link + '1')
    command(
        'ip',
        '-n',
        'p6',
        'link',
        'add',
        'alternate',
        'type',
        'veth',
        'peer',
        'name',
        'alternate',
        'netns',
        'c6',
    )
    for namespace, suffix in (('p6', 'a001'), ('c6', 'a000')):
        command('ip', '-n', namespace, 'link', 'set', 'alternate', 'up')
        command(
            'ip', '-n', namespace, 'addr', 'add', SIX + suffix + '/127', 'dev', 'alternate', 'nodad'
        )
        command(*ref.inside(namespace, 'sysctl', '-qw', 'net.ipv6.conf.all.forwarding=1'))


def _check_client_mtu(command: Callable, embedded: str, mode: str, sender: socket.socket) -> None:
    if mode == 'client':
        # A Linux route change alone cannot delegate the error to
        # the other running translator, even with a shared mark.
        command('ip', '-6', 'route', 'add', embedded + '/128', 'dev', 'nat64-internal')
        sender.setsockopt(socket.IPPROTO_IP, 10, 2)
        sender.send(b'x' * 1400)
        sender.settimeout(0.5)
        try:
            sender.recv(2048)
        except TimeoutError:
            pass
        else:
            msg = 'Cross-translator PMTU was delivered'
            raise AssertionError(msg)
        sender.settimeout(2)
        command('ip', '-6', 'route', 'del', embedded + '/128', 'dev', 'nat64-internal')
        time.sleep(1)


def _configure_callback_mtu(command: Callable, mode: str, prefix: str) -> None:
    if mode == 'owner callback':
        # Only the returning error takes c6. Regular mapped traffic
        # still enters through its declared attachment.
        command(
            'ip',
            '-n',
            'p6',
            '-6',
            'route',
            'replace',
            prefix,
            'via',
            SIX + 'a000',
            'src',
            SIX + 'a001',
        )


def _check_callback_route(
    command: Callable, mode: str, prefix: str, peer: socket.socket, sender: socket.socket
) -> None:
    if mode == 'owner callback':
        command(
            'ip',
            '-n',
            'p6',
            '-6',
            'route',
            'replace',
            prefix,
            'via',
            SERVERS + '1',
            'src',
            SERVERS + '2',
        )
    small_round_trip(sender, peer)


def _check_grant_withdrawal(
    grant: str, mode: str, peer: socket.socket, sender: socket.socket
) -> None:
    if mode == 'directory callback':
        ref.nft(f'delete element inet lanrith tp_grants4 {{ {grant} }}')
        peer.send(b'after revocation')
        sender.settimeout(0.3)
        try:
            sender.recv(256)
        except TimeoutError:
            pass
        else:
            msg = 'A revoked directory callback was delivered'
            raise AssertionError(msg)


def _check_pmtu_counters(command: Callable) -> None:
    observed = json.loads(command('nft', '-j', 'list', 'table', 'inet', 'pmtu_observer').stdout)
    counts = [
        expression['counter']['packets']
        for row in observed['nftables']
        for expression in row.get('rule', {}).get('expr', [])
        if 'counter' in expression
    ]
    check_fixture(counts == [2, 1, 1, 0], counts)
    sys.stdout.write(
        'Observed two PTBs on p6, one on alternate c6 and one rejected on the sibling TUN\n'
    )
    sys.stdout.flush()


def nat46_pmtu(manifest: dict) -> None:
    """Exercise downstream IPv6 path MTU changes through NAT46."""
    command = ref.command
    backend_link = 'fd42:b0::'
    command('ip', 'netns', 'add', 'backend6')
    command(
        'ip',
        '-n',
        'p6',
        'link',
        'add',
        'small',
        'type',
        'veth',
        'peer',
        'name',
        'eth0',
        'netns',
        'backend6',
    )
    _prepare_pmtu_routes(command, backend_link)

    prefix = manifest['prefix']
    embedded = str(ip.ip_network(prefix).network_address + int(ip.ip_address(FOUR)))
    command(
        'ip', '-n', 'p6', '-6', 'route', 'add', prefix, 'via', SERVERS + '1', 'src', SERVERS + '2'
    )
    ref.nft(
        'table inet pmtu_observer {\n chain forward { type filter hook forward priority -2; '
        'policy accept;\n'
        + ''.join(
            f'iifname "{name}" oifname "{manifest["interface"]}" ip6 saddr {source} '
            f'ip6 daddr {embedded} icmpv6 type packet-too-big counter\n'
            for name, source in (('p6', SERVERS + '2'), ('c6', SIX + 'a001'))
        )
        + f'oifname "nat64-internal" ip6 daddr {embedded} icmpv6 type packet-too-big counter\n }}\n'
        + ' chain admitted { type filter hook forward priority 1; policy accept;\n'
        f'oifname "nat64-internal" ip6 daddr {embedded} icmpv6 type packet-too-big counter\n'
        f' }}\n}}\n'
    )
    for index, mode in enumerate(('client', 'owner callback', 'directory callback'), 1):
        mapping = manifest['mappings']['service' + str(index)]
        target, alias = mapping['ipv6'], mapping['ipv4']
        command('ip', '-n', 'p6', 'addr', 'del', target + '/64', 'dev', 'eth0')
        command('ip', '-n', 'backend6', 'addr', 'add', target + '/128', 'dev', 'lo', 'nodad')
        command('ip', '-n', 'p6', '-6', 'route', 'add', target + '/128', 'via', backend_link + '2')
        command('ip', '-6', 'route', 'add', target + '/128', 'via', SERVERS + '2', 'dev', 'p6')
        # Confirm that the moved endpoint and its new downstream hop answer
        # before the single-datagram PMTU and callback assertions begin.
        subprocess.run(
            ref.inside(
                'p6', 'ping', '-6', '-n', '-I', 'small', '-c', '3', '-i', '0.2', '-W', '1', target
            ),
            check=True,
            capture_output=True,
            timeout=5,
        )
        port = 0 if mode == 'client' else 22221 + index
        with (
            bound_socket('c4', FOUR, port) as sender,
            bound_socket('backend6', target, 11111) as peer,
        ):
            sender.connect((alias, 11111))
            peer.connect((embedded, sender.getsockname()[1]))
            if mode == 'directory callback':
                grant = f'{alias} . {FOUR} . udp . {port}'
                ref.nft(f'add element inet lanrith tp_grants4 {{ {grant} timeout 60s }}')
            if mode != 'client':
                peer.send(b'callback')
                check_fixture(sender.recv(256) == b'callback')
            small_round_trip(sender, peer)
            _check_client_mtu(command, embedded, mode, sender)
            _configure_callback_mtu(command, mode, prefix)
            try:
                fragmentation_needed(sender, manifest['ipv4'])
            except Exception:
                sys.stdout.write(
                    str(command('nft', 'list', 'table', 'inet', 'pmtu_observer').stdout) + '\n'
                )
                sys.stdout.flush()
                sys.stdout.write(
                    str(command('conntrack', '-L', '-f', 'ipv6', '-p', 'udp').stdout) + '\n'
                )
                sys.stdout.flush()
                raise
            _check_callback_route(command, mode, prefix, peer, sender)
            _check_grant_withdrawal(grant, mode, peer, sender)
        sys.stdout.write(
            f'{mode!s} received IPv4 type 3/code 4, MTU 1260, and completed a smaller transfer\n'
        )
        sys.stdout.flush()
    _check_pmtu_counters(command)
