#!/usr/bin/python3
"""Qualify the collector with a small Avahi object budget in an isolated systemd VM."""

import argparse
import json
import os
import socket
import sys
import time
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from socket import SocketType

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tests.native.discovery.discovery_dns_native import (
    CHILD,
    DEVICE,
    READER,
    DiscoveryProfile,
    ProfileHooks,
    announce,
    device_socket,
    prepare,
    qualify_source_ranges,
)
from tests.native.discovery.discovery_publisher_native import dns_name
from tests.native.dns.unbound_native import run
from tests.support.checks import check_fixture

DNS_HEADER_BYTES = 12


def limit_objects(_platform: Path, _files: dict) -> None:
    """Lower Avahi's object limit to exercise publisher capacity handling."""
    path = Path('/etc/avahi/avahi-daemon.conf')
    path.write_text(path.read_text().replace('[server]\n', '[server]\nobjects-per-client-max=8\n'))


def journal(unit: str) -> str:
    """Read the service's journal messages for the current boot."""
    return run('journalctl', '-b', '-u', unit, '-o', 'cat', '--no-pager').stdout


def records() -> list:
    """Decode collector observations from the discovery bridge journal."""
    return [
        json.loads(line)
        for line in journal('discovery-bridge-collector').splitlines()
        if line.startswith('{')
    ]


@contextmanager
def question_socket() -> Iterator[SocketType]:
    """Open a packet socket on the LAN and restore the caller's network namespace."""
    with Path('/proc/self/ns/net').open('rb') as original, Path('/run/netns/lan').open('rb') as lan:
        os.setns(lan.fileno(), 0)
        try:
            packet = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        finally:
            os.setns(original.fileno(), 0)
    with packet:
        packet.bind(('eth0', 0))
        yield packet


def wait_questions(packet: SocketType, labels: Iterable[str]) -> None:
    """Wait until the socket has observed a question for each requested local name."""
    missing = {label + '.local.' for label in labels}
    deadline = time.monotonic() + 5
    while missing:
        packet.settimeout(max(0.01, deadline - time.monotonic()))
        frame = packet.recv(65535)
        udp = 14 + 4 * (frame[14] & 15)
        if frame[23] == socket.IPPROTO_UDP and frame[udp + 2 : udp + 4] == (5353).to_bytes(2):
            message = frame[udp + 8 :]
            if len(message) >= DNS_HEADER_BYTES and not message[2] & 128:
                offset = 12
                for _ in range(int.from_bytes(message[4:6], 'big')):
                    name, offset = dns_name(message, offset)
                    missing.discard(name)
                    offset += 4
        if time.monotonic() >= deadline:
            raise AssertionError(missing)


def exercise(platform: Path, bridge: Path, collector: Path) -> None:
    """Check discovery behavior when Avahi reaches its configured object limit."""
    endpoints = prepare(
        platform,
        bridge,
        profile=DiscoveryProfile(
            discovery_only=False, dns64=False, collector_scopes=True, collector_binary=collector
        ),
        hooks=ProfileHooks(install_profile=limit_objects),
    )

    def query(label: str, *, check: bool = True) -> str:
        return run(
            'ip',
            'netns',
            'exec',
            'lan',
            'dig',
            '+tries=1',
            '+time=9',
            '-b',
            READER[0],
            '@' + endpoints['discovery'][0],
            label + '.' + CHILD,
            'A',
            check=check,
        ).stdout

    with device_socket() as peer:
        qualify_source_ranges(endpoints, peer)
        losses = sum(row.get('event') == 'discovery_epoch_lost' for row in records())
        start = run(
            'systemctl', 'show', '-p', 'InvocationID', '--value', 'discovery-bridge-collector'
        ).stdout
        names = ['ordinary-' + str(index) for index in range(6)]
        with question_socket() as packet, ThreadPoolExecutor(max_workers=len(names)) as pool:
            queries = [pool.submit(query, name) for name in names]
            wait_questions(packet, names)
            clients = [
                row.split()[0]
                for row in run(
                    'busctl', '--system', '--no-pager', '--no-legend', 'list'
                ).stdout.splitlines()
                if row.startswith(':') and 'discovery-bridge-collector.service' in row
            ]
            warnings = journal('avahi-daemon')
            if not (
                any(f"Too many objects for client '{client}'" in warnings for client in clients)
            ):
                raise AssertionError(clients)
            announce(peer, *names)
            for task in queries:
                check_fixture(DEVICE in task.result())
        check_fixture(
            run(
                'systemctl', 'show', '-p', 'InvocationID', '--value', 'discovery-bridge-collector'
            ).stdout
            == start
        )
        check_fixture(
            sum(row.get('event') == 'discovery_epoch_lost' for row in records()) == losses
        )
        counts = [row for row in records() if row.get('event') == 'catalog_counts']
        if not (counts[-1]['submitted'] > 0):
            raise AssertionError(counts[-1])
        sys.stdout.write(
            'Six cold native lookups and the correlated catalog survived the package object '
            'limit.\n'
        )
        sys.stdout.flush()

        run('systemctl', 'restart', 'avahi-daemon')
        until = time.monotonic() + 25
        while time.monotonic() < until:
            answer = query(names[0], check=False)
            if 'status: NOERROR' in answer and 'ANSWER: 0' in answer:
                break
            if DEVICE in answer:
                raise AssertionError(answer)
            time.sleep(0.2)
        else:
            msg = 'The recovered native authority did not return a fresh empty answer.'
            raise AssertionError(msg)
        announce(peer, names[0])
        check_fixture(DEVICE in query(names[0]))
        sys.stdout.write(
            'Restart withdrew old evidence. An independent fresh announcement restored the '
            'same native answer.\n'
        )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('platform', 'bridge', 'collector'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        exercise(args.platform, args.bridge, args.collector)
    except Exception:
        for unit in ('discovery-bridge-collector', 'discovery-bridge-publisher', 'avahi-daemon'):
            sys.stdout.write(str(journal(unit)[-2200:]) + '\n')
            sys.stdout.flush()
        raise
