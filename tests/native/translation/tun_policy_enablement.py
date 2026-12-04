#!/usr/bin/env python3
"""Run each independent translator combination without directory services.

--prepare imports the compiler on the build host. --run consumes compiled files
only, in a disposable offline namespace. Disabled translators must have neither
routes nor forwarding; explicitly permitted ordinary traffic must still work.
"""

import argparse
import ipaddress as ip
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import tests.support.translation.translation_reference as ref
from tests.support.checks import check_fixture
from tests.support.translation.translation_reference import FOUR, SERVERS, SIX, WAN


def _start_peers(temporary: Path, children: list) -> None:
    ref.command('ip', 'link', 'set', 'lo', 'up')
    for name, prefix in (
        ('c6', SIX + '/64'),
        ('p6', SERVERS + '/64'),
        ('c4', '10.240.40.0/24'),
        ('p4', '93.184.216.0/24'),
    ):
        addresses = [ref.peer(name, prefix)]
        extras = (
            [SIX + '90']
            if name == 'c6'
            else ([SERVERS + str(i + 10) for i in range(6)] if name == 'p6' else [])
        )
        for address in extras:
            ref.command(
                *ref.inside(name, 'ip', 'addr', 'add', address + '/64', 'dev', 'eth0', 'nodad')
            )
            addresses.append(address)
        ready = temporary / (name + '.ready')
        child = subprocess.Popen(
            ref.inside(name, sys.executable, '-c', ref.SERVER, str(ready), *addresses),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        children.append(child)
        ref.await_file(ready, child)
    ref.ipv6_ready()


def _check_enabled_interfaces(expected: set[str], checks: list[str]) -> None:
    links = {r['ifname'] for r in json.loads(ref.command('ip', '-j', 'link').stdout)}
    check_fixture(links & {'nat64', 'nat64-internal', 'nat46'} == expected)
    checks.append('only enabled translators have a TUN')
    for family in (4, 6):
        routes = json.loads(ref.command('ip', '-' + str(family), '-j', 'route').stdout)
        check_fixture(
            not any(r.get('dev') in {'nat64', 'nat64-internal', 'nat46'} - expected for r in routes)
        )
    checks.append('disabled translator routes absent')


def _probe_protocol(lab: dict, protocol: str, children: list, checks: list[str]) -> None:
    def probe(label: str, network: str, target: str, source: str, *, allowed: bool) -> None:
        flow = ref.Flow(network, target, source, 11111, protocol)
        children.append(flow.child)
        flow.check(allowed=allowed)
        flow.close()
        checks.append(label + ' ' + protocol)

    probe('ordinary IPv4 Internet', 'c4', WAN, FOUR, allowed=True)
    probe(
        'ordinary IPv6 forwarding',
        'c6',
        SERVERS + '10',
        SIX + '2',
        allowed=True,
    )
    for prefix in lab['prefixes']:
        target = str(ip.ip_network(prefix).network_address + int(ip.ip_address(WAN)))
        probe(
            'NAT64 follows enablement',
            'c6',
            target,
            SIX + '2',
            allowed=lab['nat64'],
        )
        probe(
            'owner deny remains terminal',
            'c6',
            target,
            SIX + '90',
            allowed=False,
        )
    for i in range(6):
        probe(
            'NAT46 mapping ' + str(i),
            'c4',
            '10.251.0.' + str(i + 2),
            FOUR,
            allowed=lab['nat46'],
        )
    probe('unmapped alias', 'c4', '10.251.0.90', FOUR, allowed=False)


def run(root: Path, tayga: str | Path) -> None:
    """Exercise the enablement combinations with the staged translator in the fixture."""
    check_fixture(os.geteuid() == 0 and Path('/run/.containerenv').exists())
    check_fixture(
        {r['ifname'] for r in json.loads(ref.command('ip', '-j', 'link').stdout)} == {'lo'}
    )
    lab = json.loads((root / 'lab.json').read_text())
    components = {c['interface']: c for c in lab['components']}
    expected = ({'nat64', 'nat64-internal'} if lab['nat64'] else set()) | (
        {'nat46'} if lab['nat46'] else set()
    )
    check_fixture(set(components) == expected)
    checks, children = [], []
    with tempfile.TemporaryDirectory() as directory:
        temporary = Path(directory)
        temporary.chmod(0o755)
        try:
            _start_peers(temporary, children)
            ref.command('nft', '-f', str(root / 'policy.nft'))
            ref.start_translators(temporary, components, tayga, children)
            _check_enabled_interfaces(expected, checks)

            for protocol in ('tcp', 'udp', 'icmp'):
                _probe_protocol(lab, protocol, children, checks)
            sys.stdout.write(
                (
                    json.dumps(
                        {
                            'status': 'pass',
                            'nat64': lab['nat64'],
                            'nat46': lab['nat46'],
                            'checks': checks,
                            'runtime_compiler': False,
                            'runtime_yaml': False,
                            'directory_dependency': False,
                        },
                        sort_keys=True,
                    )
                )
                + '\n'
            )
        finally:
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
                child.wait(timeout=2)
            for name in ('c6', 'p6', 'c4', 'p4'):
                ref.command('ip', 'netns', 'del', name, check=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--prepare', type=Path)
    mode.add_argument('--run', type=Path)
    parser.add_argument('--tayga', type=Path)
    args = parser.parse_args()
    if args.prepare:
        from tests.support.translation.tun_policy import prepare_enablement

        prepare_enablement(args.prepare)
    else:
        check_fixture(args.tayga is not None)
        run(args.run, args.tayga)
