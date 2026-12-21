#!/usr/bin/env python3
"""Offline NFLOG feasibility gate; not an admitted image/runtime endpoint."""

import argparse
import datetime as dt
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TypeVar

sys.path.insert(0, str(SOURCE := Path(__file__).resolve().parents[3]))
sys.path.insert(1, str(SOURCE / 'tests'))
from lanrith.build.qualification import firewall_qualification as gate
from lanrith.compiler import render as config
from lanrith.compiler.firewall.instrumentation import instrument
from lanrith.contracts.release import release
from lanrith.runtime.observations import firewall_metadata as wire
from tests.native.firewall.firewall_service_native import Receiver
from tests.native.firewall.firewall_userspace import stage
from tests.support.checks import check_fixture
from tests.support.network.intent import minimal

_Result = TypeVar('_Result')


MAX_RETAINED_EVENTS = 128
MAX_PUBLISHED_EVENTS = 1000
MIN_OBSERVED_EVENTS = 4
MIN_COUNTED_PACKETS = 1100


def run(
    *args: str | bytes | Path, payload: bytes | None = None, check: bool = True, timeout: int = 5
) -> subprocess.CompletedProcess:
    """Run a firewall metadata probe with optional input and a bounded deadline."""
    if args[0] == 'nft':
        args = ('/usr/sbin/nft', *args[1:])
    return subprocess.run(args, input=payload, capture_output=True, timeout=timeout, check=check)


def receive(root: Path) -> None:
    """Read kernel firewall events and record the metadata selected by the fixture manifest."""
    prefixes = json.loads((root / 'manifest.json').read_text())['prefixes']
    with wire.kernel_listener() as source:
        wire.discard_configuration_capability()
        status = dict(
            line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines()
        )
        ready = {
            'uid': os.geteuid(),
            'capabilities': {
                key: status[key].strip()
                for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb', 'CapBnd', 'NoNewPrivs')
            },
            'port': source.getsockname()[0],
        }
        forbidden = run('nft', 'add', 'table', 'inet', 'forbidden', check=False)
        check_fixture(forbidden.returncode != 0)
        ready['firewall_write_denied'] = True
        try:
            other = wire.kernel_listener()
        except OSError as error:
            if error.errno != 1:
                raise AssertionError from error
            ready['reconfiguration_denied'] = True
        else:
            other.close()
            msg = 'Receiver regained group configuration authority.'
            raise AssertionError(msg)
        (root / 'ready.json').write_text(json.dumps(ready))
        source.settimeout(0.2)
        rows, deadline = [], time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                data, _ancillary, flags, sender = source.recvmsg(wire.MAX_DATAGRAM)
            except TimeoutError:
                continue
            check_fixture(not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
            rows.extend(wire.decode(data, sender, prefixes))
            check_fixture(len(rows) <= MAX_RETAINED_EVENTS)
            (root / 'rows.json').write_text(json.dumps(rows))


def wait(probe: Callable[[], _Result | None], timeout: int = 5) -> _Result:
    """Return the first ready NFLOG probe result before its deadline."""
    deadline = time.monotonic() + timeout
    while True:
        value = probe()
        if value:
            return value
        check_fixture(time.monotonic() < deadline, 'NFLOG fixture deadline expired.')
        time.sleep(0.05)


def _udp(address: str, port: int, *, allowed: bool = False, count: int = 1) -> None:
    code = (
        'import socket;s=socket.socket(socket.AF_INET'
        + ('6' if ':' in address else '')
        + ',socket.SOCK_DGRAM);'
        's.settimeout(.3);'
        + '\nfor _ in range('
        + str(count)
        + '):s.sendto(b"PRIVATE_FIREWALL_PAYLOAD",('
        + repr(address)
        + ','
        + str(port)
        + '))\n'
        + (
            'assert s.recvfrom(1024)[0]==b"PRIVATE_FIREWALL_PAYLOAD"'
            if allowed
            else 'try:s.recvfrom(1024)\nexcept socket.timeout:pass\nelse:raise '
            'AssertionError("Denied UDP reached a listener")'
        )
    )
    run('nsenter', '--net=/run/netns/nflog-client', '--', 'python3', '-I', '-c', code)


def metadata_firewall_rules(root: Path) -> tuple[dict, str, str]:
    """Build both packet-test rulesets for a ULA-only LAN and an upstream echo server."""
    value = minimal()
    value['services'] = {'dns': {'enabled': False}, 'ntp': {'enabled': False}}
    value['networks']['home'].pop('dhcp4')
    value['networks']['home']['ipv6'] = {'subnet_id': 16, 'ra': False, 'gua': False}
    # This ULA-only LAN reaches the isolated echo server through a private upstream route.
    value['networks']['home']['ipv6_upstream_routes'] = ['2001:db8:10::1/128']
    value['uplink']['ipv4'] = {'address': '192.0.2.2/24', 'gateway': '192.0.2.1'}
    value['uplink']['ipv6'] = {
        'address': '2001:db8:10::2/64',
        'gateway': '2001:db8:10::1',
    }
    value['access'] = {
        'default': 'deny',
        'rules': [
            {'action': 'allow', 'from': 'home', 'to': 'uplink', 'protocol': 'udp', 'ports': [23456]}
        ],
    }
    baseline = config.render(value)['etc/nftables.conf']
    observed, manifest = instrument(baseline)
    (root / 'manifest.json').write_text(json.dumps(manifest))
    return value, baseline, observed


def _configure_packet_network(spaces: list) -> None:
    run('ip', 'link', 'set', 'lo', 'up')
    for space, interface, host4, peer4, host6, peer6 in (
        (
            'nflog-client',
            'lan',
            '192.168.10.1',
            '192.168.10.10',
            'fd42:1234:5678:10::1',
            'fd42:1234:5678:10::10',
        ),
        ('nflog-server', 'wan', '192.0.2.2', '192.0.2.1', '2001:db8:10::2', '2001:db8:10::1'),
    ):
        run('ip', 'netns', 'add', space)
        spaces.append(space)
        run(
            'ip',
            'link',
            'add',
            interface,
            'type',
            'veth',
            'peer',
            'name',
            'peer0',
            'netns',
            space,
        )
        run('ip', 'link', 'set', interface, 'up')
        for address in (host4 + '/24', host6 + '/64'):
            run('ip', 'address', 'add', address, 'dev', interface, 'nodad')
        for command in (
            ('link', 'set', 'lo', 'up'),
            ('link', 'set', 'peer0', 'up'),
            ('address', 'add', peer4 + '/24', 'dev', 'peer0'),
            ('address', 'add', peer6 + '/64', 'dev', 'peer0', 'nodad'),
            ('route', 'add', 'default', 'via', host4),
            ('-6', 'route', 'add', 'default', 'via', host6),
        ):
            run('nsenter', '--net=/run/netns/' + space, '--', 'ip', *command)
    run('sysctl', '-w', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1')


def _check_receiver_permissions(receiver: Receiver | subprocess.Popen, root: Path) -> dict:
    def ready() -> dict | None:
        if receiver.poll() is not None:
            raise AssertionError(receiver.communicate())
        return (
            json.loads((root / 'ready.json').read_text())
            if (root / 'ready.json').exists()
            else None
        )

    role = wait(ready)
    check_fixture(
        role['uid'] != 0
        and all(
            int(role['capabilities'][key], 16) == 0
            for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb')
        )
    )
    check_fixture(role['firewall_write_denied'] and role['reconfiguration_denied'])
    return role


def _check_listener_ownership(root: Path, children: list) -> None:
    try:
        duplicate = wire.kernel_listener()
    except OSError as error:
        if error.errno not in (1, 17):
            raise AssertionError from error  # Occupied group stays with its current owner.
    else:
        duplicate.close()
        msg = 'NFLOG group ownership was replaced.'
        raise AssertionError(msg)
    stranger = run(
        'setpriv',
        '--reuid=2002',
        '--regid=2002',
        '--clear-groups',
        '--bounding-set=-all',
        '--no-new-privs',
        'python3',
        '-I',
        '-c',
        'import sys;sys.path.insert(0,"/source");from '
        'lanrith.runtime.observations.firewall_metadata import '
        'kernel_listener;kernel_listener()',
        check=False,
    )
    check_fixture(stranger.returncode != 0 and b'PermissionError' in stranger.stderr)
    server_code = """import json, pathlib, socket, threading, time

received = []


def listen(family, address, port):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.bind((address, port))
    while True:
        data, peer = s.recvfrom(1024)
        received.append(port)
        s.sendto(data, peer)
        pathlib.Path(PATH).write_text(json.dumps(received))


for family, address in [(socket.AF_INET, '192.0.2.1'), (socket.AF_INET6, '2001:db8:10::1')]:
    for port in (23456, 54321):
        threading.Thread(target=listen, args=(family, address, port), daemon=True).start()
pathlib.Path(READY).write_text('ready')
while True:
    time.sleep(1)
""".replace('PATH', repr(str(root / 'server.json'))).replace(
        'READY', repr(str(root / 'server-ready'))
    )
    server = subprocess.Popen(
        [
            '/usr/bin/nsenter',
            '--net=/run/netns/nflog-server',
            '--',
            'python3',
            '-I',
            '-c',
            server_code,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    children.append(server)
    wait((root / 'server-ready').exists)
    time.sleep(0.2)


def _send_observed_traffic() -> None:
    for family, router, destination in (
        (4, '192.168.10.1', '192.0.2.1'),
        (6, 'fd42:1234:5678:10::1', '2001:db8:10::1'),
    ):
        _udp(destination, 23456, allowed=True)
        for target in (router, destination):
            _udp(target, 54321)
            tcp = (
                'import socket;s=socket.socket(socket.AF_INET'
                + ('6' if family == wire.IPV6 else '')
                + ',socket.SOCK_STREAM);'
                's.settimeout(.2)\ntry:s.connect(('
                + repr(target)
                + ',54322))\nexcept socket.timeout:pass\n'
                'else:raise AssertionError("Denied TCP was admitted")'
            )
            run('nsenter', '--net=/run/netns/nflog-client', '--', 'python3', '-I', '-c', tcp)
            ping = run(
                'nsenter',
                '--net=/run/netns/nflog-client',
                '--',
                'ping',
                '-' + str(family),
                '-n',
                '-c',
                '1',
                '-W',
                '1',
                target,
                check=False,
            )
            if ping.returncode != 1:
                raise AssertionError(ping.stderr)


def _check_sampled_drops(receiver: Receiver | subprocess.Popen, root: Path) -> list:
    def rows() -> list[dict]:
        if receiver.poll() is not None:
            raise AssertionError(receiver.communicate())
        try:
            return json.loads((root / 'rows.json').read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return []

    def observed_matrix() -> list[dict] | None:
        value = rows()
        expected = {
            (family, hook, protocol)
            for family in (4, 6)
            for hook in ('input', 'forward')
            for protocol in ('udp', 'tcp', 'icmp' if family == wire.IPV4 else 'icmpv6')
        }
        return (
            value
            if {(row['family'], row['hook'], row['protocol']) for row in value} >= expected
            else None
        )

    try:
        actual = wait(observed_matrix)
    except AssertionError:
        sys.stderr.write(
            'Observed NFLOG matrix: '
            f'{sorted({(row["family"], row["hook"], row["protocol"]) for row in rows()})!s}\n'
        )
        raise
    receiver.send_signal(signal.SIGSTOP)
    _udp('192.0.2.1', 54321, count=1000)
    _udp('192.0.2.1', 23456, allowed=True)
    receiver.send_signal(signal.SIGCONT)
    time.sleep(0.3)
    actual = rows()
    check_fixture(
        len(actual) < MAX_PUBLISHED_EVENTS and 'PRIVATE_FIREWALL_PAYLOAD' not in json.dumps(actual)
    )
    return actual


def _check_forwarding_after_stop(receiver: Receiver | subprocess.Popen, root: Path) -> list:
    receiver.terminate()
    receiver.wait(timeout=3)
    _udp('192.0.2.1', 54321, count=100)
    _udp('192.0.2.1', 23456, allowed=True)
    received = json.loads((root / 'server.json').read_text())
    check_fixture(set(received) == {23456} and len(received) >= MIN_OBSERVED_EVENTS)
    return received


def _metadata_guest_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receive', type=Path)
    parser.add_argument('--result', type=Path)
    parser.add_argument('--service', action='store_true')
    parser.add_argument('--base', type=Path)
    return parser.parse_args()


def _check_guest_namespaces() -> None:
    check_fixture(Path('/run/.containerenv').is_file() or Path('/.dockerenv').is_file())
    for kind in ('net', 'mnt'):
        outer = os.environ.get('LANRITH_FIXTURE_OUTER_' + kind.upper(), '')
        check_fixture(
            outer.isdecimal() and Path('/proc/self/ns/' + kind).stat().st_ino != int(outer),
            'Use a disposable isolated fixture.',
        )


def _report_service_failure(args: argparse.Namespace) -> None:
    if args.service:
        for command in (
            [
                'systemctl',
                'show',
                'lanrith-firewall-observations.service',
                '--property=MainPID,NRestarts,CPUUsageNSec,ActiveState,SubState,ExecMainStatus',
            ],
            [
                'journalctl',
                '-b',
                '-u',
                'lanrith-firewall-observations.service',
                '--no-pager',
                '-n',
                '20',
            ],
        ):
            diagnostic = run(*command, check=False)
            sys.stderr.buffer.write((diagnostic.stdout + diagnostic.stderr)[-8192:])


def _stop_observation_services(children: list, spaces: list) -> None:
    for child in reversed(children):
        if child.poll() is None:
            child.send_signal(signal.SIGCONT)
            child.terminate()
            child.wait(timeout=3)
        if child.returncode:
            _stdout, stderr = child.communicate()
            if stderr:
                sys.stderr.buffer.write(stderr[-12000:])
    run('nft', 'flush', 'ruleset', check=False)
    for space in reversed(spaces):
        run('ip', 'netns', 'delete', space, check=False)


def _check_default_drop_counter(baseline: str) -> dict:
    default_chain = 'tp_access' if ' chain tp_access {' in baseline.splitlines() else 'forward'
    nft = json.loads(run('nft', '-j', 'list', 'chain', 'inet', 'lanrith', default_chain).stdout)
    default = nft['nftables'][-1]['rule']
    counter = next(item['counter'] for item in default['expr'] if 'counter' in item)
    check_fixture(
        counter['packets'] >= MIN_COUNTED_PACKETS,
        f'{default_chain} terminal drop counted {counter["packets"]} packets, '
        f'expected at least {MIN_COUNTED_PACKETS}.',
    )
    check_fixture(any('drop' in item for item in default['expr']))
    return counter


def main() -> None:
    """Check the native NFLOG messages delivered by the isolated firewall fixture."""
    args = _metadata_guest_arguments()
    if args.receive:
        receive(args.receive)
        return
    check_fixture(os.geteuid() == 0 and args.result and not args.result.exists())
    _check_guest_namespaces()
    subject, sources, userspace, dependencies, nft_version = None, None, None, None, None
    if args.base:
        check_fixture(args.service)

        subject, sources = release.file_record(args.base), gate.implementation(SOURCE)

        selected, dependencies, userspace = stage(args.base)
        check_fixture(
            userspace == {gate.NFT: selected[gate.NFT], **dependencies},
            'Staged nft libraries differ from the exact base.',
        )
        check_fixture(release.file_record(Path('/usr/sbin/nft'))['sha256'] == selected[gate.NFT])
        nft_version = run('/usr/sbin/nft', '--version').stdout.decode('ascii').strip()
    root = Path(tempfile.mkdtemp(prefix='firewall-metadata.', dir='/run'))
    root.chmod(0o750)
    os.chown(root, 2001, 2001)
    value, baseline, observed = metadata_firewall_rules(root)
    children, spaces = [], []

    @contextmanager
    def observation_services() -> Iterator[None]:
        try:
            yield
        except BaseException:
            _report_service_failure(args)
            raise
        finally:
            _stop_observation_services(children, spaces)

    with observation_services():
        _configure_packet_network(spaces)
        run('nft', '-c', '-f', '-', payload=observed.encode())
        if args.service:
            # Starting nftables.service loads the assembled rules into this namespace.
            receiver = Receiver(value, baseline, root)
        else:
            run('nft', '-f', '-', payload=observed.encode())
            receiver = subprocess.Popen(
                [
                    '/usr/bin/setpriv',
                    '--reuid=2001',
                    '--regid=2001',
                    '--clear-groups',
                    '--inh-caps=+net_admin',
                    '--ambient-caps=+net_admin',
                    '--bounding-set=-all,+net_admin',
                    '--no-new-privs',
                    'python3',
                    '-B',
                    str(Path(__file__)),
                    '--receive',
                    str(root),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        children.append(receiver)

        role = _check_receiver_permissions(receiver, root)
        _check_listener_ownership(root, children)

        _send_observed_traffic()

        actual = _check_sampled_drops(receiver, root)
        received = _check_forwarding_after_stop(receiver, root)
        counter = _check_default_drop_counter(baseline)
        extra_checks = receiver.qualify_lifecycle(_udp) if args.service else []
        result = {
            'schema': 1,
            'result': 'pass',
            'scope': 'NFLOG codec and unchanged generated default-deny proof only',
            'implementation_sha256': {
                'lanrith/runtime/observations/firewall_metadata.py': hashlib.sha256(
                    (SOURCE / 'lanrith/runtime/observations/firewall_metadata.py').read_bytes()
                ).hexdigest(),
                'tests/native/firewall/firewall_metadata_native.py': hashlib.sha256(
                    Path(__file__).read_bytes()
                ).hexdigest(),
            },
            'checks': [
                'exact generated nft syntax and original rules preserved',
                (
                    'nonroot receiver discards all effective/permitted/inheritable/ambient '
                    'capabilities'
                ),
                'receiver cannot write firewall or reconfigure the group',
                'group cannot be stolen; unrelated UID cannot bind',
                'real IPv4/IPv6 TCP/UDP/ICMP input and forward default-deny tuples',
                (
                    'stalled and absent receiver plus exhausted sampling never admits denied '
                    'traffic or blocks allowed traffic'
                ),
                *extra_checks,
            ],
            'receiver': role,
            'records': actual,
            'unconditional_forward_drops': counter['packets'],
            'allowed_echoes': len(received),
            'payload_exported': False,
            'runtime_endpoint_admitted': False,
            'generated_service_tested': args.service,
            'assembly_sha256': receiver.assembly if args.service else None,
            'private_image_qualified': False,
            'external_network': False,
            'limits': [
                'no current release, base or full-image admission'
                if args.service
                else 'no service, spool, account-allocation or extension admission integration',
                (
                    'no earlier guard, explicit-owner deny, policy-helper, translator, output or '
                    'service-namespace observations'
                ),
                (
                    'TCP/ICMP validation proves sampled drop-path metadata; no claim of allowed '
                    'TCP/ICMP application service'
                ),
                'synthetic namespaces/packets; no full image or persistent lifecycle',
            ],
        }
        if args.base:
            check_fixture(
                release.file_record(args.base) == subject and gate.implementation(SOURCE) == sources
            )
            result.update(
                test='offline-firewall-observations',
                assessed_at=dt.datetime.now(dt.UTC).isoformat(),
                filesystem_sha256=subject['sha256'],
                source_sha256=sources,
                base_userspace_sha256=userspace,
                builder_libraries_sha256=dependencies,
                nft_sha256=userspace[gate.NFT],
                nft_version=nft_version,
                kernel_release=os.uname().release,
                image_boot_qualified=False,
            )
        args.result.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
        sys.stdout.write(
            (
                json.dumps(
                    {'result': 'pass', 'records': len(actual), 'default_drops': counter['packets']}
                )
            )
            + '\n'
        )


if __name__ == '__main__':
    main()
