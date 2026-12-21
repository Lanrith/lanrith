#!/usr/bin/env python3
"""Qualify directory TLS and host egress in a disposable offline namespace."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pwd
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from lanrith.build.finalize_image import directory_trust_metadata
from lanrith.compiler import render as config
from lanrith.runtime.directory import directory_runtime
from tests.support.checks import check_fixture
from tests.support.directory.declarations import fixture
from tests.support.radius.declarations import declaration as radius_fixture
from tests.support.radius.declarations import provider_export

if TYPE_CHECKING:
    from collections.abc import Callable
    from socket import SocketType
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


EXPECTED_OVERLAPPING_CERTIFICATES = 2
MAX_PROBE_SECONDS = 6


CHECKS = {
    'ldaps-ipv4-ipv6',
    'starttls-ipv4-ipv6',
    'hostname-and-authority-validation',
    'expired-certificate-rejection',
    'no-plaintext-fallback-or-bind',
    'bounded-slow-peer',
    'reader-and-observer-exact-egress',
    'managed-source-return',
    'other-identities-destination-port-source-interface-denied',
    'independent-observer-identity',
    'private-fresh-observation',
    'installed-trust-overlap-and-rotation',
    'disabled-components-remove-paths',
    'radius-exact-group-vlans-and-wired-fallback',
}
IMPLEMENTATION = (
    'lanrith/compiler/directory/directory_config.py',
    'lanrith/runtime/directory/directory_runtime.py',
    'lanrith/runtime/directory/placement.py',
    'tests/native/radius/placement_native.py',
    'tests/native/radius/freeradius_native.py',
    'tests/native/policy/policy_service_graph_native.py',
    'lanrith/compiler/firewall/firewall.py',
    'lanrith/compiler/firewall/sets.py',
    'lanrith/contracts/release/release.py',
    'lanrith/build/release/signing.py',
    'lanrith/compiler/metrics/metrics.py',
    'lanrith/runtime/metrics/router_metrics_runtime.py',
    'lanrith/runtime/metrics/query.py',
    'lanrith/runtime/observations/log_health.py',
    'lanrith/runtime/observations/directory_health.py',
    'lanrith/runtime/observations/ids_health.py',
    'lanrith/compiler/network/selectors.py',
    'lanrith/compiler/routing/routing.py',
    'lanrith/compiler/dns/records.py',
    'lanrith/compiler/dns/resolver.py',
    'lanrith/compiler/dns/authoritative.py',
    'lanrith/compiler/radius/radius.py',
    'lanrith/compiler/radius/placement.py',
    'lanrith/compiler/policy/policy_agent.py',
    'lanrith/compiler/discovery/discovery.py',
    'lanrith/compiler/credentials/bindings.py',
    'lanrith/compiler/ids/ids.py',
    'lanrith/compiler/logs/logs.py',
    'lanrith/compiler/extensions/extension_observations.py',
    'lanrith/compiler/snmp/snmp.py',
    'lanrith/compiler/validation.py',
    'lanrith/compiler/ntp/upstreams.py',
    'lanrith/contracts/directory/directory_settings.py',
    'lanrith/compiler/hardware/declaration.py',
    'lanrith/compiler/network/declaration.py',
    'lanrith/compiler/network/uplink.py',
    'lanrith/compiler/network/pppoe.py',
    'lanrith/compiler/network/live.py',
    'lanrith/contracts/network/wan.py',
    'lanrith/runtime/network/wan_runtime.py',
    'lanrith/compiler/host_access/__init__.py',
    'lanrith/compiler/host_access/administration.py',
    'lanrith/compiler/render.py',
    'lanrith/compiler/loader.py',
    'lanrith/compiler/dns/dns64.py',
    'lanrith/build/assembly.py',
    'lanrith/build/executables.py',
    'lanrith/build/runtime_files.py',
    'lanrith/build/runtime_boundary.py',
    'lanrith/build/root_access.py',
    'lanrith/compiler/runtime_plan.py',
    'tests/unit/runtime/directory/test_directory.py',
    'tests/support/checks.py',
    'tests/support/directory/declarations.py',
    'tests/unit/compiler/radius/test_radius.py',
    'tests/support/radius/declarations.py',
    'tests/unit/compiler/policy/test_policy_agent.py',
    'tests/support/policy/policy_agent.py',
    'tests/unit/compiler/test_intent.py',
    'tests/support/network/intent.py',
)
SUCCESS = bytes.fromhex('300c02010178070a010004000400')
CONNECT = """
import socket, sys

address, port, source = sys.argv[1:]
with socket.socket(socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(0.5)
    if source:
        s.setsockopt(
            socket.IPPROTO_IPV6 if ':' in address else socket.IPPROTO_IP,
            78 if ':' in address else 15,
            1,
        )
        s.bind((source, 0))
    try:
        s.connect((address, int(port)))
    except OSError:
        sys.exit(10)
"""


def run(
    *args: str | bytes | Path, check: bool = False, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a directory service fixture command and capture its result."""
    completed = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=check, **kwargs
    )
    if completed.returncode:
        # Only disposable fixture commands; no production keys or logs enter.
        sys.stderr.write(str(completed.stderr.decode(errors='replace')[-2048:]) + '\n')
    completed.check_returncode()
    return completed


def peer_run(*args: str | Path) -> subprocess.CompletedProcess:
    """Run an IP command in the isolated directory peer's network namespace."""
    return run('nsenter', '--net=/run/netns/directory-peer', '--', 'ip', *args)


def _start_listeners(accept: Callable) -> None:
    for address in (
        '192.168.10.30',
        '192.168.10.31',
        'fd42:1234:5678:10::30',
        'fd42:1234:5678:10::31',
    ):
        for port in (389, 636, 637):
            listener = socket.socket(
                socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM
            )
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((address, port))
            listener.listen(16)
            threading.Thread(target=accept, args=(listener,), daemon=True).start()


def serve(root: Path) -> None:
    """Serve the directory fixture and count the connections and protocol exchanges it receives."""
    counters = {'connections': 0, 'starttls_requests': 0, 'application_bytes': 0}
    lock = threading.Lock()

    def increment(name: str, amount: int = 1) -> None:
        with lock:
            counters[name] += amount
            temporary = root / 'server-counters.tmp'
            temporary.write_text(json.dumps(counters))
            temporary.replace(root / 'server-counters.json')

    def handle(stream: SocketType) -> None:
        with stream:
            stream.settimeout(3)
            control = json.loads((root / 'server.json').read_text())
            try:
                increment('connections')
                if control['mode'] == 'slow':
                    time.sleep(3)
                    return
                if control['mode'] in ('starttls', 'plaintext'):
                    request = b'\x30\x1d\x02\x01\x01\x77\x18\x80\x16' + b'1.3.6.1.4.1.1466.20037'
                    stream.settimeout(2)
                    check_fixture(stream.recv(len(request), socket.MSG_WAITALL) == request)
                    increment('starttls_requests')
                    stream.sendall(SUCCESS)
                    if control['mode'] == 'plaintext':
                        stream.sendall(b'NOT_TLS')
                        return
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(
                    str(root / (control['certificate'] + '.crt')), str(root / 'server.key')
                )
                with context.wrap_socket(stream, server_side=True) as secured:
                    increment('application_bytes', len(secured.recv(4096)))
            except (OSError, ValueError):
                pass

    def accept(listener: SocketType) -> None:
        while True:
            stream, _ = listener.accept()
            threading.Thread(target=handle, args=(stream,), daemon=True).start()

    _start_listeners(accept)
    (root / 'server-ready').write_text('ready')
    while True:
        time.sleep(1)


def certificates(root: Path) -> None:
    """Create the disposable certificate authority and keys used by the directory peers."""
    run(
        'openssl',
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '2',
        '-subj',
        '/CN=Synthetic directory authority',
        '-addext',
        'basicConstraints=critical,CA:TRUE',
        '-addext',
        'keyUsage=critical,keyCertSign,cRLSign',
        '-keyout',
        str(root / 'ca.key'),
        '-out',
        str(root / 'ca.crt'),
    )
    run(
        'openssl',
        'req',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-subj',
        '/CN=directory.example.test',
        '-keyout',
        str(root / 'server.key'),
        '-out',
        str(root / 'server.csr'),
    )
    for name, san, days in (
        ('server', 'DNS:directory.example.test,IP:192.168.10.30,IP:fd42:1234:5678:10::30', '2'),
        ('wrong-name', 'DNS:other.example.test', '2'),
        ('expired', 'DNS:directory.example.test', '2'),
    ):
        extension = root / (name + '.ext')
        extension.write_text(
            'basicConstraints=critical,CA:FALSE\n'
            'keyUsage=critical,digitalSignature,keyEncipherment\n'
            'extendedKeyUsage=serverAuth\nsubjectAltName=' + san + '\n'
        )
        validity = (
            ['-not_before', '20200101000000Z', '-not_after', '20200102000000Z']
            if name == 'expired'
            else []
        )
        run(
            'openssl',
            'x509',
            '-req',
            '-in',
            str(root / 'server.csr'),
            '-CA',
            str(root / 'ca.crt'),
            '-CAkey',
            str(root / 'ca.key'),
            '-CAcreateserial',
            '-days',
            days,
            '-extfile',
            str(extension),
            '-out',
            str(root / (name + '.crt')),
            *validity,
        )
    run(
        'openssl',
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '400',
        '-subj',
        '/CN=Other synthetic authority',
        '-keyout',
        str(root / 'other.key'),
        '-out',
        str(root / 'other.crt'),
    )
    for path in root.glob('*.key'):
        path.chmod(0o600)


class _DirectoryProfile(NamedTuple):
    """Transport, addressing and policy settings for a test directory deployment."""

    mode: str = 'ldaps'
    addresses: list[str] | None = None
    literal: bool = False
    metrics: bool = True
    enabled: bool = True
    managed: bool = False


_DIRECTORY_PROFILE_DEFAULTS = _DirectoryProfile()


def _install_directory_profile(
    root: Path, *, profile: _DirectoryProfile = _DIRECTORY_PROFILE_DEFAULTS
) -> dict:
    addresses = profile.addresses

    value = fixture()
    settings = value['identity']['directories']['directory']
    if profile.managed:
        radius_value = radius_fixture()
        value['identity']['radius'] = radius_value['identity']['radius']
        value['networks']['devices'] = radius_value['networks']['devices']
        settings['source_service'] = 'radius'
    addresses = addresses or ['192.168.10.30', 'fd42:1234:5678:10::30']
    host = addresses[0] if profile.literal else 'directory.example.test'
    settings['url'] = (
        ('ldaps' if profile.mode == 'ldaps' else 'ldap+starttls')
        + '://'
        + ('[' + host + ']' if ':' in host else host)
    )
    if profile.managed:
        value['identity']['radius']['admission']['provider_policy'] = provider_export(
            directory_url=settings['url']
        )
    if not profile.literal:
        settings['addresses'] = addresses
    value['observability']['metrics']['enabled'] = profile.metrics
    value['identity']['policy']['enabled'] = profile.enabled
    if not profile.enabled:
        value['access']['rules'] = []
    files = config.render(value)
    Path('/etc/hosts').write_text(files['etc/hosts'])
    # Each profile represents a fresh boot. Replace the previous fixture's host table atomically.
    (root / 'rules.nft').write_text('destroy table inet lanrith\n' + files['etc/nftables.conf'])
    run('nft', '-f', str(root / 'rules.nft'))
    run(
        'nft',
        'add',
        'rule',
        'inet',
        'lanrith',
        'output',
        'counter',
        'comment',
        '"synthetic-denied-output"',
    )
    if profile.metrics and profile.enabled:
        directory_runtime.MANIFEST.write_text(files['usr/share/lanrith/directory-health.json'])
        directory_runtime.MANIFEST.chmod(0o644)
    else:
        directory_runtime.MANIFEST.unlink(missing_ok=True)
    return files


def _connect_directory_peer() -> None:
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'netns', 'add', 'directory-peer')
    for host, peer in (('lan.1', 'peer-lan'), ('wan', 'peer-wan')):
        run(
            'ip',
            'link',
            'add',
            host,
            'type',
            'veth',
            'peer',
            'name',
            peer,
            'netns',
            'directory-peer',
        )
        run('ip', 'link', 'set', host, 'up')
        peer_run('link', 'set', peer, 'up')
    for address, device in (
        ('192.168.10.1/24', 'lan.1'),
        ('192.168.10.99/32', 'lan.1'),
        ('fd42:1234:5678:10::1/64', 'lan.1'),
        ('192.0.2.2/24', 'wan'),
    ):
        run(
            'ip',
            'address',
            'add',
            address,
            'dev',
            device,
            *(['nodad'] if ':' in address else []),
        )
    peer_run('link', 'set', 'lo', 'up')
    for address, device in (
        ('192.168.10.30/24', 'peer-lan'),
        ('192.168.10.31/24', 'peer-lan'),
        ('fd42:1234:5678:10::30/64', 'peer-lan'),
        ('fd42:1234:5678:10::31/64', 'peer-lan'),
        ('192.0.2.1/24', 'peer-wan'),
    ):
        peer_run('address', 'add', address, 'dev', device, *(['nodad'] if ':' in address else []))


def _check_directory_endpoints(root: Path, connect: Callable, observe: Callable) -> None:
    # Positive controls precede enforcement; every denied target/port is
    # backed by a real listener rather than an unreachable fixture.
    for address in ('192.168.10.30', '192.168.10.31', 'fd42:1234:5678:10::30'):
        connect(address)
    connect('192.168.10.30', 637)
    connect('192.168.10.30', source='192.168.10.99')
    _install_directory_profile(root)
    connect('directory.example.test')
    for address in ('192.168.10.30', 'fd42:1234:5678:10::30'):
        connect(address)
    observe(expected=True)
    for address in ('192.168.10.30', 'fd42:1234:5678:10::30'):
        _install_directory_profile(
            root, profile=_DirectoryProfile(addresses=[address], literal=True)
        )
        observe(expected=True)
    _install_directory_profile(root, profile=_DirectoryProfile(mode='starttls'))
    observe(expected=True, mode='starttls')
    peer_run('route', 'add', '10.255.254.30/32', 'via', '192.168.10.1')
    peer_run('-6', 'route', 'add', 'fd42:1234:5678:fe02::30/128', 'via', 'fd42:1234:5678:10::1')
    peer_filter = ['nsenter', '--net=/run/netns/directory-peer', '--', 'nft']
    run(*peer_filter, 'add', 'table', 'inet', 'acl')
    run(
        *peer_filter,
        'add chain inet acl input { type filter hook input priority filter; policy accept; }',
    )
    for family, source in (('ip', '10.255.254.30'), ('ip6', 'fd42:1234:5678:fe02::30')):
        run(
            *peer_filter,
            f'add rule inet acl input {family} saddr != {source} tcp dport 389 drop',
        )
    observe(expected=False, mode='starttls')
    _install_directory_profile(root, profile=_DirectoryProfile(mode='starttls', managed=True))
    observe(expected=True, mode='starttls')
    for address in ('192.168.10.30', 'fd42:1234:5678:10::30'):
        connect(address, 389)
        connect(address, 389, account=pwd.getpwnam('nobody'), expected=10)
    run(*peer_filter, 'delete', 'table', 'inet', 'acl')
    _install_directory_profile(root, profile=_DirectoryProfile(mode='starttls'))
    observe(expected=False, mode='starttls', certificate='wrong-name')
    observe(expected=False, mode='starttls', certificate='expired')


def _check_authority_rotation(root: Path, authority: Path, observe: Callable) -> None:
    def installed_certificates() -> dict:
        return directory_trust_metadata(authority.read_bytes())

    retiring = installed_certificates()
    check_fixture(
        len(retiring) == 1 and 0 < next(iter(retiring.values())) - time.time() < 180 * 86400
    )
    authority.write_bytes((root / 'ca.crt').read_bytes() + (root / 'other.crt').read_bytes())
    overlap = installed_certificates()
    check_fixture(
        len(overlap) == EXPECTED_OVERLAPPING_CERTIFICATES and retiring.items() <= overlap.items()
    )
    observe(expected=True, mode='starttls')
    authority.write_bytes((root / 'other.crt').read_bytes())
    observe(expected=False, mode='starttls')
    renewed = installed_certificates()
    check_fixture(len(renewed) == 1 and renewed.keys().isdisjoint(retiring))
    check_fixture(
        renewed.items() <= overlap.items()
        and next(iter(renewed.values())) - time.time() > 180 * 86400
    )
    authority.write_bytes((root / 'ca.crt').read_bytes())
    observe(expected=False, mode='plaintext')
    elapsed = observe(expected=False, mode='slow')
    check_fixture(
        elapsed < MAX_PROBE_SECONDS, 'Slow TLS peers exceeded the bounded probe deadline.'
    )
    _install_directory_profile(root)
    observe(expected=True)


def _check_egress_interface(root: Path, connect: Callable, observer: pwd.struct_passwd) -> None:
    # Route the same address over a second working wire while retaining
    # the permitted source. The generated output rule must reject it.
    run('nft', 'flush', 'ruleset')
    run(
        'ip',
        'route',
        'replace',
        '192.168.10.30/32',
        'via',
        '192.0.2.1',
        'dev',
        'wan',
        'src',
        '192.168.10.1',
    )
    peer_run('route', 'replace', '192.168.10.1/32', 'via', '192.0.2.2', 'dev', 'peer-wan')
    connect('192.168.10.30')
    _install_directory_profile(root)
    connect('192.168.10.30', expected=10)
    counters = json.loads(run('nft', '-j', 'list', 'chain', 'inet', 'lanrith', 'output').stdout)
    denied = next(
        row['rule']
        for row in counters['nftables']
        if row.get('rule', {}).get('comment') == 'synthetic-denied-output'
    )
    check_fixture(any(e.get('counter', {}).get('packets', 0) > 0 for e in denied['expr']))
    run('ip', 'route', 'del', '192.168.10.30/32')
    peer_run('route', 'del', '192.168.10.1/32')
    files = _install_directory_profile(root, profile=_DirectoryProfile(metrics=False))
    check_fixture(not any('directory-health' in name for name in files))
    connect('192.168.10.30')
    connect('192.168.10.30', account=observer, expected=10)
    _install_directory_profile(root, profile=_DirectoryProfile(enabled=False))
    connect('192.168.10.30', expected=10)


def _check_reader_isolation(
    root: Path,
    reader: pwd.struct_passwd,
    observer: pwd.struct_passwd,
    nobody: pwd.struct_passwd,
    environment: dict,
) -> None:
    # A capabilities-free root collector receives only the observer's
    # read group; neither this group nor the observer is the reader UID.
    private = root / 'reader-private'
    private.mkdir(mode=0o700)
    os.chown(private, reader.pw_uid, reader.pw_gid)
    credential = private / 'credentials.json'
    credential.write_text('disposable-secret')
    credential.chmod(0o600)
    os.chown(credential, reader.pw_uid, reader.pw_gid)
    reader_program = (
        'from pathlib import Path; from lanrith.runtime.directory.directory_runtime '
        'import read_observation; '
        'import sys; read_observation();\ntry:Path(sys.argv[1]).read_bytes()'
        '\nexcept PermissionError:pass\nelse:raise AssertionError("Observer can read '
        'policy credentials")'
    )
    run(
        'setpriv',
        '--bounding-set=-all',
        '--inh-caps=-all',
        '--ambient-caps=-all',
        '--groups=' + str(observer.pw_gid),
        sys.executable,
        '-c',
        reader_program,
        str(credential),
        env=environment,
    )
    run(
        'setpriv',
        '--reuid=' + str(observer.pw_uid),
        '--regid=' + str(observer.pw_gid),
        '--clear-groups',
        '--bounding-set=-all',
        '--inh-caps=-all',
        '--ambient-caps=-all',
        sys.executable,
        '-c',
        reader_program,
        str(credential),
        env=environment,
    )
    denied = subprocess.run(
        [sys.executable, '-c', reader_program, str(credential)],
        check=False,
        user=nobody.pw_uid,
        group=nobody.pw_gid,
        extra_groups=(),
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=3,
    )
    check_fixture(denied.returncode != 0)
    check_fixture(json.loads((root / 'server-counters.json').read_text())['application_bytes'] == 0)


def _create_probe_accounts(root: Path) -> tuple[pwd.struct_passwd, pwd.struct_passwd]:
    accounts = root / 'accounts.conf'
    accounts.write_text(
        'u router-policy-reader - "Synthetic reader" /\n'
        'u lanrith-directory-health - "Synthetic TLS observer" /\n'
    )
    run('systemd-sysusers', str(accounts))
    reader = pwd.getpwnam('router-policy-reader')
    observer = pwd.getpwnam('lanrith-directory-health')
    check_fixture(0 not in (reader.pw_uid, observer.pw_uid) and reader.pw_uid != observer.pw_uid)
    return reader, observer


def _stage_trust_store(root: Path, observer: pwd.struct_passwd) -> Path:
    authority = Path('/usr/share/lanrith/trust/directory.pem')
    authority.parent.mkdir(parents=True, exist_ok=True)
    authority.write_bytes((root / 'ca.crt').read_bytes())
    authority.chmod(0o644)
    cache = directory_runtime.OBSERVATION
    cache.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(cache.parent, observer.pw_uid, observer.pw_gid)
    return authority


def _write_directory_result(result: Path) -> None:
    output = {
        'schema': 1,
        'result': 'pass',
        'test': 'offline-directory-tls-egress',
        'assessed_at': dt.datetime.now(dt.UTC).isoformat(),
        'checks': sorted(CHECKS),
        'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'implementation_sha256': {
            name: hashlib.sha256((Path(__file__).parents[3] / name).read_bytes()).hexdigest()
            for name in IMPLEMENTATION
        },
        'external_network': False,
        'private_image_qualified': False,
        'physical_router_qualified': False,
    }
    result.parent.mkdir(parents=True, exist_ok=True)
    result.write_text(json.dumps(output, sort_keys=True) + '\n')
    sys.stdout.write(json.dumps(output, sort_keys=True) + '\n')


def _qualify_placement() -> dict:
    """Verify the release VLAN lookup before creating the directory peer topology."""
    check_fixture(
        os.geteuid() == 0
        and {i['ifname'] for i in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'},
        'Refusing an existing network topology.',
    )
    environment = {**os.environ, 'PYTHONPATH': str(Path(__file__).resolve().parents[3])}
    run(
        'unshare',
        '--net',
        sys.executable,
        '-m',
        'tests.native.radius.placement_native',
        env=environment,
    )
    return environment


def qualify(result: Path) -> None:
    """Exercise the directory reader against isolated peers and save its qualification results."""
    environment = _qualify_placement()
    with tempfile.TemporaryDirectory(prefix='directory-native.') as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        reader, observer = _create_probe_accounts(root)
        certificates(root)
        _connect_directory_peer()
        authority = _stage_trust_store(root, observer)
        control = root / 'server.json'
        control.write_text(json.dumps({'mode': 'ldaps', 'certificate': 'server'}))
        server_log = (root / 'server.log').open('wb')
        server = subprocess.Popen(
            [
                '/usr/bin/nsenter',
                '--net=/run/netns/directory-peer',
                '--',
                sys.executable,
                __file__,
                '--server',
                str(root),
            ],
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=server_log,
            stderr=server_log,
        )

        def connect(
            address: str,
            port: int = 636,
            *,
            account: pwd.struct_passwd = reader,
            source: str = '',
            expected: int = 0,
        ) -> None:
            command = [sys.executable, '-c', CONNECT, address, str(port), source]
            completed = subprocess.run(
                command,
                check=False,
                user=account.pw_uid,
                group=account.pw_gid,
                extra_groups=(),
                env=environment,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=4,
            )
            check_fixture(
                completed.returncode == expected, 'Unexpected host directory egress result.'
            )

        def observe(*, expected: bool, mode: str = 'ldaps', certificate: str = 'server') -> float:
            control.write_text(json.dumps({'mode': mode, 'certificate': certificate}))
            started = time.monotonic()
            completed = subprocess.run(
                [sys.executable, '-m', 'lanrith.runtime.directory.directory_runtime'],
                check=False,
                user=observer.pw_uid,
                group=observer.pw_gid,
                extra_groups=(),
                env=environment,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=20,
            )
            if completed.returncode != 0:
                raise AssertionError(completed.stderr.decode()[-1024:])
            value = directory_runtime.read_observation()
            check_fixture(value['tls_verified'] is expected)
            check_fixture(
                value['endpoints_verified'] == (value['endpoints_total'] if expected else 0)
            )
            return time.monotonic() - started

        try:
            deadline = time.monotonic() + 10
            while not (root / 'server-ready').exists():
                if server.poll() is not None:
                    raise AssertionError((root / 'server.log').read_text()[-1024:])
                check_fixture(time.monotonic() < deadline)
                time.sleep(0.1)
            _check_directory_endpoints(root, connect, observe)

            _check_authority_rotation(root, authority, observe)
            nobody = pwd.getpwnam('nobody')
            for address in ('192.168.10.30', 'fd42:1234:5678:10::30'):
                connect(address, account=nobody, expected=10)
                connect(address, port=637, expected=10)
            connect('192.168.10.31', expected=10)
            connect('fd42:1234:5678:10::31', expected=10)
            connect('192.168.10.30', source='192.168.10.99', expected=10)
            _check_egress_interface(root, connect, observer)
            _check_reader_isolation(root, reader, observer, nobody, environment)
            _write_directory_result(result)
        finally:
            server.terminate()
            server.wait(timeout=5)
            server_log.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', type=Path)
    parser.add_argument('--result', type=Path)
    args = parser.parse_args()
    if args.server:
        serve(args.server)
    else:
        check_fixture(args.result is not None)
        qualify(args.result)
