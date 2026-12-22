#!/usr/bin/env python3
"""Exercise image-owned credentials in a disposable offline systemd guest.

This checks the real LoadCredential, permissions and generated readiness path. Consumers
are synthetic; this is not full-image, encryption, SSH or backend acceptance.
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import contextmanager
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import grp
import pwd
import ssl
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import tests.native.extensions.extension_credentials_native as extension_fixture
from lanrith.build import assembly as build
from lanrith.build import credential_image
from lanrith.build.runtime_files import install_modules
from lanrith.compiler import render as config
from lanrith.compiler.credentials import credential_config
from lanrith.compiler.extensions import extension_observations
from lanrith.compiler.logs import logs
from lanrith.compiler.radius import radius
from lanrith.contracts.release import release
from lanrith.runtime.update import image_operation
from lanrith.runtime.update import operations as runtime
from tests.support.checks import check_fixture
from tests.support.credentials.credential_image import fixture
from tests.support.dns.authoritative import declaration as dns_declaration
from tests.support.network.intent import minimal
from tests.support.radius.declarations import declaration as radius_declaration
from tests.unit.runtime.credentials.test_systemd_credential import CredentialACLTests

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


MIN_STARTUP_DELAY_SECONDS = 10
MAX_STARTUP_DELAY_SECONDS = 30
MAX_IDLE_READINESS_SECONDS = 3
MAX_ACTIVATION_SECONDS = 20


IMPLEMENTATION = {
    'lanrith/compiler/dns/authoritative.py',
    'lanrith/compiler/credentials/bindings.py',
    'lanrith/build/assembly.py',
    'lanrith/build/executables.py',
    'lanrith/build/runtime_files.py',
    'lanrith/build/runtime_boundary.py',
    'lanrith/build/root_access.py',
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
    'lanrith/compiler/credentials/credential_config.py',
    'lanrith/build/credential_image.py',
    'lanrith/compiler/credentials/sources.py',
    'lanrith/contracts/credentials/credential_values.py',
    'lanrith/compiler/credentials/units.py',
    'lanrith/compiler/extensions/extension_credential_config.py',
    'lanrith/contracts/credentials/extension_credential_values.py',
    'lanrith/compiler/extensions/extension_observations.py',
    'lanrith/build/extension_observations.py',
    'lanrith/build/extensions.py',
    'lanrith/contracts/release/archive.py',
    'lanrith/runtime/factory/payload.py',
    'lanrith/runtime/update/upgrade.py',
    'lanrith/runtime/update/image_operation.py',
    'lanrith/compiler/network/selectors.py',
    'lanrith/compiler/routing/routing.py',
    'lanrith/compiler/dns/records.py',
    'lanrith/compiler/dns/resolver.py',
    'lanrith/compiler/directory/directory_config.py',
    'lanrith/compiler/discovery/discovery.py',
    'lanrith/compiler/ids/ids.py',
    'lanrith/compiler/metrics/metrics.py',
    'lanrith/compiler/validation.py',
    'lanrith/compiler/ntp/upstreams.py',
    'lanrith/contracts/directory/directory_settings.py',
    'lanrith/build/local.py',
    'lanrith/compiler/logs/logs.py',
    'lanrith/runtime/logs/logs_runtime.py',
    'lanrith/runtime/observations/log_health.py',
    'lanrith/compiler/policy/policy_agent.py',
    'lanrith/runtime/records.py',
    'lanrith/runtime/policy/policy_runtime.py',
    'lanrith/compiler/radius/radius.py',
    'lanrith/runtime/update/operations.py',
    'lanrith/runtime/update/slot_state.py',
    'lanrith/runtime/update/update.py',
    'lanrith/compiler/runtime_plan.py',
    'lanrith/compiler/snmp/snmp.py',
    'lanrith/compiler/radius/native.py',
    'lanrith/build/finalize_image.py',
    'lanrith/contracts/snmp/credentials.py',
    'scripts/build/assemble_offline.py',
    'scripts/build/consumer.py',
    'lanrith/build/qualification/receipts.py',
    'scripts/qualify/credentials/qualify_credentials.py',
    'tests/native/extensions/extension_credentials_native.py',
    'tests/unit/compiler/dns/test_authoritative.py',
    'tests/support/dns/authoritative.py',
    'tests/unit/compiler/credentials/test_credential_catalog.py',
    'tests/support/credentials/catalog.py',
    'tests/unit/build/test_credential_image.py',
    'tests/support/checks.py',
    'tests/support/credentials/credential_image.py',
    'tests/unit/compiler/test_intent.py',
    'tests/support/network/intent.py',
    'tests/unit/build/test_local.py',
    'tests/unit/compiler/logs/test_logs.py',
    'tests/support/logs/declarations.py',
    'tests/unit/runtime/logs/test_logs_runtime.py',
    'tests/unit/compiler/radius/test_radius.py',
    'tests/support/radius/declarations.py',
    'tests/support/radius/radius_proxy_fixture.py',
    'tests/unit/compiler/routing/test_routing.py',
    'tests/support/routing/declarations.py',
    'tests/unit/runtime/credentials/test_systemd_credential.py',
}


def run(
    *args: str | bytes | Path, check: bool = False, **kwargs: Unpack[RunOptions]
) -> str | bytes:
    """Run a native credential check and expose its output to the fixture."""
    result = subprocess.run(args, capture_output=True, timeout=30, check=check, **kwargs)
    if result.returncode != 0:
        raise AssertionError('Synthetic native credential operation failed: ' + args[0])
    return result.stdout


def wait(predicate: Callable[[], object]) -> None:
    """Wait for a credential operation to complete before the fixture deadline."""
    deadline = time.monotonic() + 20
    while not predicate():
        check_fixture(time.monotonic() < deadline, 'Synthetic native credential deadline expired.')
        time.sleep(0.1)


def active(unit: str) -> bool:
    """Return whether systemd reports the requested credential consumer as active."""
    return (
        subprocess.run(
            ['/usr/bin/systemctl', 'is-active', '--quiet', unit], check=False, timeout=5
        ).returncode
        == 0
    )


def generated_log_staging(units: Path, raw: bytes, value: dict) -> None:
    """Exercise the real generated pre-start path with a nonroot consumer."""
    run('systemctl', 'stop', 'alloy.service')
    accounts = Path('/run/log-staging-accounts.conf')
    accounts.write_text('u alloy - "Synthetic log exporter" /nonexistent\n')
    run('systemd-sysusers', str(accounts))
    dropin = units / 'alloy.service.d'

    other = pwd.getpwnam('fixture-other')
    identities = {
        'users': [{'name': 'fixture-other', 'uid': other.pw_uid, 'gid': other.pw_gid}],
        'groups': [{'name': 'fixture-other', 'gid': other.pw_gid}],
    }
    selected = extension_observations.declarations(
        [{'service': 'logs', 'user': 'fixture-other'}], identities
    )
    observer = extension_observations.resolve(config.normalize(value), [selected], service='logs')
    files = logs.render(config.normalize(value), observer=observer)
    library = Path('/usr/lib/lanrith/lanrith')
    install_modules(
        library,
        (
            'runtime/logs/logs_runtime.py',
            'runtime/observations/log_health.py',
            'runtime/records.py',
        ),
    )
    launcher = Path('/usr/lib/lanrith/logs-runtime')
    launcher.write_text(
        '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0,"/usr/lib/lanrith")\n'
        'from lanrith.runtime.logs.logs_runtime import main\nsys.exit(main())\n'
    )
    launcher.chmod(0o755)
    Path('/usr/share/lanrith/logs.json').write_text(files['usr/share/lanrith/logs.json'])
    (dropin / '60-lanrith.conf').write_text(
        files['etc/systemd/system/alloy.service.d/60-lanrith.conf']
    )
    for name in ('lanrith-services.service', 'nftables.service'):
        (units / name).write_text(
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n'
        )
    # Only the daemon command and unavailable fixture namespace are replaced.
    # Credential source, generated root staging command and filesystem sandbox
    # are the real compiled contract. No protected store read is substituted.
    (dropin / '90-staging-fixture.conf').write_text(
        '[Unit]\nRequires=\nAfter=\nBindsTo=\n'
        '[Service]\nType=oneshot\nNotifyAccess=none\nWatchdogSec=0\nRestart=no\n'
        'NetworkNamespacePath=\n'
        'ExecStart=\nExecStart=/usr/bin/python3 /usr/lib/lanrith/fixture-log-staging.py\n'
    )
    proof = Path('/usr/lib/lanrith/fixture-log-staging.py')
    proof.write_text(
        'import hashlib,json,os,pathlib,stat\n'
        'p=pathlib.Path(os.environ["LANRITH_LOG_PASSWORD"]);s=p.stat()\n'
        'assert os.geteuid()!=0 and not s.st_mode & 0o007 and not os.access(p,os.W_OK)\n'
        'status=dict(line.split(":",1) for line in '
        'pathlib.Path("/proc/self/status").read_text().splitlines())\n'
        'assert int(status["CapEff"],16)==0 and status["NoNewPrivs"].strip()=="1"\n'
        'try:pathlib.Path("/usr/lib/lanrith/credentials/core/ingest").read_bytes()\n'
        'except PermissionError:pass\n'
        'else:raise AssertionError("consumer can read protected credential store")\n'
        'd=pathlib.Path("/run/lanrith-log-observations");assert '
        'stat.S_IMODE(d.stat().st_mode)==0o2750\n'
        'pathlib.Path("/run/lanrith-log-observations/events.jsonl").write_text("fixture '
        'metadata only\\n")\n'
        'pathlib.Path("/run/lanrith-logs/staging-proof.json").write_text(json.dumps({'
        '"uid":os.geteuid(),"credential_path":str(p),"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}))\n'
    )
    run('systemctl', 'daemon-reload')
    try:
        run('systemctl', 'start', 'alloy.service')
    except AssertionError:
        diagnostic = subprocess.run(
            ['/usr/bin/journalctl', '-b', '-u', 'alloy.service', '--no-pager', '-n', '30'],
            check=False,
            capture_output=True,
            timeout=10,
        )
        sys.stdout.write(str(diagnostic.stdout[-12000:].decode(errors='replace')) + '\n')
        sys.stdout.flush()
        raise
    result = json.loads(Path('/run/lanrith-logs/staging-proof.json').read_bytes())
    check_fixture(result['uid'] != 0 and result['sha256'] == hashlib.sha256(raw).hexdigest())
    check_fixture(Path('/run/lanrith-log-observations').stat().st_gid == other.pw_gid)
    probe = (
        'import sys; from pathlib import Path; assert '
        'Path("/run/lanrith-log-observations/events.jsonl").read_text(); '
        '\ntry: Path(sys.argv[1]).read_bytes()'
        '\nexcept (FileNotFoundError, PermissionError): pass'
        '\nelse: raise AssertionError("observer can read log credential")'
    )
    run('runuser', '-u', 'fixture-other', '--', 'python3', '-c', probe, result['credential_path'])
    denied = subprocess.run(
        [
            '/usr/sbin/runuser',
            '-u',
            'fixture-other',
            '--',
            '/usr/lib/lanrith/logs-runtime',
            'prepare-local',
        ],
        check=False,
        capture_output=True,
        timeout=10,
    )
    check_fixture(denied.returncode != 0, 'Another user can invoke privileged log staging.')

    # Select no client authentication while the log service stays enabled.
    run('systemctl', 'stop', 'alloy.service')
    no_auth = copy.deepcopy(value)
    settings = no_auth['observability']['logs']
    settings.pop('username')
    settings.pop('credential')
    settings['authentication'] = 'none'
    files = logs.render(config.normalize(no_auth), observer=observer)
    Path('/usr/share/lanrith/logs.json').write_text(files['usr/share/lanrith/logs.json'])
    (dropin / '60-lanrith.conf').write_text(
        files['etc/systemd/system/alloy.service.d/60-lanrith.conf']
    )
    proof.write_text(
        'import os,pathlib\n'
        'assert os.geteuid()!=0 and not os.environ.get("CREDENTIALS_DIRECTORY")\n'
        'assert not pathlib.Path("/run/lanrith-logs/password").exists()\n'
        'pathlib.Path("/run/lanrith-logs/no-auth-proof").write_text("passed")\n'
    )
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', 'alloy.service')
    check_fixture(Path('/run/lanrith-logs/no-auth-proof').read_text() == 'passed')


@contextmanager
def log_peer(
    root: Path, first: bytes, second: bytes
) -> Iterator[tuple[Callable[[int], None], Callable[[], None]]]:
    """Serve the fixture ingest endpoint with separate TLS and client authentication."""

    def header(raw: bytes) -> str:
        return 'Basic ' + base64.b64encode(b'fixture:' + raw.removesuffix(b'\n')).decode()

    allowed = {header(first), header(second)}

    class Peer(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            check_fixture(
                self.path == '/ingest'
                and self.rfile.read(int(self.headers['Content-Length'])) == b'fixture'
            )
            self.send_response(204 if self.headers.get('Authorization') in allowed else 401)
            self.end_headers()

        def log_message(self, *_: object) -> None:
            pass

    certificate, key = root / 'peer.crt', root / 'peer.key'
    run(
        'openssl',
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '1',
        '-subj',
        '/CN=fixture-ingest',
        '-addext',
        'subjectAltName=IP:127.0.0.1',
        '-keyout',
        str(key),
        '-out',
        str(certificate),
    )
    with HTTPServer(('127.0.0.1', 0), Peer) as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()

        def authenticate(expected: int) -> None:
            # The mounted image fixture selects the input. Each POST uses a
            # new TLS connection and checks the fixture peer's certificate.
            raw = Path('/usr/lib/lanrith/credentials/core/ingest').read_bytes()
            client = HTTPSConnection(
                '127.0.0.1',
                server.server_port,
                timeout=3,
                context=ssl.create_default_context(cafile=certificate),
            )
            try:
                client.request(
                    'POST', '/ingest', body=b'fixture', headers={'Authorization': header(raw)}
                )
                check_fixture(client.getresponse().status == expected)
            finally:
                client.close()

        try:
            yield authenticate, lambda: allowed.remove(header(first))
        finally:
            server.shutdown()
            worker.join(timeout=3)


def radius_markers(generation: str) -> dict:
    """Derive distinct test credentials for each RADIUS client and proxy generation."""
    return {
        name: hashlib.sha256((generation + '/' + name).encode()).hexdigest()
        for name in ('radius_wired', 'radius_wireless', 'radius_upstream')
    }


@contextmanager
def radius_peer(policy: dict, network: Sequence[str], marker: str) -> Iterator[Path]:
    """Run a synthetic upstream RADIUS peer for the configured proxy."""
    upstream = policy['proxy']['address']
    with tempfile.TemporaryDirectory(prefix='radius-proxy.') as temporary:
        proof = Path(temporary) / 'packets'
        with subprocess.Popen(
            [
                *network,
                'python3',
                str(
                    Path(__file__).resolve().parents[3]
                    / 'tests/support/radius/radius_proxy_fixture.py'
                ),
                upstream,
                str(proof),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
        ) as backend:
            try:
                backend.stdin.write(marker.encode() + b'\n')
                backend.stdin.close()
                wait(lambda: Path(str(proof) + '.ready').exists() or backend.poll() is not None)
                check_fixture(backend.poll() is None, 'Synthetic RADIUS upstream failed to bind.')
                yield proof
            finally:
                backend.terminate()


def radius_request(
    policy: dict, network: Sequence[str], source: str, marker: str, *, expected_reply: bool = False
) -> list:
    """Send a RADIUS request from the selected client address using its test credential."""
    packet = (
        'User-Name = "020000000001"\nUser-Password = "020000000001"\n'
        'Calling-Station-Id = "02:00:00:00:00:01"\nService-Type = Call-Check\n'
        'NAS-Port = 5\nMessage-Authenticator = 0x00\nPacket-Src-IP-Address = ' + source + '\n'
    )
    result = subprocess.run(
        [
            *network,
            'radclient',
            '-x',
            '-t',
            '4',
            '-r',
            '1',
            policy['listeners'][0] + ':1812',
            'auth',
            marker,
        ],
        check=False,
        input=packet.encode(),
        capture_output=True,
        timeout=8,
    )
    replies = [row.split()[1] for row in result.stdout.splitlines() if row.startswith(b'Received ')]
    if expected_reply and replies != [b'Access-Reject']:
        # This offline container contains synthetic credentials only. Still
        # redact all generated markers and bound the packet client's diagnostics.
        diagnostic = re.sub(
            rb'[0-9a-f]{64}', b'[fixture-key]', (result.stdout + b'\n' + result.stderr)[-4096:]
        )
        sys.stderr.buffer.write(
            b'RADIUS client failed authenticated reply validation:\n' + diagnostic + b'\n'
        )
        state = run(
            'systemctl',
            'show',
            'freeradius.service',
            '--property=ActiveState,SubState,Result,NRestarts',
        )
        sys.stderr.buffer.write(state[-1024:])
    return replies


def native_radius_clients(
    policy: dict, network: Sequence[str], markers: dict, *, crossed: bool = False
) -> None:
    """Check the selected RADIUS credentials against both client addresses."""
    # Expected source-to-reference assignments are independent of the renderer.
    cases = [
        ('192.168.10.40', 'radius_wired', 'radius_wireless'),
        ('192.168.10.33', 'radius_wireless', 'radius_wired'),
    ]
    with radius_peer(policy, network, markers['radius_upstream']) as proof:
        for index, (source, reference, other) in enumerate(cases, 1):
            replies = radius_request(
                policy, network, source, markers[reference], expected_reply=True
            )
            if replies != [b'Access-Reject']:
                raise AssertionError('Missing authenticated NAS reply for ' + reference)
            if proof.read_text() != str(index):
                raise AssertionError('Missing authenticated upstream request for ' + reference)
            if crossed:
                check_fixture(
                    not radius_request(policy, network, source, markers[other]),
                    'Cross-assigned NAS key accepted.',
                )
                check_fixture(
                    proof.read_text() == str(index), 'Cross-assigned NAS reached upstream.'
                )
    if crossed:
        with radius_peer(policy, network, markers['radius_wired']) as proof:
            replies = radius_request(policy, network, cases[0][0], markers['radius_wired'])
            check_fixture(b'Access-Accept' not in replies)
            check_fixture(
                Path(str(proof) + '.received').exists() and not proof.exists(),
                'Cross-assigned upstream key accepted.',
            )


def _create_radius_network(policy: dict) -> tuple[Path, list]:
    units = Path('/run/systemd/system')
    units.mkdir(exist_ok=True)
    for name in ('lanrith-services.service', 'nftables.service'):
        (units / name).write_text(
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n'
        )
    # Network/firewall readiness is a fixture precondition. The service,
    # credentials, staging helper, privilege boundary and daemon are real.
    run('ip', 'netns', 'add', 'lanrith-services')
    network = ['nsenter', '--net=/run/netns/lanrith-services', '--']
    run(*network, 'ip', 'link', 'set', 'lo', 'up')
    for address in [
        *policy['listeners'],
        policy['proxy']['address'],
        '192.168.10.40',
        '192.168.10.33',
    ]:
        run(
            *network,
            'ip',
            'address',
            'add',
            address + ('/128' if ':' in address else '/32'),
            'dev',
            'lo',
        )
    return units, network


def native_radius_startup(root: Path, value: dict) -> None:
    """Authenticate both NAS clients across A/B/A with each slot's read-only private config."""
    value = config.normalize(value)
    policy = radius.manifest(value)
    base = root / 'base.tar'
    prepared = {}
    for sequence, generation in enumerate(('first', 'second'), 1):
        selected = radius_markers(generation)
        owner = copy.deepcopy(value)
        owner['credentials'] = {}
        for name, marker in selected.items():
            source = root / (generation + '-' + name)
            source.write_text(marker)
            source.chmod(0o600)
            owner['credentials'][name] = {'file': str(source)}
        work = root / ('radius-' + generation)
        build.assembly(owner, base, work, version='0.1.0', sequence=sequence)
        prepared[generation] = work / 'mkosi.extra'
    units, network = _create_radius_network(policy)
    daemon = 'freeradius.service'
    dropin = units / (daemon + '.d')
    dropin.mkdir(exist_ok=True)
    published = Path('/etc/freeradius/3.0/proxy.conf')
    try:
        for slot in ('first', 'second', 'first'):
            tree = prepared[slot]
            shutil.copyfile(
                tree / 'etc/systemd/system/freeradius.service.d/60-lanrith.conf',
                dropin / '60-lanrith.conf',
            )
            for source in (tree / 'etc/freeradius').rglob('*'):
                if source.is_file():
                    destination = Path('/') / source.relative_to(tree)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source, destination)
            os.chown(published, 0, grp.getgrnam('freerad').gr_gid)
            published.chmod(0o640)
            run('mount', '--bind', published, published)
            try:
                run('mount', '-o', 'remount,bind,ro', published)
                run('systemctl', 'daemon-reload')
                run('systemctl', 'start', daemon)
                sys.stdout.write('RADIUS credential qualification: ' + slot + ' start\n')
                native_radius_clients(policy, network, radius_markers(slot), crossed=True)
                run('systemctl', 'restart', daemon)
                sys.stdout.write('RADIUS credential qualification: ' + slot + ' restart\n')
                native_radius_clients(policy, network, radius_markers(slot))
                check_fixture(published.read_bytes() == (tree / str(published)[1:]).read_bytes())
            finally:
                run('systemctl', 'stop', daemon)
                run('umount', published)
    finally:
        run('ip', 'netns', 'delete', 'lanrith-services')


def native_dns64_startup() -> None:
    """Run the generated DNS64 unit with its real sandbox and query loopback."""
    value = dns_declaration()
    value['translation'] = {'nat64': {'enabled': True}}
    files = config.render(value)
    units = Path('/run/systemd/system')
    units.mkdir(exist_ok=True)
    for name in ('lanrith-services.service', 'nftables.service', 'named.service'):
        (units / name).write_text(
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n'
        )
    run('ip', 'netns', 'add', 'lanrith-services')
    network = ['nsenter', '--net=/run/netns/lanrith-services', '--']
    run(*network, 'ip', 'link', 'set', 'lo', 'up')
    unit = 'lanrith-dns64-private.service'
    (units / unit).write_text(files['usr/lib/systemd/system/' + unit])
    Path('/etc/unbound/unbound-private.conf').write_text(files['etc/unbound/unbound-private.conf'])
    run('systemctl', 'daemon-reload')
    try:
        for action in ('start', 'restart'):
            run('systemctl', action, unit)
            for _attempt in range(20):
                answer = subprocess.run(
                    [
                        *network,
                        'dig',
                        '@127.0.0.1',
                        '-p',
                        '5354',
                        'localhost',
                        'A',
                        '+short',
                        '+time=1',
                        '+tries=1',
                    ],
                    check=False,
                    capture_output=True,
                    timeout=3,
                )
                if answer.returncode == 0 and answer.stdout.strip() == b'127.0.0.1':
                    break
                time.sleep(0.1)
            else:
                msg = 'Generated DNS64 sandbox cannot start and answer local DNS.'
                raise AssertionError(msg)
            run('systemctl', 'is-active', '--quiet', unit)
    finally:
        run('systemctl', 'stop', unit)
        run('ip', 'netns', 'delete', 'lanrith-services')


def native_service_authentication(root: Path) -> None:
    """Check native service startup with unrelated authentication integrations disabled."""
    value = dns_declaration()
    authority = value['services']['dns']['authoritative']
    authority.pop('writers')
    authority['zones'].pop('example.test')
    files = config.render(value)
    check_fixture('usr/share/lanrith/credentials.json' not in files)
    for name, text in files.items():
        if name.startswith('usr/share/lanrith/zones/'):
            path = Path('/') / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    named = root / 'named.conf'
    named.write_text(files['etc/bind/named.conf'])
    run('named-checkconf', '-z', str(named))

    value = radius_declaration()
    value['identity'] = {'radius': value['identity']['radius']}
    value['identity']['radius']['clients']['wireless']['address'] = '192.168.10.32/27'
    value['identity']['radius']['admission'] = {'network': 'devices'}
    value['access']['rules'] = []
    files = config.render(value)
    check_fixture('directory_bind' not in files['usr/share/lanrith/credentials.json'])
    check_fixture(not any(name.startswith('etc/router-policy-agent/') for name in files))
    native_radius_startup(root, value)
    native_dns64_startup()


def _prepare_credential_guest() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--result', type=Path, required=True)
    args = parser.parse_args()
    check_fixture(os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture({row['ifname'] for row in json.loads(run('ip', '-j', 'link'))} == {'lo'})
    check_fixture(
        not Path('/usr/share/lanrith/installed.json').exists(),
        'Refusing initialized router state.',
    )
    run('mount', '--make-shared', '/run')
    for number, name in enumerate(
        ('fixture-operator', 'fixture-other', 'fixture-app', 'fixture-critical'), 1701
    ):
        run(
            'useradd',
            '--uid',
            str(number),
            '--no-create-home',
            '--shell',
            '/usr/sbin/nologin',
            name,
        )
    return args


def _stage_extension_inputs(root: Path, selected: dict, value: dict) -> Path:
    for identity in selected:
        path = root / (identity + '.json')
        path.write_bytes(b'{"synthetic":"extension-credential"}\n')
        path.chmod(0o600)
        value['credentials'][identity + '/bootstrap'] = {'file': str(path)}
    base = root / 'base.tar'
    with tarfile.open(base, 'w') as archive:
        # Extension accounts are supplied by the admitted overlay, so use
        # the base registry without the just-created fixture consumers.
        for name in ('passwd', 'group'):
            path = root / name
            path.write_text(
                ''.join(
                    line + '\n'
                    for line in Path('/etc', name).read_text().splitlines()
                    if not line.startswith(('fixture-app:', 'fixture-critical:'))
                )
            )
            archive.add(path, arcname='etc/' + name, recursive=False)
    return base


def _check_unused_credentials(root: Path, base: Path) -> None:
    basic = minimal()
    basic['credentials'] = {'unused': {'file': str(root / 'unavailable-secret')}}
    build.assembly(basic, base, root / 'basic', version='0.1.0', sequence=11)
    basic_tree = root / 'basic/mkosi.extra'
    basic_installed = json.loads((basic_tree / 'usr/share/lanrith/installed.json').read_bytes())
    check_fixture(basic_installed['credential_catalog_sha256'] is None)
    check_fixture(
        not (basic_tree / 'usr/lib/systemd/system/lanrith-credential-ready.service').exists()
    )
    check_fixture(not (basic_tree / 'usr/lib/lanrith/credentials').exists())
    shutil.copytree(basic_tree / 'usr/lib/lanrith', '/usr/lib/lanrith', dirs_exist_ok=True)
    native_service_authentication(root)


def _assemble_rotated_images(
    root: Path, selected: dict, value: dict, base: Path
) -> tuple[dict, dict]:
    first = credential_image.resolve(config.normalize(value), selected)
    build.assembly(value, base, root / 'first', version='0.1.0', sequence=12, integrations=selected)
    (root / 'ingest').write_bytes(b'synthetic-rotated-log-password\n')
    second = credential_image.resolve(config.normalize(value), selected)
    build.assembly(
        value, base, root / 'second', version='0.1.0', sequence=13, integrations=selected
    )
    return first, second


def _install_credential_readers(root: Path, value: dict) -> tuple[Path, Path, dict]:
    tree = root / 'first/mkosi.extra'
    units = Path('/run/systemd/system')
    units.mkdir(parents=True, exist_ok=True)
    shutil.copytree(tree / 'usr/lib/lanrith', '/usr/lib/lanrith', dirs_exist_ok=True)
    shutil.copytree(tree / 'usr/share/lanrith', '/usr/share/lanrith', dirs_exist_ok=True)
    for name in ('lanrith-credentials', 'lanrith-extension-credentials'):
        check_fixture(not (tree / 'usr/bin' / name).exists())
    shutil.copy2(tree / 'usr/bin/lanrith-runtime', '/usr/bin/lanrith-runtime')
    catalog = credential_config.catalog(config.normalize(value))
    return units, tree, catalog


def _install_credential_services(units: Path, tree: Path, catalog: dict, selected: dict) -> None:
    script = Path('/usr/lib/lanrith/fixture-image-reader.py')
    script.write_text(
        'import hashlib,json,os,pathlib\n'
        'root=pathlib.Path(os.environ["CREDENTIALS_DIRECTORY"])\n'
        'result={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir()}\n'
        'pathlib.Path(os.environ["STATE_DIRECTORY"],"observed.json").write_text(json.dumps(result))\n'
    )
    (units / 'fixture-image-reader.service').write_text(
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nUser=fixture-app\nGroup=fixture-app\n'
        'StateDirectory=fixture-image-reader\nStateDirectoryMode=0700\n'
        'CapabilityBoundingSet=\nNoNewPrivileges=yes\nProtectSystem=strict\n'
        'PrivateNetwork=yes\nPrivateDevices=yes\n'
        + ''.join(
            'LoadCredential=' + i['reference'] + ':' + i['path'] + '\n'
            for i in catalog['credentials']
        )
        + 'ExecStart=/usr/bin/python3 /usr/lib/lanrith/fixture-image-reader.py\n'
    )
    for identity in selected:
        shutil.copytree(tree / 'opt' / identity, Path('/opt') / identity)
        shutil.copyfile(
            tree / 'usr/lib/systemd/system' / (identity + '.service'),
            units / (identity + '.service'),
        )
        shutil.copytree(
            tree / 'etc/systemd/system' / (identity + '.service.d'),
            units / (identity + '.service.d'),
        )
    dropin = units / 'alloy.service.d'
    dropin.mkdir()
    (units / 'alloy.service').write_text(
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n'
    )
    run('systemctl', 'daemon-reload')
    run(
        'systemd-analyze',
        'verify',
        '--man=no',
        '--recursive-errors=no',
        str(units / 'fixture-image-reader.service'),
    )


def _check_slot_credential_selection(root: Path, first: dict, second: dict, catalog: dict) -> None:
    with log_peer(root, first['ingest'], second['ingest']) as (authenticate, retire):
        retired = False
        for slot, expected, status in (
            ('first', first, 204),
            ('second', second, 204),
            ('first', first, 204),
            ('first', first, 401),
            ('second', second, 204),
            ('first', first, 401),
        ):
            run(
                'systemctl',
                'stop',
                'fixture-image-reader.service',
            )
            # Replace this disposable fixture's mounted image input. No shared
            # credential state participates in the simulated slot selection.
            shutil.rmtree('/usr/lib/lanrith/credentials')
            shutil.copytree(
                root / slot / 'mkosi.extra/usr/lib/lanrith/credentials',
                '/usr/lib/lanrith/credentials',
            )
            started = time.monotonic()
            run('systemctl', 'start', 'fixture-image-reader.service')
            check_fixture(not time.monotonic() - started >= MAX_ACTIVATION_SECONDS)
            observed = json.loads(Path('/var/lib/fixture-image-reader/observed.json').read_bytes())
            check_fixture(
                observed
                == {
                    i['reference']: hashlib.sha256(expected[i['reference']]).hexdigest()
                    for i in catalog['credentials']
                }
            )
            if status == HTTPStatus.UNAUTHORIZED and not retired:
                retire()
                retired = True
            authenticate(status)


def _publish_accepted_credentials(tree: Path, selected: dict, first: dict) -> tuple[dict, str]:
    installed = json.loads((tree / 'usr/share/lanrith/installed.json').read_bytes())
    optional = next(
        name
        for name, row in installed['extension_credential_catalogs'].items()
        if not row['core_required']
    )
    required = next(
        name
        for name, row in installed['extension_credential_catalogs'].items()
        if row['core_required']
    )
    run('systemctl', 'start', required + '.service')
    failed = subprocess.run(
        ['/usr/bin/systemctl', 'start', optional + '.service'],
        check=False,
        capture_output=True,
        timeout=35,
    )
    check_fixture(not failed.returncode and not active(optional + '.service'))
    state = Path(installed['state_directory'])
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    state.chmod(0o700)
    image_operation.save_accepted(installed)
    runtime.publish_boot(installed, Path(installed['uki_name']), accepted=True)
    for identity in selected:
        run('systemctl', 'start', identity + '.service')
        observed = json.loads(Path('/var/lib/fixture-' + identity + '/observed.json').read_bytes())
        check_fixture(
            observed['uid'] != 0
            and int(observed['CapEff'], 16) == 0
            and observed['NoNewPrivs'] == '1'
        )
        check_fixture(
            observed['sha256'] == hashlib.sha256(first[identity + '/bootstrap']).hexdigest()
        )
    return installed, optional


def _check_promotion_gate(optional: str, installed: dict) -> None:
    run('systemctl', 'stop', optional + '.service')
    pending = {
        'schema': 1,
        'target': image_operation.identity(installed),
        'previous': None,
        'operation': None,
        'manual': True,
    }
    image_operation.atomic(image_operation.promotion_path(installed), pending)
    failed = subprocess.run(
        ['/usr/bin/systemctl', 'start', optional + '.service'],
        check=False,
        capture_output=True,
        timeout=35,
    )
    check_fixture(not failed.returncode and not active(optional + '.service'))
    image_operation.finish_promotion(installed)
    run('systemctl', 'start', optional + '.service')
    check_fixture(active(optional + '.service'))


def _check_operator_access() -> None:
    for user in ('fixture-operator', 'fixture-other', 'fixture-app'):
        result = subprocess.run(
            [
                '/usr/sbin/runuser',
                '-u',
                user,
                '--',
                'python3',
                '-c',
                (
                    'from pathlib import Path; '
                    'Path("/usr/lib/lanrith/credentials/core/ingest").read_bytes()'
                ),
            ],
            check=False,
            capture_output=True,
            timeout=10,
        )
        check_fixture(result.returncode != 0)
    check_fixture(not Path('/run/lanrith-credentials.sock').exists())
    check_fixture(not Path('/var/lib/lanrith/credential-provisioning').exists())


def _check_corrupt_input(value: dict, selected: dict) -> None:
    path = Path(value['credentials']['ingest']['file'])
    previous = path.read_bytes()
    try:
        path.unlink()
        for missing in (True, False):
            if not missing:
                path.write_bytes(b'bad\nlog-value')
                path.chmod(0o600)
            try:
                credential_image.resolve(config.normalize(value), selected)
            except ValueError:
                continue
            msg = 'Private assembly accepted a missing or malformed log password.'
            raise AssertionError(msg)
    finally:
        path.write_bytes(previous)
        path.chmod(0o600)


def _check_snmp_credentials(tree: Path) -> None:
    try:
        pwd.getpwnam('Debian-snmp')
    except KeyError:
        run('useradd', '--system', '--no-create-home', 'Debian-snmp')
    # Fresh /var contains no package-created engine directory. It must exist
    # before systemd constructs the daemon's ReadWritePaths sandbox.
    shutil.rmtree('/var/lib/snmp', ignore_errors=True)
    run('systemd-tmpfiles', '--create', str(tree / 'usr/lib/tmpfiles.d/80-lanrith-snmp.conf'))
    engine = Path('/var/lib/snmp').stat()
    check_fixture(engine.st_uid == pwd.getpwnam('Debian-snmp').pw_uid)
    check_fixture(stat.S_IMODE(engine.st_mode) == stat.S_IRWXU)
    unit = (tree / 'usr/lib/systemd/system/snmpd.service').read_text()
    check_fixture('snmp-runtime' not in unit)
    check_fixture('-c /usr/lib/lanrith/credentials/core/monitor_user/snmpd.conf' in unit)
    check_fixture(not Path('/var/lib/lanrith/snmp').exists())
    acl_case = CredentialACLTests(
        'test_kernel_named_user_read_does_not_grant_even_the_owning_group'
    )
    acl_case.test_kernel_named_user_read_does_not_grant_even_the_owning_group()


def _write_qualification_result(args: argparse.Namespace, first: dict) -> None:
    journal = run('journalctl', '-b', '--no-pager', '-o', 'cat')
    check_fixture(not any(raw.strip() in journal for raw in first.values()))
    result = {
        'schema': 1,
        'result': 'pass',
        'test': 'offline-systemd-credential-provisioning',
        'assessed_at': dt.datetime.now(dt.UTC).isoformat(),
        'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'implementation_sha256': {
            name: hashlib.sha256((Path(__file__).parents[3] / name).read_bytes()).hexdigest()
            for name in IMPLEMENTATION
        },
        'systemd_version': run('systemctl', '--version').decode().splitlines()[0],
        'external_network': False,
        'private_image_qualified': False,
        'checks': [
            'basic-router-no-credential-requirement',
            'dns-authority-without-writer-credentials',
            'radius-proxy-without-directory-credentials',
            'enabled-log-without-authentication',
            'radius-native-cold-start-restart-and-readonly-fragments',
            'all-radius-nas-clients-reach-authenticated-proxy',
            'radius-readonly-image-config',
            'radius-slot-rotation-and-nested-credentials',
            'dns64-native-sandbox-cold-start-restart',
            'nine-native-credentials-at-first-start',
            'no-upload-or-mutable-credential-store',
            'native-loadcredential-unprivileged-reader',
            'operator-and-unrelated-user-read-denial',
            'image-set-rotation-and-fallback-selection',
            'fresh-log-peer-authentication-through-retirement',
            'missing-and-malformed-input-fast-failure',
            'private-image-inputs-validated-before-boot',
            'optional-credential-current-boot-commit',
            'required-and-optional-extension-image-credentials',
            'generated-log-credential-binding',
            'snmp-image-input-with-separate-engine-state',
            'snmp-fresh-engine-directory-before-sandbox',
            'pid1-named-user-acl-and-owning-group-denial',
            'no-secret-in-journal',
        ],
        'limits': [
            'synthetic-consumers',
            'simulated-slot-selection',
            'no-ssh-or-encryption-acceptance',
            'no-full-image-or-backend-qualification',
        ],
    }
    args.result.write_bytes(release.canonical(result))
    sys.stdout.write(json.dumps(result, sort_keys=True) + '\n')


def main() -> None:
    """Run credential activation and rotation checks in the offline guest."""
    args = _prepare_credential_guest()
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        value = fixture(root)
        value['administration'].update(username='fixture-operator', root_access='disabled')
        selected = extension_fixture.prepare(root)
        value['extensions'] = list(selected)
        base = _stage_extension_inputs(root, selected, value)
        _check_unused_credentials(root, base)
        first, second = _assemble_rotated_images(root, selected, value, base)
        units, tree, catalog = _install_credential_readers(root, value)
        # This synthetic daemon exercises PID1 with every compiled native
        # format. Real DNS/BGP/RADIUS backend acceptance is a separate gate.
        _install_credential_services(units, tree, catalog, selected)
        _check_slot_credential_selection(root, first, second, catalog)
        installed, optional = _publish_accepted_credentials(tree, selected, first)
        # A direct restart must consult the visible promotion again, even on
        # the same boot when a previous activation successfully loaded its file.
        _check_promotion_gate(optional, installed)
        # Unrelated users and the operator cannot read the immutable inputs.
        _check_operator_access()
        # Corrupt/missing immutable input fails promptly, before a consumer.
        _check_corrupt_input(value, selected)
        generated_log_staging(units, first['ingest'].removesuffix(b'\n'), value)

        _check_snmp_credentials(tree)
        _write_qualification_result(args, first)


if __name__ == '__main__':
    main()
