#!/usr/bin/env python3
"""Qualify generated Kea lease queries in an offline disposable mount/network namespace."""

import argparse
import csv
import hashlib
import json
import os
import pwd
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from socket import INADDR_ANY

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
sys.path.insert(1, str(ROOT / 'tests'))
from lanrith.compiler import render as config
from tests.support.checks import check_fixture
from tests.support.radius.declarations import declaration

UNSPECIFIED_IPV4 = str(IPv4Address(INADDR_ANY))

PRIVATE_FILE_MODE = 0o600
KEA_CAPABILITIES = 0x2400
FIXTURE_SUBNET_ID = 79


def command(*args: str | bytes | Path) -> bytes:
    """Run a Kea control fixture command and return its response bytes."""
    result = subprocess.run(args, check=False, capture_output=True, timeout=20)
    if result.returncode:
        # Only this isolated fixture's synthetic data reaches the diagnostic.
        sys.stderr.buffer.write((result.stdout + b'\n' + result.stderr)[-4096:])
    result.check_returncode()
    return result.stdout


def query(name: str, arguments: dict) -> list[dict]:
    """Issue a generated control query and return the successful Kea response."""
    mode = stat.S_IMODE(Path('/run/kea/kea4-ctrl-socket').stat().st_mode)
    if mode != PRIVATE_FILE_MODE:
        msg = f'Kea administrative socket has incompatible mode {mode:04o}.'
        raise AssertionError(msg)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(2)
        stream.connect('/run/kea/kea4-ctrl-socket')
        _, uid, _ = struct.unpack(
            '3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        check_fixture(
            uid == pwd.getpwnam('_kea').pw_uid, 'Generated Kea service has the wrong peer UID.'
        )
        stream.sendall(json.dumps({'command': name, 'arguments': arguments}).encode())
        stream.shutdown(socket.SHUT_WR)
        body = bytearray()
        while True:
            block = stream.recv(min(65536, (256 << 10) + 1 - len(body)))
            if not block:
                break
            body.extend(block)
            check_fixture(len(body) <= 256 << 10)
    value = json.loads(body)
    if value['result'] != 0:
        raise AssertionError(
            'Generated Kea configuration cannot serve ' + name + ': ' + json.dumps(value)
        )
    return value['arguments']['leases']


def reader_access(group_id: int, uid: int = 65534) -> None:
    """Check that the reader can access leases only through the Kea lease facade."""
    program = """
import json, socket, sys

with socket.socket(socket.AF_UNIX) as client:
    try:
        client.connect('/run/kea/kea4-ctrl-socket')
    except PermissionError:
        pass
    else:
        raise AssertionError('Reader reached administrative IPC')
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(2)
    client.connect('/run/lanrith-kea-leases/leases.sock')
    client.sendall(
        b'{"command":"lease4-get-by-hw-address","arguments":{"hw-address":"02:00:00:00:22:79"}}'
    )
    with client.makefile('rb') as stream:
        response = json.load(stream)
    assert response['result'] == 0 and len(response['arguments']['leases']) == 1
    (row,) = response['arguments']['leases']
    assert set(row) == {'ip-address', 'hw-address', 'subnet-id', 'state', 'cltt', 'valid-lft'}
    assert row['ip-address'] == '192.168.22.120' and row['subnet-id'] == 79
"""
    command(
        'setpriv',
        '--reuid=' + str(uid),
        '--regid=' + str(uid),
        '--groups=' + str(group_id),
        '--bounding-set=-all',
        '--no-new-privs',
        sys.executable,
        '-c',
        program,
    )


def _prepare_kea_runtime(output: Path | None) -> pwd.struct_passwd:
    check_fixture(os.geteuid() == 0)
    check_fixture(
        not Path('/usr/share/lanrith/installed.json').exists(), 'Refuse an installed router.'
    )
    check_fixture({row['ifname'] for row in json.loads(command('ip', '-json', 'link'))} == {'lo'})
    check_fixture(not (output is not None and output.exists()))
    command('mount', '-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', '/run')
    account = pwd.getpwnam('_kea')
    Path('/run/kea').mkdir(mode=0o750)
    os.chown('/run/kea', account.pw_uid, account.pw_gid)
    Path('/run/lock/kea').mkdir(mode=0o750, parents=True)
    os.chown('/run/lock/kea', account.pw_uid, account.pw_gid)
    return account


def _prepare_reader(account: pwd.struct_passwd) -> tuple[int, Path, Path, Path]:
    group_id = 2300  # private fixture group
    observer = Path('/run/lanrith-kea-observer.py')
    observer.write_bytes((ROOT / 'lanrith/runtime/dhcp/kea_observer.py').read_bytes())
    observer.chmod(0o644)
    reader = Path('/run/lanrith-kea-leases')
    reader.mkdir(mode=0o750)
    os.chown(reader, account.pw_uid, group_id)
    # Hosted checkouts can have non-traversable home directories. Stage the
    # exact runtime bytes on this private /run mount; do not change checkout or
    # home permissions to let the service identity read build-time sources.
    helper = Path('/run/lanrith-kea-readiness.py')
    helper.write_bytes((ROOT / 'lanrith/runtime/dhcp/kea_runtime.py').read_bytes())
    helper.chmod(0o644)
    return group_id, observer, reader, helper


def _write_retained_lease(account: pwd.struct_passwd, state: Path) -> dict:
    now = int(time.time())
    lease = {
        'address': '192.168.22.120',
        'hwaddr': '02:00:00:00:22:79',
        'client_id': '',
        'valid_lifetime': '3600',
        'expire': str(now + 600),
        'subnet_id': '79',
        'fqdn_fwd': '0',
        'fqdn_rev': '0',
        'hostname': 'synthetic-query',
        'state': '0',
        'user_context': '',
    }
    lease_path = state / 'kea-leases4.csv'
    with lease_path.open('w') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(lease), lineterminator='\n')
        writer.writeheader()
        writer.writerow(lease)
    os.chown(lease_path, account.pw_uid, account.pw_gid)
    lease_path.chmod(0o600)
    return lease


def _check_kea_startup(
    account: pwd.struct_passwd, log_path: Path, process: subprocess.Popen, helper: Path
) -> None:
    deadline = time.monotonic() + 10
    while b'DHCP4_STARTED' not in log_path.read_bytes():
        if not (process.poll() is None and time.monotonic() < deadline):
            raise AssertionError('Synthetic Kea startup failed: ' + log_path.read_text()[-2048:])
        time.sleep(0.05)
    status = dict(
        line.split(':', 1)
        for line in Path('/proc/' + str(process.pid) + '/status').read_text().splitlines()
    )
    check_fixture(int(status['Uid'].split()[1]) == account.pw_uid)
    check_fixture(int(status['CapEff'], 16) == int(status['CapBnd'], 16) == KEA_CAPABILITIES)
    check_fixture(status['NoNewPrivs'].strip() == '1')
    # Execute the generated post-start operation under the same
    # unprivileged identity/capability envelope as the service.
    command(
        'setpriv',
        '--reuid=' + str(account.pw_uid),
        '--regid=' + str(account.pw_gid),
        '--clear-groups',
        '--bounding-set=-all,+net_bind_service,+net_raw',
        '--inh-caps=-all,+net_bind_service,+net_raw',
        '--ambient-caps=-all,+net_bind_service,+net_raw',
        '--no-new-privs',
        sys.executable,
        str(helper),
        str(process.pid),
    )


def _check_scoped_broker(
    account: pwd.struct_passwd, group_id: int, observer: Path, reader: Path, checks: list
) -> None:
    with subprocess.Popen(
        [
            '/usr/bin/setpriv',
            '--reuid=' + str(account.pw_uid),
            '--regid=' + str(group_id),
            '--clear-groups',
            '--bounding-set=-all',
            '--no-new-privs',
            sys.executable,
            str(observer),
            'leases',
            '79',
            '192.168.22.0/24',
        ],
        umask=0o077,
    ) as broker:
        try:
            deadline = time.monotonic() + 3
            while not (reader / 'leases.sock').is_socket():
                check_fixture(time.monotonic() < deadline and broker.poll() is None)
                time.sleep(0.02)
            reader_access(group_id)
        finally:
            broker.terminate()
            broker.wait(timeout=3)
            (reader / 'leases.sock').unlink(missing_ok=True)
    checks.append('capability-empty nonroot reader can query only scoped lease IPC')


def _check_lease_queries(query_types: list, lease: dict, iteration: int, checks: list) -> None:
    for name, arguments in query_types:
        leases = query(name, arguments)
        check_fixture(len(leases) == 1 and leases[0]['ip-address'] == lease['address'])
        check_fixture(
            leases[0]['hw-address'] == lease['hwaddr']
            and leases[0]['subnet-id'] == FIXTURE_SUBNET_ID
        )
        check_fixture(
            leases[0]['state'] == 0
            and leases[0]['cltt'] + leases[0]['valid-lft'] == int(lease['expire'])
        )
        checks.append(name + (' after restart' if iteration else ' from generated configuration'))


def _check_socket_denial(checks: list) -> None:
    for denied_uid in (65534, 1702):
        denied = subprocess.run(
            [
                '/usr/bin/setpriv',
                '--reuid=' + str(denied_uid),
                '--regid=' + str(denied_uid),
                '--clear-groups',
                '--bounding-set=-all',
                '--no-new-privs',
                sys.executable,
                '-c',
                (
                    'import socket; s=socket.socket(socket.AF_UNIX); '
                    's.connect("/run/kea/kea4-ctrl-socket")'
                ),
            ],
            check=False,
            capture_output=True,
            timeout=5,
        )
        check_fixture(
            denied.returncode != 0 and b'PermissionError' in denied.stderr,
            'Ordinary UID reached live administrative Kea IPC.',
        )
        checks.append(
            'ordinary UID ' + str(denied_uid) + ' denied live administrative control socket'
        )


def _write_query_report(
    output: Path | None, raw: bytes, checks: list, account: pwd.struct_passwd
) -> None:
    result = {
        'schema': 1,
        'test': 'offline-generated-kea-control-queries',
        'result': 'pass',
        'assessed_at': datetime.now(UTC).isoformat(),
        'checks': checks,
        'kea_version': command('kea-dhcp4', '-v').decode().strip(),
        'native_configuration_sha256': hashlib.sha256(raw).hexdigest(),
        'native_configuration_modified': False,
        'service_uid': account.pw_uid,
        'effective_and_bounding_capabilities': ['CAP_NET_BIND_SERVICE', 'CAP_NET_RAW'],
        'no_new_privileges': True,
        'full_systemd_sandbox_qualified': False,
        'socket_mode': '0600',
        'generated_post_start_operation': True,
        'collector_direct_socket_access': False,
        'source_sha256': {
            name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            for name in (
                'lanrith/compiler/hardware/declaration.py',
                'lanrith/compiler/network/declaration.py',
                'lanrith/compiler/host_access/__init__.py',
                'lanrith/compiler/host_access/administration.py',
                'lanrith/compiler/render.py',
                'lanrith/compiler/loader.py',
                'lanrith/build/assembly.py',
                'lanrith/build/executables.py',
                'lanrith/build/runtime_files.py',
                'lanrith/build/runtime_boundary.py',
                'lanrith/build/root_access.py',
                'lanrith/runtime/dhcp/kea_runtime.py',
                'tests/native/dhcp/kea_control_native.py',
                'tests/support/checks.py',
                'lanrith/compiler/policy/policy_agent.py',
                'tests/unit/compiler/radius/test_radius.py',
                'tests/support/radius/declarations.py',
                'tests/native/platform/native.py',
                'mkosi/base/mkosi.extra/usr/lib/systemd/system/lanrith-policy-bindings.service',
                'mkosi/base/mkosi.extra/etc/systemd/system/kea-dhcp4-server.service.d/30-lanrith-hardening.conf',
            )
        },
        'private_image_qualified': False,
        'production_changed': False,
    }
    with output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')


def _render_control_profile() -> tuple[dict, bytes]:
    value = declaration()
    value['networks']['devices']['dhcp4']['id'] = 79
    value = config.normalize(value)
    files = config.render(value)
    raw = files['etc/kea/kea-dhcp4.conf'].encode()
    post = files['etc/systemd/system/kea-dhcp4-server.service.d/60-lanrith-control.conf']
    check_fixture(
        'ExecStartPost=/usr/bin/python3 /usr/lib/lanrith/lanrith/kea_runtime.py $MAINPID\n' in post
    )
    return value, raw


def _prepare_lease_interfaces(value: dict, names: list) -> None:
    for network in value['networks'].values():
        name = network['name']
        command('ip', 'link', 'add', name, 'type', 'dummy')
        names.append(name)
        for address in network['addresses']:
            command('ip', 'address', 'add', address, 'dev', name)
        command('ip', 'link', 'set', name, 'up')


def qualify(output: Path | None) -> None:
    """Check lease control queries and socket permissions against the generated configuration."""
    account = _prepare_kea_runtime(output)
    value, raw = _render_control_profile()
    group_id, observer, reader, helper = _prepare_reader(account)
    hardening = (
        ROOT / 'mkosi/base/mkosi.extra/etc/systemd/system/'
        'kea-dhcp4-server.service.d/30-lanrith-hardening.conf'
    )
    (mask,) = [
        line.split('=', 1)[1]
        for line in hardening.read_text().splitlines()
        if line.startswith('UMask=')
    ]
    checks, names = [], []
    with tempfile.TemporaryDirectory(prefix='lanrith-kea-query.', dir='/etc/kea') as temporary:
        root = Path(temporary)
        root.chmod(0o755)
        config_path = root / 'kea-dhcp4.conf'
        config_path.write_bytes(raw)
        config_path.chmod(0o644)
        state = root / 'leases'
        state.mkdir(mode=0o750)
        os.chown(state, account.pw_uid, account.pw_gid)
        Path('/var/lib/kea').mkdir(parents=True, exist_ok=True)
        command('mount', '--bind', str(state), '/var/lib/kea')
        lease = _write_retained_lease(account, state)
        process = None
        try:
            _prepare_lease_interfaces(value, names)
            query_types = [
                ('lease4-get-by-hw-address', {'hw-address': lease['hwaddr']}),
                ('lease4-get-page', {'from': UNSPECIFIED_IPV4, 'limit': 128}),
            ]
            for iteration in range(2):
                log_path = root / ('kea-' + str(iteration) + '.log')
                with log_path.open('wb') as log:
                    process = subprocess.Popen(
                        [
                            '/usr/bin/setpriv',
                            '--reuid=' + str(account.pw_uid),
                            '--regid=' + str(account.pw_gid),
                            '--clear-groups',
                            '--bounding-set=-all,+net_bind_service,+net_raw',
                            '--inh-caps=-all,+net_bind_service,+net_raw',
                            '--ambient-caps=-all,+net_bind_service,+net_raw',
                            '--no-new-privs',
                            '/usr/sbin/kea-dhcp4',
                            '-c',
                            str(config_path),
                        ],
                        stdin=subprocess.DEVNULL,
                        stdout=log,
                        stderr=subprocess.STDOUT,
                        umask=int(mask, 8),
                        env={
                            'PATH': '/usr/sbin:/usr/bin',
                            'LC_ALL': 'C',
                            'KEA_PIDFILE_DIR': '/run/kea',
                            'KEA_LOCKFILE_DIR': '/run/lock/kea',
                        },
                    )
                    _check_kea_startup(account, log_path, process, helper)
                    _check_scoped_broker(account, group_id, observer, reader, checks)
                    _check_lease_queries(query_types, lease, iteration, checks)
                    if not iteration:
                        _check_socket_denial(checks)
                    process.terminate()
                    check_fixture(process.wait(timeout=10) == 0)
                    process = None
            check_fixture(
                config_path.read_bytes() == raw,
                'Native configuration changed during qualification.',
            )
            checks.append('generated native configuration used without fixture hook injection')
        finally:
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            for name in names:
                subprocess.run(
                    ['/usr/bin/ip', 'link', 'delete', name],
                    check=False,
                    capture_output=True,
                    timeout=5,
                )
            command('umount', '/var/lib/kea')
    if output is not None:
        _write_query_report(output, raw, checks, account)
    sys.stdout.write(
        'Native generated Kea control queries, retained expiry and UID boundary passed.\n'
    )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--result', type=Path)
    parser.add_argument('--isolated', action='store_true')
    args = parser.parse_args()
    check_fixture(os.geteuid() == 0, 'Use an isolated root test environment.')
    if args.isolated:
        qualify(args.result)
    else:
        subprocess.run(
            [
                '/usr/bin/unshare',
                '--mount',
                '--net',
                '--fork',
                '--propagation',
                'private',
                '--',
                sys.executable,
                str(Path(__file__).resolve()),
                '--isolated',
                *(['--result', str(args.result)] if args.result is not None else []),
            ],
            check=True,
            timeout=75,
        )
