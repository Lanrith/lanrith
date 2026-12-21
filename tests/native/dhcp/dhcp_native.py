#!/usr/bin/env python3
"""Renew a retained synthetic lease across native Kea restarts with a pinned ID."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import pwd
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.compiler import render as config
from lanrith.runtime.dhcp import kea_observer
from tests.support.checks import check_fixture
from tests.vm.platform.vm import lease_snapshot

if TYPE_CHECKING:
    from collections.abc import Iterator
    from subprocess import Popen
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


FIXTURE_SUBNET_ID = 79
MAX_LEASE_FILE_BYTES = 65_536


ROOT = Path(__file__).resolve().parents[3]
CLIENT = """
import json,os,socket,struct,sys
address,gateway,mac=sys.argv[1:]
xid=int.from_bytes(os.urandom(4),'big')
zero=b'\\0'*4
header=struct.pack('!BBBBIHH4s4s4s4s16s64s128s',1,1,6,0,xid,0,0,
    socket.inet_aton(address),zero,zero,zero,bytes.fromhex(mac.replace(':',''))+b'\\0'*10,b'\\0'*64,b'\\0'*128)
packet=header+b'\\x63\\x82\\x53\\x63'+bytes([53,1,3,55,3,1,3,6,255])
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as stream:
    stream.settimeout(3);stream.bind((address,68));stream.sendto(packet,(gateway,67))
    response,peer=stream.recvfrom(4096)
assert len(response)>=240 and response[0]==2 and struct.unpack('!I',response[4:8])[0]==xid
assert response[236:240]==b'\\x63\\x82\\x53\\x63'
options={};offset=240
while offset<len(response):
    code=response[offset];offset+=1
    if code==255:break
    if code==0:continue
    assert offset<len(response)
    length=response[offset];offset+=1
    assert code not in options and offset+length<=len(response)
    options[code]=response[offset:offset+length];offset+=length
assert options[53]==bytes([5]),'retained lease did not receive DHCPACK'
assert socket.inet_ntoa(response[16:20])==address
assert options[3]==socket.inet_aton(gateway)
assert options[6]==socket.inet_aton('10.255.254.10')
print(json.dumps({'reply':'DHCPACK','address':address,'router':gateway,'dns':'10.255.254.10'}))
"""


def command(
    *args: str | bytes | Path, timeout: int = 15, check: bool = False, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a DHCP guest command and capture diagnostics for failed checks."""
    result = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=check, **kwargs
    )
    if result.returncode:
        # The fixture contains synthetic lease data only.
        sys.stderr.buffer.write((result.stdout + b'\n' + result.stderr)[-4096:])
    result.check_returncode()
    return result


def stop(process: Popen) -> None:
    """Stop the DHCP fixture process and reap it within the cleanup deadline."""
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def _prepare_guest_runtime() -> None:
    check_fixture(not Path('/usr/share/lanrith/installed.json').exists())
    check_fixture(
        {row['ifname'] for row in json.loads(command('ip', '-json', 'link').stdout)} == {'lo'}
    )
    # Native tmpfiles has not run in this executable-only fixture. Supply its
    # runtime directories in a private mount rather than using host state.
    command('mount', '-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', '/run')
    Path('/run/netns').mkdir(mode=0o700)
    Path('/run/kea').mkdir(mode=0o750)
    Path('/run/lock/kea').mkdir(mode=0o750, parents=True)


def _configure_kea(work: Path, slot: str) -> tuple[dict, Path]:
    value = config.load(ROOT / 'examples/minimal.yaml')
    subnet = value['networks']['home']['dhcp4']
    subnet['id'] = FIXTURE_SUBNET_ID
    if slot == 'B':
        subnet['pools'] = ['192.168.10.100-192.168.10.199']
    # Enable the production read-only statistics interface to establish that
    # Kea loaded the old lease before the client has had a chance to request it.
    value['observability'] = {'metrics': {'enabled': True, 'clients': [{'network': 'home'}]}}
    value = config.normalize(json.loads(json.dumps(config.normalize(value), sort_keys=True)))
    rendered = config.render(value)['etc/kea/kea-dhcp4.conf']
    native = json.loads(rendered)
    check_fixture(native['Dhcp4']['subnet4'][0]['id'] == FIXTURE_SUBNET_ID)
    directory = work / slot
    directory.mkdir()
    config_path = directory / 'kea-dhcp4.conf'
    config_path.write_text(rendered)
    command('kea-dhcp4', '-t', str(config_path))
    return native, config_path


@contextmanager
def _readonly_config(path: Path, destination: Path) -> Iterator[None]:
    command('mount', '--bind', path, destination)
    try:
        command('mount', '-o', 'remount,bind,ro', destination)
        yield
    finally:
        command('umount', destination)


def _write_retained_lease(mac: str) -> tuple[dict, Path]:
    lease = {
        'address': '192.168.10.120',
        'hwaddr': mac,
        'client_id': '',
        'valid_lifetime': '3600',
        'expire': str(int(time.time()) + 600),
        'subnet_id': '79',
        'fqdn_fwd': '0',
        'fqdn_rev': '0',
        'hostname': 'synthetic-retained',
        'state': '0',
        'user_context': '',
    }
    # The older memfile schema has no pool_id. Kea upgrades its own
    # records; this fixture never rewrites a retained lease identity.
    lease_path = Path('/var/lib/kea/kea-leases4.csv')
    with lease_path.open('w') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(lease), lineterminator='\n')
        writer.writeheader()
        writer.writerow(lease)
    return lease, lease_path


def _wait_for_kea(log_path: Path, process: Popen) -> None:
    deadline = time.monotonic() + 5
    while b'DHCP4_STARTED' not in log_path.read_bytes():
        if process.poll() is not None or time.monotonic() > deadline:
            raise AssertionError('Synthetic Kea startup failed: ' + log_path.read_text()[-2048:])
        time.sleep(0.05)


def _check_capacity(native: dict, expected_total: int) -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
        control.settimeout(2)
        control.connect('/run/kea/kea4-ctrl-socket')
        name = 'subnet[79].assigned-addresses'
        control.sendall(json.dumps({'command': 'statistic-get-all'}).encode())
        control.shutdown(socket.SHUT_WR)
        data = b''
        while True:
            chunk = control.recv(4096)
            if not chunk:
                break
            data += chunk
            check_fixture(len(data) <= MAX_LEASE_FILE_BYTES)
        stats = json.loads(data)
        check_fixture(stats['result'] == 0 and stats['arguments'][name][0][0] == 1)
        check_fixture(stats['arguments']['subnet[79].pool[0].assigned-addresses'][0][0] == 1)
        # The legacy fixture daemon runs as namespace root.
        # Keep the production collector's authenticated peer check.
        with patch.object(kea_observer.pwd, 'getpwnam', return_value=pwd.getpwuid(0)):
            capacity = kea_observer.capacity(
                native['Dhcp4']['subnet4'], stats, time.monotonic() + 2
            )
        check_fixture(
            capacity['pools']
            == [{'subnet_id': 79, 'pool': 100, 'assigned': 1, 'total': expected_total}]
        )


def _write_renewal_report(result: Path, replies: list) -> None:
    report = {
        'schema': 1,
        'result': 'pass',
        'test': 'offline-retained-dhcp4-subnet-identity',
        'assessed_at': datetime.now(UTC).isoformat(),
        'private_image_qualified': False,
        'checks': [
            'legacy-memfile-load',
            'native-assigned-addresses-before-each-renewal',
            'retained-unicast-renewal-dhcpack',
            'retained-lease-across-read-only-a-b-a',
            'canonical-owner-snapshot-preserves-id',
            'native-upper-bound-parse',
        ],
        'renewals': replies,
        'source_sha256': {
            name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            for name in (
                'lanrith/compiler/intent.py',
                'lanrith/compiler/dhcp/subnets.py',
                'lanrith/compiler/dhcp/dhcp4.py',
                'lanrith/compiler/ntp/upstreams.py',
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
                'lanrith/compiler/policy/policy_agent.py',
                'lanrith/runtime/records.py',
                'lanrith/runtime/policy/policy_runtime.py',
                'tests/native/dhcp/dhcp_native.py',
                'tests/support/checks.py',
                'tests/native/platform/native.py',
                'tests/unit/compiler/dhcp/test_dhcp_identity.py',
            )
        },
    }
    with result.open('xb') as stream:
        stream.write((json.dumps(report, sort_keys=True) + '\n').encode())


def _create_lease_network() -> None:
    command('ip', 'netns', 'add', 'lease-client')
    command('ip', 'link', 'add', 'lan', 'type', 'veth', 'peer', 'name', 'lease-peer')
    command('ip', 'link', 'set', 'lease-peer', 'netns', 'lease-client')
    command('ip', 'address', 'add', '192.168.10.1/24', 'dev', 'lan')
    command('ip', 'link', 'set', 'lan', 'up')
    command('ip', 'link', 'set', 'lo', 'up')


def qualify(result: Path | None) -> None:
    """Check DHCP identity across lease renewal, service restart and network boundaries."""
    _prepare_guest_runtime()
    with tempfile.TemporaryDirectory(prefix='lanrith-lease-id.', dir='/etc/kea') as temporary:
        work = Path(temporary)
        work.chmod(0o755)
        leases = work / 'leases'
        leases.mkdir()
        Path('/var/lib/kea').mkdir(parents=True, exist_ok=True)
        command('mount', '--bind', str(leases), '/var/lib/kea')
        process = None
        try:
            _create_lease_network()

            def client(*args: str | Path) -> subprocess.CompletedProcess:
                return command('nsenter', '--net=/run/netns/lease-client', '--', *args)

            client('ip', 'link', 'set', 'lo', 'up')
            client('ip', 'link', 'set', 'lease-peer', 'up')
            client('ip', 'address', 'add', '192.168.10.120/24', 'dev', 'lease-peer')
            mac = json.loads(client('ip', '-json', 'link', 'show', 'lease-peer').stdout)[0][
                'address'
            ]
            slots = {slot: _configure_kea(work, slot) for slot in ('A', 'B')}
            config_path = work / 'kea-dhcp4.conf'
            config_path.touch()
            lease, lease_path = _write_retained_lease(mac)
            replies = []
            for iteration, slot in enumerate(('A', 'B', 'A')):
                native, source = slots[slot]
                log_path = work / ('kea-' + str(iteration) + '.log')
                with _readonly_config(source, config_path), log_path.open('wb') as output:
                    process = subprocess.Popen(
                        ['/usr/sbin/kea-dhcp4', '-c', str(config_path)],
                        stdin=subprocess.DEVNULL,
                        stdout=output,
                        stderr=subprocess.STDOUT,
                        env={
                            **os.environ,
                            'KEA_PIDFILE_DIR': '/run/kea',
                            'KEA_LOCKFILE_DIR': '/run/lock/kea',
                        },
                    )
                    _wait_for_kea(log_path, process)
                    try:
                        _check_capacity(native, 100 if slot == 'B' else 101)
                        replies.append(
                            {
                                'slot': slot,
                                **json.loads(
                                    client(
                                        sys.executable,
                                        '-c',
                                        CLIENT,
                                        lease['address'],
                                        '192.168.10.1',
                                        mac,
                                    ).stdout
                                ),
                            }
                        )
                    finally:
                        stop(process)
                        process = None
                retained = lease_snapshot(lease_path)[lease['address']]
                check_fixture(retained['subnet_id'] == '79' and retained['hwaddr'] == mac)
                check_fixture(not int(retained['expire']) <= int(lease['expire']))
            # Native parser checks the upper bound as well as the live value.
            native['Dhcp4']['subnet4'][0]['id'] = 4294967294
            config_path.write_text(json.dumps(native))
            command('kea-dhcp4', '-t', str(config_path))
        finally:
            if process is not None:
                stop(process)
            subprocess.run(
                ['/usr/bin/ip', 'netns', 'delete', 'lease-client'], check=False, capture_output=True
            )
            subprocess.run(
                ['/usr/bin/ip', 'link', 'delete', 'lan'], check=False, capture_output=True
            )
            command('umount', '/var/lib/kea')
        if result is not None:
            _write_renewal_report(result, replies)
    sys.stdout.write(
        'Native DHCPv4 retained lease ID, renewal, restart and boundary checks passed.\n'
    )


def main() -> None:
    """Restart Kea and verify that the retained client can renew its original lease."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--isolated', action='store_true')
    parser.add_argument('--result', type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Use an isolated root test environment.')
    if args.isolated:
        qualify(args.result)
    else:
        command(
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
            *(['--result', str(args.result)] if args.result else []),
            timeout=60,
        )
        sys.stdout.write('Offline DHCPv4 identity qualification passed.\n')


if __name__ == '__main__':
    main()
