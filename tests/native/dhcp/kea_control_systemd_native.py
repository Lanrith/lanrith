#!/usr/bin/env python3
"""Exercise delayed LAN activation, DHCP recovery and confined observations under systemd."""

import argparse
import csv
import grp
import json
import os
import pwd
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
sys.path.insert(1, str(ROOT / 'tests'))
from lanrith.build.runtime_files import install_commands, install_modules
from lanrith.compiler import render as config
from lanrith.runtime.dhcp import kea_listeners
from lanrith.runtime.metrics import router_metrics_runtime
from tests.native.dhcp.dhcp_native import CLIENT
from tests.native.dhcp.kea_control_native import command, reader_access
from tests.native.platform.phase_b_native import DHCP_CLIENT
from tests.support.checks import check_fixture
from tests.support.radius.declarations import declaration

EXPECTED_POOL_COUNT = 2


UNIT = 'kea-dhcp4-server.service'
EXTRA = ROOT / 'mkosi/base/mkosi.extra'


def stage(files: dict) -> pwd.struct_passwd:
    """Install generated service configuration into the disposable guest."""
    units = Path('/run/systemd/system')
    helpers = Path('/usr/lib/lanrith')
    library = helpers / 'lanrith'
    library.mkdir(parents=True, exist_ok=True)
    selected = (
        'runtime/dhcp/kea_runtime.py',
        'runtime/dhcp/kea_listeners.py',
        'runtime/dhcp/kea_observer.py',
    )
    install_modules(library, selected)
    install_commands(library, selected)
    for name in ('verify-kea-sockets', 'wait-for-kea-interfaces'):
        shutil.copyfile(EXTRA / 'usr/lib/lanrith' / name, helpers / name)
        (helpers / name).chmod(0o755)
    for path, body in files.items():
        if path.startswith('usr/lib/systemd/system/lanrith-kea-'):
            (units / Path(path).name).write_text(body)
        if path.startswith('etc/systemd/system/' + UNIT + '.d/'):
            target = units / (UNIT + '.d') / Path(path).name
            target.parent.mkdir(exist_ok=True)
            target.write_text(body)
    for path in (EXTRA / 'etc/systemd/system' / (UNIT + '.d')).glob('*.conf'):
        shutil.copyfile(path, units / (UNIT + '.d') / path.name)
    manifest = kea_listeners.MANIFEST
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(files['usr/share/lanrith/kea-listeners.json'])
    manifest.chmod(0o644)
    account = pwd.getpwnam('_kea')
    kea = Path('/etc/kea/kea-dhcp4.conf')
    kea.write_text(files['etc/kea/kea-dhcp4.conf'])
    os.chown(kea, 0, account.pw_gid)
    kea.chmod(0o640)
    return account


def wait_active(unit: str) -> None:
    """Wait for the guest service to become active before issuing its control queries."""
    end = time.monotonic() + 25
    while subprocess.run(
        ['/usr/bin/systemctl', 'is-active', '--quiet', unit], check=False
    ).returncode:
        if time.monotonic() >= end:
            raise AssertionError(unit + ' did not become active')
        time.sleep(0.1)


def _pending() -> None:
    end = time.monotonic() + 8
    while command('systemctl', 'show', '-P', 'SubState', UNIT).strip() != b'start-pre':
        check_fixture(time.monotonic() < end)
        time.sleep(0.1)
    check_fixture(
        subprocess.run(['/usr/lib/lanrith/verify-kea-sockets'], check=False).returncode != 0
    )


def _client(ns: str, *argv: str) -> bytes:
    return command('ip', 'netns', 'exec', ns, *argv)


def _exercise_client_scopes(lease: dict) -> None:
    scopes = [('one', 'lan.1', '192.168.10'), ('two', 'lan.22', '192.168.22')]
    command('ip', 'link', 'add', 'wan', 'type', 'dummy')  # stays down for every stage
    for ns, name, base in scopes:
        command('ip', 'netns', 'add', ns)
        command('ip', 'link', 'add', name, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', ns)
        command('ip', 'address', 'add', base + '.1/24', 'dev', name)
        command('ip', 'link', 'set', name, 'up')
        if ns == 'two':
            _client(ns, 'ip', 'link', 'set', 'eth0', 'address', lease['hwaddr'])
            _client(ns, 'ip', 'link', 'set', 'eth0', 'up')
            _client(ns, 'ip', 'route', 'add', '255.255.255.255/32', 'dev', 'eth0')
    command('systemctl', 'daemon-reload')
    command('systemctl', 'start', '--no-block', UNIT)

    _pending()
    _client('one', 'ip', 'link', 'set', 'eth0', 'up')
    _client('one', 'ip', 'route', 'add', '255.255.255.255/32', 'dev', 'eth0')
    wait_active(UNIT)
    command('/usr/lib/lanrith/verify-kea-sockets')
    command('systemctl', 'stop', UNIT)
    command('ip', 'address', 'del', '192.168.22.1/24', 'dev', 'lan.22')
    command('systemctl', 'start', '--no-block', UNIT)
    _pending()
    command('ip', 'address', 'add', '192.168.22.1/24', 'dev', 'lan.22')
    wait_active(UNIT)
    command('/usr/lib/lanrith/verify-kea-sockets')
    for ns, _, base in scopes:
        expected = [base + '.100'] + ([base + '.190'] if ns == 'two' else [])
        _client(ns, 'python3', '-c', DHCP_CLIENT, 'acquire', base + '.1', *expected)


def _check_pool_statistics(files: dict) -> dict:
    with socket.socket(socket.AF_UNIX) as reader:
        reader.settimeout(5)
        reader.connect('/run/lanrith-kea-statistics.sock')
        with reader.makefile('rb') as stream:
            stats = json.load(stream)
    if not (
        len(stats['pools']) == EXPECTED_POOL_COUNT
        and all(p['assigned'] == p['total'] == 1 for p in stats['pools'])
    ):
        raise AssertionError(stats)
    if not all(s['allocation_failures'] > 0 and s['declined'] == 0 for s in stats['subnets']):
        raise AssertionError(stats)
    text = router_metrics_runtime.collect(
        json.loads(files['usr/share/lanrith/router-metrics.json'])
    )
    check_fixture('lanrith_router_metrics_query_success{collector="dhcp4"} 1\n' in text)
    for pool in stats['pools']:
        labels = f'pool="{pool["pool"]}",subnet_id="{pool["subnet_id"]}"'
        check_fixture(f'lanrith_router_dhcp4_pool_assigned_addresses{{{labels}}} 1\n' in text)
        check_fixture(f'lanrith_router_dhcp4_pool_capacity_addresses{{{labels}}} 1\n' in text)
    for subnet in stats['subnets']:
        labels = f'subnet_id="{subnet["subnet_id"]}"'
        failures = subnet['allocation_failures']
        check_fixture(
            f'lanrith_router_dhcp4_allocation_failures_total{{{labels}}} {failures}\n' in text
        )
        check_fixture(f'lanrith_router_dhcp4_declined_addresses{{{labels}}} 0\n' in text)
    return stats


def _check_socket_recovery(group: int, lease: dict) -> None:
    wait_active('lanrith-kea-leases.service')
    reader_access(group)
    pid = int(command('systemctl', 'show', '-P', 'MainPID', UNIT))
    check_fixture(
        not kea_listeners.listeners(pid, {socket.if_nametoindex('lan.1')}),
        'Unexpected listener went undetected',
    )
    os.kill(pid, signal.SIGKILL)
    end = time.monotonic() + 16
    while int(command('systemctl', 'show', '-P', 'MainPID', UNIT)) in (0, pid):
        check_fixture(time.monotonic() < end)
        time.sleep(0.2)
    wait_active(UNIT)
    command('/usr/lib/lanrith/verify-kea-sockets')
    reader_access(group)
    _client('two', 'ip', 'address', 'add', lease['address'] + '/24', 'dev', 'eth0')
    _client('two', 'python3', '-c', CLIENT, lease['address'], '192.168.22.1', lease['hwaddr'])
    command('systemctl', 'stop', 'nftables.service')
    time.sleep(3.2)
    check_fixture(command('systemctl', 'show', '-P', 'ActiveState', UNIT).strip() == b'inactive')
    command('systemctl', 'start', 'nftables.service', UNIT)
    command('/usr/lib/lanrith/verify-kea-sockets')


def _check_activation_failure(output: Path, stats: dict) -> None:
    command('systemctl', 'stop', UNIT)
    command('systemctl', 'reset-failed', UNIT)
    command('ip', 'address', 'del', '192.168.22.1/24', 'dev', 'lan.22')
    check_fixture(
        subprocess.run(['/usr/bin/systemctl', 'start', UNIT], check=False, timeout=24).returncode
        != 0
    )
    check_fixture(
        subprocess.run(['/usr/lib/lanrith/verify-kea-sockets'], check=False).returncode != 0
    )
    command('systemctl', 'stop', UNIT)
    output.write_text(
        json.dumps(
            {
                'result': 'pass',
                'capacity': stats,
                'checked': [
                    'late carrier',
                    'late IPv4',
                    'permanently missing IPv4',
                    'undeclared listener rejected',
                    'WAN offline',
                    'two-scope DHCP options',
                    'retained unicast renewal after crash',
                    'scoped broker',
                    'firewall deliberate stop and explicit restore',
                ],
            }
        )
    )
    sys.stdout.write(
        'Packaged DHCP listeners, crash recovery, scoped reads and pool capacity passed.\n'
    )


def fixture(output: Path) -> None:
    """Run the systemd-managed Kea control checks and save their result."""
    check_fixture(os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture(not Path('/usr/share/lanrith/installed.json').exists())
    check_fixture({row['ifname'] for row in json.loads(command('ip', '-j', 'link'))} == {'lo'})
    check_fixture(not output.exists())
    value = declaration()
    value['networks']['home']['dhcp4'] = {'pools': ['192.168.10.100-192.168.10.100']}
    value['networks']['devices']['dhcp4'] = {
        'id': 79,
        'pools': ['192.168.22.100-192.168.22.100'],
        'reservations': [
            {'mac': '02:00:00:00:01:02', 'address': '192.168.22.190'},
            {'mac': '02:00:00:00:22:79', 'address': '192.168.22.120'},
        ],
    }
    value['observability'] = {'metrics': {'enabled': True, 'clients': [{'network': 'home'}]}}
    files = config.render(value)
    account = stage(files)
    command('groupadd', '--system', 'lanrith-kea-lease-readers')
    group = grp.getgrnam('lanrith-kea-lease-readers').gr_gid
    state = Path('/var/lib/kea')
    state.mkdir(parents=True, exist_ok=True)
    os.chown(state, account.pw_uid, account.pw_gid)
    lease = {
        'address': '192.168.22.120',
        'hwaddr': '02:00:00:00:22:79',
        'client_id': '',
        'valid_lifetime': '3600',
        'expire': str(int(time.time()) + 600),
        'subnet_id': '79',
        'fqdn_fwd': '0',
        'fqdn_rev': '0',
        'hostname': '',
        'state': '0',
        'user_context': '',
    }
    with (state / 'kea-leases4.csv').open('w') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(lease), lineterminator='\n')
        writer.writeheader()
        writer.writerow(lease)
    os.chown(state / 'kea-leases4.csv', account.pw_uid, account.pw_gid)

    _exercise_client_scopes(lease)
    stats = _check_pool_statistics(files)
    _check_socket_recovery(group, lease)
    _check_activation_failure(output, stats)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--result', type=Path, required=True)
    try:
        fixture(parser.parse_args().result)
    except Exception:
        for cmd in (
            ['systemctl', 'status', UNIT, 'lanrith-kea-leases.service'],
            ['journalctl', '--no-pager', '-n', '60'],
        ):
            result = subprocess.run(cmd, check=False, capture_output=True)
            sys.stderr.buffer.write(result.stdout[-10000:])
        raise
