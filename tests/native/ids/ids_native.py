#!/usr/bin/env python3
"""Exercise unprivileged, detect-only WAN capture in an offline container."""

import argparse
import datetime as dt
import json
import os
import pwd
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build.qualification import ids_qualification
from lanrith.compiler import render as config
from lanrith.compiler.firewall import firewall
from lanrith.compiler.ids import ids
from lanrith.contracts.release.release import canonical, file_record, require
from lanrith.runtime.observations import ids_observer
from tests.native.firewall.packets import SERVER, ns, probe, run
from tests.support.checks import check_fixture
from tests.support.ids.ids_rule_fixture import replay
from tests.support.network.intent import minimal

IDS_UID = 61_010
MAX_IDS_THREADS = 32
FIXTURE_ALERT_SID = 1_000_001
FIXTURE_ALERT_SOURCE_PORT = 40_002
MIN_CAPTURE_PACKETS = 512


SYN = """
import ipaddress, socket, struct, sys

source, destination, router, client, port = sys.argv[1:]
source, destination = ipaddress.ip_address(source).packed, ipaddress.ip_address(destination).packed


def checksum(data):
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


tcp = struct.pack('!HHIIBBHHH', int(port), 22, 1234, 0, 0x50, 2, 8192, 0, 0)
pseudo = source + destination + struct.pack('!BBH', 0, 6, len(tcp))
tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40, 1234, 0, 64, 6, 0, source, destination)
header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
ether = (
    bytes.fromhex(router.replace(':', ''))
    + bytes.fromhex(client.replace(':', ''))
    + struct.pack('!H', 0x0800)
)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(('eth0', 0))
s.send(ether + header + tcp)
"""


def _send(name: str, port: int) -> None:
    router = json.loads(run('ip', '-j', 'link', 'show', name).stdout)[0]['address']
    client = json.loads(ns(name + '-test', 'ip', '-j', 'link', 'show', 'eth0').stdout)[0]['address']
    ns(
        name + '-test',
        'python3',
        '-c',
        SYN,
        '192.0.2.2',
        '192.168.10.2',
        router,
        client,
        str(port),
    )


def _alerts() -> list:
    path = Path('/var/log/suricata/eve.json')
    return (
        [
            row
            for row in (json.loads(line) for line in path.read_text().splitlines())
            if row.get('event_type') == 'alert'
        ]
        if path.exists()
        else []
    )


def _check_fixture_environment(args: argparse.Namespace) -> None:
    require(
        not args.result
        or (
            args.result.is_absolute()
            and args.result.parent.resolve() == args.result.parent
            and args.result.parent.is_dir()
            and not args.result.exists()
            and not args.result.is_symlink()
        ),
        'IDS evidence requires a new canonical result path.',
    )
    check_fixture(
        os.geteuid() == 0 and (Path('/run/.containerenv').exists() or Path('/.dockerenv').exists())
    )
    check_fixture({p.name for p in Path('/sys/class/net').iterdir()} == {'lo'})


def _install_sensor(project: Path) -> tuple[dict, list[str]]:
    value = minimal()
    value['services'] = {key: {'enabled': False} for key in ('dns', 'ntp', 'dhcp4')}
    value['networks']['home'].pop('dhcp4')
    value['uplink'] = {
        'interface': 'wan',
        'ipv4': {'address': '192.0.2.1/24', 'gateway': '192.0.2.2'},
        'ipv6': 'disabled',
    }
    value['observability'] = {'ids': {'enabled': True}}
    value = config.normalize(value)
    files = ids.render(value)
    for name, text in files.items():
        path = Path('/') / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    rule = Path('/usr/share/lanrith/suricata.rules')
    rule.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(project / 'mkosi/base/mkosi.extra/usr/share/lanrith/suricata.rules', rule)
    check_fixture(
        all(
            line.startswith('alert ')
            for line in rule.read_text().splitlines()
            if line and not line.startswith('#')
        )
    )
    check_fixture(not any(account.pw_uid == IDS_UID for account in pwd.getpwall()))
    with Path('/etc/passwd').open('a') as stream:
        stream.write('lanrith-ids:x:61010:61010::/:/usr/sbin/nologin\n')
    with Path('/etc/group').open('a') as stream:
        stream.write('lanrith-ids:x:61010:\n')
    Path('/var/log/suricata').mkdir(parents=True, exist_ok=True)
    os.chown('/var/log/suricata', 61010, 61010)
    Path('/var/log/suricata').chmod(0o750)
    daemon_command = shlex.split(
        next(
            line.removeprefix('ExecStart=')
            for line in files['usr/lib/systemd/system/lanrith-ids.service'].splitlines()
            if line.startswith('ExecStart=')
        )
    )
    return value, daemon_command


def _configure_packet_network(work: Path, value: dict) -> str:
    run(
        'suricata',
        '-T',
        '-c',
        '/etc/suricata/lanrith.yaml',
        '-l',
        str(work),
        '--init-errors-fatal',
    )
    for name, router, client in (
        ('wan', '192.0.2.1/24', '192.0.2.2/24'),
        ('lan', '192.168.10.1/24', '192.168.10.2/24'),
    ):
        run('ip', 'netns', 'add', name + '-test')
        run(
            'ip',
            'link',
            'add',
            name,
            'type',
            'veth',
            'peer',
            'name',
            'eth0',
            'netns',
            name + '-test',
        )
        run('ip', 'address', 'add', router, 'dev', name)
        run('ip', 'link', 'set', name, 'up')
        ns(name + '-test', 'ip', 'address', 'add', client, 'dev', 'eth0')
        ns(name + '-test', 'ip', 'link', 'set', 'eth0', 'up')
        ns(name + '-test', 'ip', 'link', 'set', 'lo', 'up')
        ns(name + '-test', 'ip', 'route', 'add', 'default', 'via', router.split('/')[0])
    (work / 'firewall.nft').write_text(firewall.render(value))
    run('nft', '-f', str(work / 'firewall.nft'))
    return run('nft', '-j', 'list', 'ruleset').stdout


def _wait_for_sensor(daemon: subprocess.Popen, work: Path) -> dict:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            raise AssertionError((work / 'suricata.log').read_text()[-6000:])
        if 'engine started' in (work / 'suricata.log').read_text().lower():
            break
        time.sleep(0.1)
    else:
        raise AssertionError((work / 'suricata.log').read_text()[-6000:])
    status = dict(
        line.split(':', 1)
        for line in Path('/proc', str(daemon.pid), 'status').read_text().splitlines()
    )
    check_fixture(set(status['Uid'].split()) == {'61010'})
    check_fixture(int(status['CapEff'].strip(), 16) == 1 << 13)
    check_fixture(int(status['CapBnd'].strip(), 16) == 1 << 13)
    check_fixture(status['NoNewPrivs'].strip() == '1')
    check_fixture(len(list(Path('/proc', str(daemon.pid), 'task').iterdir())) <= MAX_IDS_THREADS)
    check_fixture(not int(status['VmRSS'].split()[0]) * 1024 >= 512 * 1024 * 1024)
    return status


def _check_wan_capture(work: Path, before: str) -> None:
    probe('lan-test', '192.0.2.2', 8888, allowed=True)

    _send('wan', 40001)
    deadline = time.monotonic() + 8
    while not _alerts() and time.monotonic() < deadline:
        time.sleep(0.2)
    if not (
        any(
            row['alert']['signature_id'] == FIXTURE_ALERT_SID and row['in_iface'] == 'wan'
            for row in _alerts()
        )
    ):
        raise AssertionError((work / 'suricata.log').read_text()[-6000:])
    _send('lan', 40002)
    time.sleep(1)
    check_fixture(not any(row.get('src_port') == FIXTURE_ALERT_SOURCE_PORT for row in _alerts()))
    check_fixture(before == run('nft', '-j', 'list', 'ruleset').stdout)
    probe('lan-test', '192.0.2.2', 8888, allowed=True)


def _measure_sensor(daemon: subprocess.Popen) -> tuple[dict, float, dict]:
    # A finite UDP stream exercises AF_PACKET accounting on a synthetic veth.
    ns(
        'wan-test',
        'python3',
        '-c',
        """
import socket, time

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
    for number in range(512):
        stream.sendto(b'capture fixture', ('192.0.2.1', 9000))
        if number % 16 == 0:
            time.sleep(0.01)
""",
    )
    time.sleep(0.5)
    proc = Path('/proc', str(daemon.pid))
    process_stats = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
    cpu_seconds = (int(process_stats[11]) + int(process_stats[12])) / os.sysconf('SC_CLK_TCK')
    final_status = dict(line.split(':', 1) for line in (proc / 'status').read_text().splitlines())
    daemon.terminate()
    daemon.wait(timeout=10)
    totals = [
        row['stats']
        for row in map(json.loads, Path('/var/log/suricata/eve.json').read_text().splitlines())
        if row.get('event_type') == 'stats'
    ][-1]
    capture = {name: totals[group][key] for name, (group, key) in ids_observer.FIELDS.items()}
    check_fixture(
        ids_observer.counters(capture) and capture['capture_packets'] >= MIN_CAPTURE_PACKETS
    )
    probe('lan-test', '192.0.2.2', 8888, allowed=True)
    return capture, cpu_seconds, final_status


def main() -> None:
    """Run the packaged WAN sensor and verify capture under its unprivileged account."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path)
    parser.add_argument('--result', type=Path)
    args = parser.parse_args()
    require(
        (args.base is None) == (args.result is None),
        'IDS result and exact base must be selected together.',
    )
    project = Path(__file__).resolve().parents[3]
    sources = ids_qualification.implementation(project)
    subject = file_record(args.base) if args.base else None
    binary = file_record(Path('/usr/bin/suricata'))['sha256']
    engine = run('suricata', '-V').stdout.strip()
    package = run('dpkg-query', '-W', '-f=${Version}', 'suricata').stdout
    require(
        engine == 'This is Suricata version ' + ids_qualification.ENGINE + ' RELEASE'
        and package == ids_qualification.PACKAGE
        and binary == ids_qualification.EXECUTABLE,
        'Native Suricata does not match the supported Debian sensor package.',
    )
    base_binary = ids_qualification.base_binary(args.base) if args.base else None
    require(
        not subject or base_binary == binary,
        'Native detector differs from the exact base executable.',
    )
    _check_fixture_environment(args)
    value, daemon_command = _install_sensor(project)
    processes = []
    with tempfile.TemporaryDirectory(prefix='lanrith-ids.') as temporary:
        work = Path(temporary)
        packet_count = replay(work)
        before = _configure_packet_network(work, value)
        processes.append(
            subprocess.Popen(
                [
                    '/usr/bin/nsenter',
                    '--net=/run/netns/wan-test',
                    '--',
                    'python3',
                    '-c',
                    SERVER,
                    str(work / 'server.ready'),
                ]
            )
        )
        try:
            with (work / 'suricata.log').open('w+') as log:
                daemon = subprocess.Popen(
                    [
                        '/usr/bin/setpriv',
                        '--reuid=61010',
                        '--regid=61010',
                        '--clear-groups',
                        '--inh-caps=+net_raw',
                        '--ambient-caps=+net_raw',
                        '--bounding-set=-all,+net_raw',
                        '--no-new-privs',
                        *daemon_command,
                    ],
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    cwd='/',
                )
                processes.append(daemon)
                status = _wait_for_sensor(daemon, work)
                _check_wan_capture(work, before)
                capture, cpu_seconds, final_status = _measure_sensor(daemon)
        finally:
            for process in processes:
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=10)
            for name in ('lan-test', 'wan-test'):
                run('ip', 'netns', 'del', name)
    require(
        sources == ids_qualification.implementation(project)
        and binary == file_record(Path('/usr/bin/suricata'))['sha256']
        and (not subject or file_record(args.base) == subject),
        'Native IDS inputs changed during qualification.',
    )
    report = {
        'schema': 1,
        'test': 'offline-wan-ids',
        'result': 'pass',
        'assessed_at': dt.datetime.now(dt.UTC).isoformat(),
        'checks': sorted(ids_qualification.CHECKS),
        'daemon_working_directory': '/',
        'engine_version': ids_qualification.ENGINE,
        'package_version': package,
        'rule_fixture_packets': packet_count,
        'startup_rss_kib': int(status['VmRSS'].split()[0]),
        'virtual_udp_datagrams': 512,
        'virtual_capture': capture,
        'daemon_cpu_seconds': cpu_seconds,
        'daemon_peak_rss_kib': int(final_status['VmHWM'].split()[0]),
        'daemon_command': daemon_command,
        'detector_uid': 61010,
        'no_new_privileges': True,
        'effective_capabilities': 1 << 13,
        'bounding_capabilities': 1 << 13,
        'binary_sha256': binary,
        'base_binary_sha256': base_binary,
        'base_binary_match': base_binary == binary,
        'filesystem_sha256': subject['sha256'] if subject else None,
        'implementation_sha256': sources,
        'source_sha256': sources['tests/native/ids/ids_native.py'],
        'external_network': False,
        'image_boot_qualified': False,
    }
    if args.result:
        with args.result.open('xb') as stream:
            stream.write(canonical(report))
    sys.stdout.write(json.dumps(report) + '\n')


if __name__ == '__main__':
    main()
