#!/usr/bin/python3
"""Exercise the generated time service and both firewalls in a disposable VM without a NIC."""

import fcntl
import json
import os
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from subprocess import Popen
from typing import TypeVar

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
from lanrith.compiler import render as config
from lanrith.runtime.network import service_runtime
from tests.native.dns.unbound_native import network, run, write
from tests.support.checks import check_fixture
from tests.support.network.service_plane import stage_network_commands

_Result = TypeVar('_Result')


NTP_HEADER_BYTES = 48
NTP_CLIENT_MODE = 3
MIN_ONLINE_SOURCES = 2
MAX_CLOCK_STEP_SECONDS = 2
MAX_TRACKING_SKEW_PPM = 10_000
PROBE_REQUEST_COUNT = 32


WAN4 = '198.51.100.20'
WAN6 = '2001:db8:1::20'
WORK = Path('/run/chrony-fixture')
NS = ['ip', 'netns', 'exec', 'lanrith-services']
CONTROL = [*NS, 'chronyc', '-h', '/run/chrony/chronyd.sock', '-n', '-c']
SOURCE = {'type': 'pool', 'address': 'v6.clock.test', 'family': 'ipv6', 'maxsources': 1}


def stamp(seconds: float) -> bytes:
    """Encode a Unix timestamp as a fixed-point NTP timestamp."""
    return struct.pack('!Q', int((seconds + 2208988800) * 2**32))


def peer() -> None:
    """Run the fixture's NTP peers using a stable mapping from monotonic to wall time."""
    # This synthetic reference advances independently of CLOCK_REALTIME in the guest.
    origin = time.time() - time.monotonic()
    mux = selectors.DefaultSelector()
    for target in (WAN4, WAN6, '2001:db8:1::21'):
        sock = socket.socket(
            socket.AF_INET6 if ':' in target else socket.AF_INET, socket.SOCK_DGRAM
        )
        sock.bind((target, 123))
        mux.register(sock, selectors.EVENT_READ, target)
    (WORK / 'ready').touch()
    while True:
        for key, _ in mux.select():
            packet, address = key.fileobj.recvfrom(2048)
            if (
                len(packet) < NTP_HEADER_BYTES
                or packet[0] & 7 != NTP_CLIENT_MODE
                or (WORK / 'withdraw').exists()
            ):
                continue
            now = origin + time.monotonic()
            header = struct.pack('!BBBbII4s', 0x24, 3, packet[2], -20, 65, 65, b'TEST')
            key.fileobj.sendto(
                header + stamp(now - 1) + packet[40:48] + stamp(now) + stamp(now), address
            )


def query(target: str, local: str, count: int) -> None:
    """Send NTP queries from the requested local address and collect their replies."""
    sock = socket.socket(socket.AF_INET6 if ':' in target else socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((local, 0))
    sock.settimeout(0.15 if count > 1 else 2)
    replies = []
    for _ in range(count):
        sent = stamp(time.time())
        sock.sendto(bytes([0x23]) + bytes(39) + sent, (target, 123))
        try:
            packet, address = sock.recvfrom(2048)
        except TimeoutError:
            continue
        check_fixture(
            address[0] == target and len(packet) >= NTP_HEADER_BYTES and packet[24:32] == sent
        )
        replies.append(packet[1])
    sys.stdout.write(json.dumps(replies) + '\n')


def wait(probe: Callable[[], _Result | None], seconds: int = 25) -> _Result:
    """Wait for a Chrony fixture probe to report readiness."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        observed = probe()
        if observed:
            return observed
        time.sleep(0.4)
    msg = f'fixture deadline {probe!r}'
    raise AssertionError(msg)


def ctl(*args: str | Path) -> str:
    """Run the Chrony control command and return its trimmed output."""
    return run(*CONTROL, *args).stdout.strip()


def state(key: str) -> str:
    """Read a property of the running Chrony systemd unit."""
    return run('systemctl', 'show', '-P', key, 'chrony').stdout.strip()


def tracking_is_stable() -> bool:
    """Wait for chrony's frequency estimate to settle before withdrawing the peer."""
    return float(ctl('tracking').split(',')[9]) < MAX_TRACKING_SKEW_PPM


def selected() -> list:
    """List selected time sources from the Chrony control report."""
    # Type=exec precedes the daemon's bind(2), including across bounded restarts.
    report = run(*CONTROL, 'sources', check=False)
    if report.returncode:
        return []
    return [row.split(',')[2] for row in report.stdout.splitlines() if row.startswith('^,*,')]


def client(target: str, local: str = '192.168.10.20', count: int = 1) -> list:
    """Run the fixture's NTP client in the LAN namespace and decode its results."""
    return json.loads(
        run(
            'ip', 'netns', 'exec', 'lan', 'python3', __file__, 'query', target, local, str(count)
        ).stdout
    )


def zone() -> str:
    """Start the guest DNS authority used for time-source lookups."""
    # Sign zone data at the good reference time. A stale RTC is before RRSIG inception.
    os.chdir(WORK)
    key = run(
        'dnssec-keygen', '-a', 'ECDSAP256SHA256', '-n', 'ZONE', '-f', 'KSK', 'clock.test'
    ).stdout.strip()
    write(
        'zone',
        '$ORIGIN clock.test.\n$TTL 10\n@ IN SOA ns hostmaster 1 60 60 60 10\n'
        '@ IN NS ns\nns IN A ' + WAN4 + '\nv6 IN AAAA ' + WAN6 + '\nv6 IN AAAA 2001:db8:1::21\n'
        'v4 IN A ' + WAN4 + '\nsynth IN A 192.0.2.99\n',
    )
    run('dnssec-signzone', '-n', '1', '-S', '-z', '-o', 'clock.test', 'zone')
    write(
        'named.conf',
        'options { directory "' + str(WORK) + '"; listen-on { ' + WAN4 + '; }; '
        'listen-on-v6 { none; }; recursion no; dnssec-validation no; empty-zones-enable no; '
        'pid-file "named.pid"; }; controls {}; '
        'zone "clock.test" { type primary; file "zone.signed"; };',
    )
    return str(WORK / (key + '.key'))


def _dig(name: str) -> str:
    return run(
        *NS,
        'dig',
        '@127.0.0.1',
        '+time=1',
        '+tries=1',
        name + '.clock.test',
        'AAAA',
        check=False,
    ).stdout


def _retained() -> bool:
    rows = [r.split(',') for r in ctl('sources').splitlines()]
    return sum(r[2] in (WAN6, '2001:db8:1::21') for r in rows) == 1 and any(
        r[2] == '64:ff9b::c000:263' and r[1] == '?' and int(r[5]) == 0 for r in rows
    )


def _apply_ntp_configuration(value: dict) -> None:
    text = config.render(value)['etc/chrony/chrony.conf']
    write('/etc/chrony/chrony.conf', text)
    check_fixture(
        run('chronyd', '-p', '-f', '/etc/chrony/chrony.conf').stdout.splitlines()
        == text.splitlines()
    )


def _prepare_clock_network() -> Path:
    check_fixture(
        Path('/proc/1/comm').read_text().strip() == 'systemd'
        and run('systemd-detect-virt', '--vm').stdout.strip()
    )
    check_fixture(not Path('/usr/share/lanrith/installed.json').exists())
    check_fixture({r['ifname'] for r in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'})
    platform = Path('/opt/fixture-platform')
    check_fixture((platform / 'usr/sbin/chronyd').is_file())
    run('systemctl', 'stop', 'chrony')
    for path in ('usr/sbin/chronyd', 'usr/bin/chronyc', 'usr/lib/systemd/system/chrony.service'):
        shutil.copyfile(platform / path, '/' + path)
    sys.stdout.write(str(run('chronyd', '-v').stdout.strip()) + '\n')
    sys.stdout.flush()
    check_fixture('+SCFILTER' in run('chronyd', '-v').stdout)
    WORK.mkdir()
    network('wan', '198.51.100.1', WAN4)
    network('lan', '192.168.10.1', '192.168.10.20')
    run('ip', '-n', 'lan', 'addr', 'add', '192.168.10.21/24', 'dev', 'eth0')
    for name, gateway, addr in [
        ('wan', '2001:db8:1::1', WAN6),
        ('lan', 'fd42:1000:1000:10::1', 'fd42:1000:1000:10::20'),
    ]:
        run('ip', '-6', 'addr', 'add', gateway + '/64', 'dev', name, 'nodad')
        run('ip', '-n', name, 'addr', 'add', addr + '/64', 'dev', 'eth0', 'nodad')
        run('ip', '-n', name, '-6', 'route', 'add', 'default', 'via', gateway)
    run('ip', '-n', 'wan', '-6', 'addr', 'add', '2001:db8:1::21/64', 'dev', 'eth0', 'nodad')
    run('sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1')
    return platform


def _install_clock_services(platform: Path, files: dict, plane: dict) -> Path:
    for name in (
        'etc/lanrith/chrony-resolv.conf',
        'etc/lanrith/services.nft',
        'etc/nftables.conf',
        'etc/systemd/system/chrony.service.d/60-lanrith-services.conf',
    ):
        write('/' + name, files[name])
    for name in ('10-lanrith-firewall.conf', '30-lanrith-hardening.conf'):
        unit = 'etc/systemd/system/chrony.service.d/' + name
        write('/' + unit, (ROOT / 'mkosi/base/mkosi.extra' / unit).read_text())
    library_dir = Path('/usr/lib/x86_64-linux-gnu')
    write(
        '/etc/systemd/system/chrony.service.d/90-fixture-image-abi.conf',
        '[Service]\n'
        f'BindReadOnlyPaths={platform}{library_dir}:{library_dir}\n'
        f'BindReadOnlyPaths={platform}/etc/nsswitch.conf:/etc/nsswitch.conf\n',
    )
    for name in ('nftables', 'lanrith-services'):
        write(
            '/etc/systemd/system/' + name + '.service',
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n',
        )
    run('systemctl', 'daemon-reload')
    run('nft', '-f', '/etc/nftables.conf')
    stage_network_commands(plane)
    service_runtime.start(plane)
    anchor = zone()
    # Use a local DNS64 validator with a trust anchor for the signed isolated zone.
    write(
        WORK / 'resolver',
        files['etc/unbound/unbound.conf.d/lanrith.conf'].replace(
            'forward-zone:',
            '''
  chroot: ""
  username: "unbound"
  use-syslog: no
  val-log-level: 2
  module-config: "dns64 validator iterator"
  trust-anchor-file: "'''
            + anchor
            + """"
  local-zone: "test." nodefault
  do-not-query-localhost: no
  dns64-prefix: 64:ff9b::/96
forward-zone:""",
        ),
    )
    # Force the synthetic prefix away from the WAN, as on the reviewed deployment.
    run('ip', '-6', 'route', 'add', 'unreachable', '64:ff9b::/96')
    return library_dir


def _check_dns_acquisition(launch: Callable) -> Popen:
    launch('wan', 'named', '-g', '-n', '1', '-c', str(WORK / 'named.conf'))
    resolver = launch('lanrith-services', 'unbound', '-d', '-p', '-c', str(WORK / 'resolver'))
    launch('wan', 'python3', __file__, 'peer')
    wait((WORK / 'ready').exists)

    wait(lambda: WAN6 in _dig('v6'))
    check_fixture('flags: qr rd ra ad;' in _dig('v6'))
    check_fixture('64:ff9b::c000:263' in _dig('synth'))
    # A separate A-only DNS lookup will use a signed zone with DNS64 disabled below.
    resolver.terminate()
    resolver.wait(timeout=5)
    write(
        WORK / 'resolver',
        (WORK / 'resolver')
        .read_text()
        .replace(
            'module-config: "dns64 validator iterator"', 'module-config: "validator iterator"'
        ),
    )
    resolver = launch('lanrith-services', 'unbound', '-d', '-p', '-c', str(WORK / 'resolver'))
    wait(lambda: WAN6 in _dig('v6'))
    check_fixture('ANSWER: 0' in _dig('v4'))

    return resolver


def _check_source_limits(value: dict, ntp: dict) -> None:
    limits = ntp.pop('ratelimit')
    _apply_ntp_configuration(value)
    ntp['ratelimit'] = limits
    _apply_ntp_configuration(value)
    run('systemctl', 'start', 'chrony')
    wait(lambda: selected() and int(ctl('activity').split(',')[-1]) >= MIN_ONLINE_SOURCES)
    sys.stdout.write(
        f'A-only names unresolved under ipv6 restriction {ctl("activity")!s} {ctl("sources")!s}\n'
    )
    sys.stdout.flush()
    run('systemctl', 'stop', 'chrony')
    run('systemctl', 'reset-failed', 'chrony')


def _set_stale_clock(resolver: Popen) -> float:
    reference = time.time() - time.monotonic()
    resolver.terminate()
    resolver.wait(timeout=5)
    time.clock_settime(time.CLOCK_REALTIME, time.time() - 86400 * 30)
    # hwclock is optional on the native-tools disk. Write the emulated RTC directly.
    stale = time.gmtime()
    rtc_value = struct.pack(
        '9i',
        stale.tm_sec,
        stale.tm_min,
        stale.tm_hour,
        stale.tm_mday,
        stale.tm_mon - 1,
        stale.tm_year - 1900,
        0,
        0,
        0,
    )
    with Path('/dev/rtc0').open('rb', buffering=0) as rtc:
        fcntl.ioctl(rtc, 0x4024700A, rtc_value)  # RTC_SET_TIME on the x86-64 test image
    check_fixture(
        Path('/sys/class/rtc/rtc0/date').read_text().strip() == time.strftime('%Y-%m-%d', stale)
    )
    return reference


def _check_tracking_holdover(local6: str, remote: str) -> None:
    wait(_retained)
    details = ctl('ntpdata', remote).split(',')
    if not (details[0] == remote and details[2:4] == ['123', local6]):
        raise AssertionError(details)
    # Accelerate only the selected isolated test peer. Keep normal poll limits in all rendered
    # files.
    ctl('minpoll', remote, '0')
    ctl('maxpoll', remote, '0')
    ctl('burst', '4/4', remote)
    wait(tracking_is_stable, 50)
    (WORK / 'withdraw').touch()
    time.sleep(0.5)
    old = ctl('tracking').split(',')
    time.sleep(3)
    held = ctl('tracking').split(',')
    check_fixture(held[3] == old[3])
    wait(lambda: all(int(line.split(',')[5]) == 0 for line in ctl('sources').splitlines()), 45)
    (WORK / 'withdraw').unlink()
    wait(lambda: selected() and ctl('tracking').split(',')[3] != held[3], 40)
    sys.stdout.write(f'withdrawn and restored tracking {old!s} {held!s} {ctl("tracking")!s}\n')
    sys.stdout.flush()


def _check_client_access(local: str, value: dict) -> None:
    baseline = int(ctl('serverstats').split(',')[1])
    responses = len(client(local, count=32))
    drops = int(ctl('serverstats').split(',')[1]) - baseline
    sys.stdout.write(
        f'rate limit, replies to 32 requests {responses!s} dropped counter delta {drops!s}\n'
    )
    sys.stdout.flush()
    check_fixture(0 < responses < PROBE_REQUEST_COUNT and drops > 0)
    check_fixture(client(local, '192.168.10.21') == [4])
    client_state = WORK / 'client'
    client_state.mkdir()
    shutil.chown(client_state, '_chrony', '_chrony')
    check = run(
        'ip',
        'netns',
        'exec',
        'lan',
        'chronyd',
        '-Q',
        '-t',
        '10',
        'server ' + local + ' iburst maxsamples 1',
        'bindacqaddress 192.168.10.21',
        'pidfile ' + str(client_state / 'client.pid'),
    )
    check_fixture('System clock wrong by' in check.stderr)
    value['networks']['home']['ntp_intercept'] = True
    write('/etc/nftables.conf', config.render(value)['etc/nftables.conf'])
    run('nft', '-f', '/etc/nftables.conf')
    check_fixture(client(WAN4, '192.168.10.21') == [4])
    check_fixture(client(WAN6, 'fd42:1000:1000:10::20') == [4])


def _check_service_restart(platform: Path, library_dir: Path, value: dict) -> None:
    pid = state('MainPID')
    for name in ('libc.so.6', 'libseccomp.so.2', 'ld-linux-x86-64.so.2'):
        pinned = platform / library_dir.relative_to('/') / name
        runtime = Path('/proc', pid, 'root') / library_dir.relative_to('/') / name
        if not pinned.samefile(runtime):
            raise AssertionError(name)
    check_fixture(
        '-F 1' in state('ExecStart') and 'Seccomp:\t2' in Path('/proc', pid, 'status').read_text()
    )
    run('systemctl', 'reset-failed', 'chrony')
    check_fixture(
        'Loaded seccomp filter (level 1)'
        in run('journalctl', '-b', '-u', 'chrony', '-o', 'cat').stdout
    )
    run('systemctl', 'kill', '--signal=SIGKILL', '--kill-whom=main', 'chrony')
    wait(lambda: state('MainPID') not in ('0', pid) and state('ActiveState') == 'active')
    wait(lambda: selected() and client(WAN4, '192.168.10.21') == [4])
    run('systemctl', 'stop', 'chrony')
    time.sleep(3)
    check_fixture(state('ActiveState') == 'inactive' and state('MainPID') == '0')
    check_fixture(not client(WAN4, '192.168.10.21'))
    run('systemctl', 'reset-failed', 'chrony')

    def start_count() -> int:
        return run('journalctl', '-b', '-u', 'chrony', '-o', 'cat').stdout.count('chronyd version ')

    before = start_count()
    write('/etc/chrony/chrony.conf', 'invalid_fixture_config\n')
    run('systemctl', 'start', 'chrony', check=False)
    wait(lambda: state('ActiveState') == 'failed' and start_count() == before + 3)
    _apply_ntp_configuration(value)
    refused = run('systemctl', 'start', 'chrony', check=False)
    check_fixture(refused.returncode and start_count() == before + 3 and state('MainPID') == '0')
    sys.stdout.write('Three configuration failures, next valid start refused inside the limit\n')
    sys.stdout.flush()
    run('systemctl', 'reset-failed', 'chrony')
    run('systemctl', 'start', 'chrony')
    wait(lambda: selected() and client(WAN4, '192.168.10.21') == [4])
    sys.stdout.write('Deliberate stop, reset after bounded retries and client reply passed\n')
    sys.stdout.flush()


def _check_numeric_clock_recovery(value: dict, ntp: dict, reference: float) -> None:
    ntp['upstreams'].append({'type': 'server', 'address': WAN4})
    ntp['require_numeric_source'] = True
    _apply_ntp_configuration(value)
    first = time.monotonic()
    run('systemctl', 'restart', 'chrony')
    wait(
        lambda: (
            selected() == [WAN4]
            and abs(time.time() - reference - time.monotonic()) < MAX_CLOCK_STEP_SECONDS
        )
    )
    sys.stdout.write(
        f'numeric recovery seconds {round(time.monotonic() - first, 2)!s} '
        f'tracking {ctl("tracking")!s}\n'
    )
    sys.stdout.flush()


def qualify() -> None:
    """Check synchronization and client access against the generated Chrony configuration."""
    platform = _prepare_clock_network()
    value = config.load(ROOT / 'examples/minimal.yaml')
    value['networks']['home']['ntp'] = True
    ntp = value['services']['ntp']
    ntp['enabled'] = True
    ntp['upstreams'] = [
        SOURCE,
        {'type': 'server', 'address': 'v4.clock.test', 'family': 'ipv6'},
        {'type': 'server', 'address': 'synth.clock.test', 'family': 'ipv6'},
    ]
    ntp['ratelimit'] = {'interval': 3, 'burst': 8, 'leak': 2}
    value['services']['dns']['upstreams'] = [WAN4]
    files = config.render(value)
    plane = json.loads(files['usr/share/lanrith/service-plane.json'])
    local, local6 = plane['endpoints']['ntp'][:2]
    library_dir = _install_clock_services(platform, files, plane)

    def launch(namespace: str, *cmd: str | Path) -> Popen:
        return subprocess.Popen(
            ['/usr/bin/ip', 'netns', 'exec', namespace, *cmd], stdout=subprocess.DEVNULL
        )

    resolver = _check_dns_acquisition(launch)
    _check_source_limits(value, ntp)
    reference = _set_stale_clock(resolver)
    resolver = launch('lanrith-services', 'unbound', '-d', '-p', '-c', str(WORK / 'resolver'))
    wait(lambda: 'status: SERVFAIL' in _dig('v6'))
    run('systemctl', 'start', 'chrony')
    time.sleep(2)
    check_fixture(not selected() and ctl('tracking').endswith('Not synchronised'))
    check_fixture(not int(ctl('activity').split(',')[-1]) < 1)
    sys.stdout.write('stale clock, signed DNS refused, named sources unselected\n')
    sys.stdout.flush()
    _check_numeric_clock_recovery(value, ntp, reference)
    check_fixture(client(local) == [4] and client(local6, 'fd42:1000:1000:10::20') == [4])
    check_fixture(client(WAN4) == [3])
    # Ordinary policy denies the LAN's ULA egress to the WAN.
    check_fixture(not client(WAN6, 'fd42:1000:1000:10::20'))
    # Restore named acquisition and exercise a synthesized unreachable target alongside native v6.
    resolver.terminate()
    resolver.wait(timeout=5)
    write(
        WORK / 'resolver',
        (WORK / 'resolver')
        .read_text()
        .replace(
            'module-config: "validator iterator"', 'module-config: "dns64 validator iterator"'
        ),
    )
    resolver = launch('lanrith-services', 'unbound', '-d', '-p', '-c', str(WORK / 'resolver'))
    wait(lambda: WAN6 in _dig('v6'))
    ntp['upstreams'] = [SOURCE, {'type': 'server', 'address': 'synth.clock.test', 'family': 'ipv6'}]
    ntp['require_numeric_source'] = False
    _apply_ntp_configuration(value)
    run('systemctl', 'reset-failed', 'chrony')
    run('systemctl', 'restart', 'chrony')
    remote = wait(lambda: next((s for s in selected() if s in (WAN6, '2001:db8:1::21')), None))
    wait(lambda: '64:ff9b::c000:263' in ctl('sources'))
    sys.stdout.write(f'named acquisition {ctl("sources")!s} {ctl("ntpdata", remote)!s}\n')
    sys.stdout.flush()

    _check_tracking_holdover(local6, remote)
    _check_client_access(local, value)
    _check_service_restart(platform, library_dir, value)


if __name__ == '__main__':
    if sys.argv[1:] == ['peer']:
        peer()
    elif sys.argv[1:2] == ['query']:
        query(sys.argv[2], sys.argv[3], int(sys.argv[4]))
    else:
        try:
            qualify()
        except Exception:
            if Path('/proc/1/comm').read_text().strip() == 'systemd' and WORK.is_dir():
                sys.stdout.write(
                    str(run('journalctl', '-b', '-u', 'chrony', '-n', '35', '-o', 'cat').stdout)
                    + '\n'
                )
                sys.stdout.flush()
                for report in ('activity', 'sources', 'tracking'):
                    sys.stdout.write(f'{report!s} {run(*CONTROL, report, check=False).stdout!s}\n')
                    sys.stdout.flush()
            raise
