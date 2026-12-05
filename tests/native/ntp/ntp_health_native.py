#!/usr/bin/env python3
"""Check real Chrony IPC and health identities in disposable offline namespaces."""

import argparse
import json
import os
import pwd
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
sys.path.insert(1, str(ROOT / 'tests'))
from lanrith.compiler.metrics.metrics import ntp_observer
from tests.support.checks import check_fixture

CONTROL = Path('/run/chrony/chronyd.sock')
UNIT = 'lanrith-chrony-exporter.service'
PUBLIC_EXECUTABLE_MODE = 0o755


def run(*args: str | bytes | Path, expected: int = 0) -> bytes:
    """Run a Chrony health fixture command and verify the expected exit code."""
    result = subprocess.run(args, check=False, capture_output=True, timeout=15)
    if result.returncode != expected:
        raise AssertionError(
            (
                args[0],
                result.returncode,
                result.stdout[-2048:],
                result.stderr[-2048:],
            )
        )
    return result.stdout


def role(user: str, groups: tuple = (), *, net_admin: bool = False) -> list:
    """Build the unprivileged command prefix for the chosen NTP test account and groups."""
    account = pwd.getpwnam(user)
    return [
        'setpriv',
        '--reuid=' + str(account.pw_uid),
        '--regid=' + str(account.pw_gid),
        *(['--groups=' + ','.join(str(g) for g in groups)] if groups else ['--clear-groups']),
        '--bounding-set=-all' + (',+net_admin' if net_admin else ''),
        '--inh-caps=-all',
        '--ambient-caps=-all',
        '--no-new-privs',
    ]


def _prepare_health_namespace(
    output: Path | None, *, systemd: bool
) -> tuple[pwd.struct_passwd, list]:
    check_fixture(os.geteuid() == 0 and not Path('/usr/share/lanrith/installed.json').exists())
    check_fixture({row['ifname'] for row in json.loads(run('ip', '-j', 'link'))} == {'lo'})
    if systemd:
        check_fixture(Path('/proc/1/comm').read_text().strip() == 'systemd')
        # Finish the unrelated package unit's runtime-directory cleanup before
        # starting our clock-disabled fixture daemon with that private path.
        run('systemctl', 'stop', 'chrony.service')
    check_fixture(output is None or not output.exists())
    if not systemd:
        # A hosted runner can have its own packaged Chrony socket. Hide that
        # runtime before checking our empty fixture; never stop its service or
        # alter its socket, directory permissions or clock.
        run('mount', '-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', '/run')
    elif Path('/proc/1/comm').read_text().strip() != 'systemd':
        raise AssertionError
    check_fixture(not (CONTROL.exists()))
    account = pwd.getpwnam('_chrony')
    run('ip', 'netns', 'add', 'lanrith-services')
    namespace = ['nsenter', '--net=/run/netns/lanrith-services', '--']
    run(*namespace, 'ip', 'link', 'set', 'lo', 'up')
    CONTROL.parent.mkdir(mode=0o700, exist_ok=True)
    CONTROL.parent.chmod(0o700)
    os.chown(CONTROL.parent, account.pw_uid, account.pw_gid)
    return account, namespace


def _check_daemon_identity(account: pwd.struct_passwd, daemon: subprocess.Popen) -> None:
    deadline = time.monotonic() + 5
    while not CONTROL.exists():
        check_fixture(daemon.poll() is None and time.monotonic() < deadline)
        time.sleep(0.02)
    status = dict(
        line.split(':', 1)
        for line in Path('/proc/' + str(daemon.pid) + '/status').read_text().splitlines()
    )
    check_fixture(int(status['CapEff'], 16) == int(status['CapBnd'], 16) == 0)
    check_fixture(status['NoNewPrivs'].strip() == '1')
    check_fixture(int(status['Uid'].split()[1]) == account.pw_uid)


def _write_health_fixture_policy(temporary: str) -> Path:
    root = Path(temporary)
    root.chmod(0o755)
    policy = root / 'chrony.conf'
    policy.write_text(
        'pidfile /run/chrony/chronyd.pid\ndriftfile /run/chrony/chrony.drift\n'
        'bindcmdaddress /run/chrony/chronyd.sock\nport 0\ncmdport 0\nlocal stratum 10\n'
    )
    policy.chmod(0o644)
    return policy


UNSYNCHRONISED_STRATUM = 16


def scrape() -> dict:
    """Read one native tracking scrape from the fixture service namespace."""
    raw = run(
        'ip',
        'netns',
        'exec',
        'lanrith-services',
        sys.executable,
        '-c',
        'import http.client; '
        'c=http.client.HTTPConnection("127.0.0.1",9123,timeout=3); '
        'c.request("GET","/metrics"); print(c.getresponse().read(2**20).decode())',
    ).decode()
    scalar = {
        name: float(value)
        for name, value in re.findall(r'^(chrony_\w+) ([^\s]+)$', raw, re.MULTILINE)
    }
    snapshot = {
        'query_success': scalar['chrony_up'] == 1,
        'synchronised': False,
        'reference_timestamp_seconds': None,
        'clock_error_bound_seconds': None,
        'observed_timestamp_seconds': time.time(),
    }
    if snapshot['query_success']:
        ref = re.search(r'^chrony_tracking_info\{[^}]*tracking_refid="([^"]+)"', raw, re.MULTILINE)
        snapshot['synchronised'] = (
            ref is not None
            and ref[1] not in ('00000000', '7F7F0101')
            and 1 <= scalar['chrony_tracking_stratum'] < UNSYNCHRONISED_STRATUM
            and re.search(
                r'^chrony_tracking_leap_status\{leap_status="'
                r'(?:normal|insert second|delete second)"\} 1$',
                raw,
                re.MULTILINE,
            )
            is not None
        )
        if snapshot['synchronised']:
            snapshot['reference_timestamp_seconds'] = scalar[
                'chrony_tracking_reference_timestamp_seconds'
            ]
            snapshot['clock_error_bound_seconds'] = (
                abs(scalar['chrony_tracking_system_time_seconds'])
                + scalar['chrony_tracking_root_dispersion_seconds']
                + scalar['chrony_tracking_root_delay_seconds'] / 2
            )
    else:
        check_fixture(not any(name.startswith('chrony_tracking_') for name in scalar))
    return snapshot


def qualify(output: Path | None, *, systemd: bool = False) -> None:
    """Run the image exporter against a disposable, clock-disabled Chrony instance."""
    account, namespace = _prepare_health_namespace(output, systemd=systemd)
    unit = ntp_observer()['usr/lib/systemd/system/' + UNIT]
    command = shlex.split(
        next(line[10:] for line in unit.splitlines() if line.startswith('ExecStart='))
    )
    exporter = None
    try:
        if systemd:
            Path('/run/systemd/system/lanrith-services.service').write_text(
                '[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
                'ExecStart=/usr/bin/test -e /run/netns/lanrith-services\n'
            )
            Path('/run/systemd/system', UNIT).write_text(unit)
            run('systemctl', 'daemon-reload')
            run('systemctl', 'start', 'lanrith-services.service')
            run('systemctl', '--job-mode=ignore-dependencies', 'start', UNIT)
        else:
            exporter = subprocess.Popen([*namespace, *role('_chrony'), *command])
        for _ in range(50):
            try:
                check_fixture(not scrape()['query_success'])
                break
            except AssertionError:
                time.sleep(0.1)
        else:
            msg = 'Exporter did not expose the unavailable daemon.'
            raise AssertionError(msg)
        with tempfile.TemporaryDirectory(prefix='lanrith-ntp.', dir='/etc/chrony') as tmp:
            policy = _write_health_fixture_policy(tmp)
            with subprocess.Popen(
                [
                    *namespace,
                    *role('_chrony'),
                    '/usr/sbin/chronyd',
                    '-n',
                    '-x',
                    '-U',
                    '-u',
                    '_chrony',
                    '-f',
                    str(policy),
                ]
            ) as daemon:
                try:
                    _check_daemon_identity(account, daemon)
                    check_fixture(scrape()['query_success'])
                finally:
                    daemon.terminate()
            check_fixture(not scrape()['query_success'])
    finally:
        if exporter is not None:
            exporter.terminate()
            exporter.wait(timeout=5)
        if systemd:
            run('systemctl', 'stop', UNIT)
    if output:
        output.write_text(
            json.dumps(
                {
                    'schema': 1,
                    'test': 'offline-chrony-exporter',
                    'result': 'pass',
                    'full_generated_observer_sandbox': systemd,
                }
            )
            + '\n'
        )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--isolated', action='store_true')
    parser.add_argument('--systemd', action='store_true')
    parser.add_argument('--result', type=Path)
    args = parser.parse_args()
    if args.isolated or args.systemd:
        qualify(args.result, systemd=args.systemd)
    else:
        sys.stdout.buffer.write(
            run(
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
            )
        )
