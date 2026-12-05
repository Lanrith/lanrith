#!/usr/bin/env python3
"""Exercise the WAN sensor, selective observer and rotation in a disposable offline guest."""

from __future__ import annotations

import argparse
import gzip
import json
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build.runtime_files import install_commands, install_modules
from lanrith.compiler import render as config
from lanrith.compiler.ids import ids
from lanrith.runtime.observations import ids_observer
from tests.native.ids.ids_native import SYN
from tests.support.checks import check_fixture
from tests.support.network.intent import minimal

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


_Result = TypeVar('_Result')


FIXTURE_ALERT_SID = 1_000_001
SERVICE_DIRECTORY_MODE = 0o750
FIRST_PROBE_PORT = 42_001
SECOND_PROBE_PORT = 42_002
SECOND_FIXTURE_SID = 1_000_002
EXPECTED_JOURNAL_ALERTS = 6
LAST_PROBE_PORT = 42_007


PROJECT = Path(__file__).resolve().parents[3]
EVE = Path('/var/log/suricata/eve.json')


def run(*cmd: str | bytes | Path, **kwargs: Unpack[RunOptions]) -> subprocess.CompletedProcess:
    """Run a systemd IDS fixture command and retain its exit status."""
    return subprocess.run(cmd, check=True, text=True, **kwargs)


def until(fn: Callable[[], _Result | None], seconds: int = 45) -> _Result:
    """Wait for the IDS observation, tolerating a file that has not yet been created."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if result := fn():
                return result
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        time.sleep(0.2)
    raise AssertionError('Timed out waiting for ' + fn.__name__)


def send(seq: int) -> None:
    """Send the numbered fixture packet through the IDS test peer."""
    mac = Path('/sys/class/net/wan/address').read_text().strip()
    peer = subprocess.check_output(
        ['/usr/bin/ip', 'netns', 'exec', 'peer', 'cat', '/sys/class/net/eth0/address'], text=True
    ).strip()
    run(
        'ip',
        'netns',
        'exec',
        'peer',
        'python3',
        '-c',
        SYN,
        '192.0.2.2',
        '192.0.2.1',
        mac,
        peer,
        str(42000 + seq),
    )


def events(path: Path) -> list | None:
    """Decode events from the active or compressed IDS log."""
    opener = gzip.open if path.suffix == '.gz' else open
    with opener(path, 'rt') as stream:
        return [json.loads(line) for line in stream if line.strip()]


def _engine_ready() -> bool:
    invocation = subprocess.check_output(
        ['/usr/bin/systemctl', 'show', '--value', '-p', 'InvocationID', 'lanrith-ids.service'],
        text=True,
    ).strip()
    stdout = subprocess.check_output(
        [
            '/usr/bin/journalctl',
            '--no-pager',
            '-o',
            'cat',
            '_SYSTEMD_INVOCATION_ID=' + invocation,
        ],
        text=True,
    )
    return 'engine started' in stdout.lower()


def _journal() -> list | None:
    raw = subprocess.check_output(
        [
            '/usr/bin/journalctl',
            '--no-pager',
            '-o',
            'cat',
            '_SYSTEMD_UNIT=lanrith-ids-observer.service',
        ],
        text=True,
    )
    rows = [json.loads(line) for line in raw.splitlines() if line.startswith('{')]
    if not any(row['sid'] == SECOND_FIXTURE_SID for row in rows):
        return None
    check_fixture(
        len([row for row in rows if row['sid'] == FIXTURE_ALERT_SID]) == EXPECTED_JOURNAL_ALERTS
    )
    check_fixture(len([row for row in rows if row['sid'] == SECOND_FIXTURE_SID]) == 1)
    check_fixture(
        all(
            set(row) == {'sid', 'interface', 'event_time'} and row['interface'] == 'wan'
            for row in rows
        )
    )
    check_fixture('WITHHELD_FIELD' not in raw)
    return rows


def _check_rule_ownership(user: pwd.struct_passwd, rule: Path) -> None:
    info = EVE.parent.stat()
    check_fixture(
        info.st_uid == user.pw_uid
        and info.st_gid == user.pw_gid
        and info.st_mode & 0o777 == SERVICE_DIRECTORY_MODE
    )
    check_fixture(EVE.stat().st_uid == user.pw_uid and EVE.stat().st_mode & 0o007 == 0)
    check_fixture(
        subprocess.run(
            ['/usr/sbin/runuser', '-u', 'nobody', '--', 'test', '-r', str(EVE)], check=False
        ).returncode
        == 1
    )
    check_fixture(
        subprocess.run(
            ['/usr/sbin/runuser', '-u', user.pw_name, '--', 'test', '-w', str(rule)],
            check=False,
        ).returncode
        == 1
    )


def _install_sensor() -> None:
    value = minimal()
    value['uplink']['ipv4'] = {'address': '192.0.2.1/24', 'gateway': '192.0.2.2'}
    value['observability'] = {
        'ids': {'enabled': True, 'forward_alerts': True},
        'metrics': {'enabled': True, 'clients': ['home']},
        'logs': {
            'enabled': True,
            'endpoint': 'https://192.168.10.4/otlp',
            'tls_server_name': 'logs.test',
        },
    }
    for name, contents in ids.render(config.normalize(value)).items():
        path = Path('/') / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if name == 'etc/suricata/lanrith.yaml':
            check_fixture('interval: 30' in contents)
            path.write_text(contents.replace('interval: 30', 'interval: 2'))
        else:
            path.write_text(contents)
    library = Path('/usr/lib/lanrith/lanrith')
    observer_module = 'runtime/observations/ids_observer.py'
    install_modules(
        library,
        ('contracts/release/release.py', 'runtime/observations/ids_health.py', observer_module),
    )
    install_commands(library, (observer_module,))


def _check_log_rotation(user: pwd.struct_passwd, rule: Path) -> None:
    def fresh() -> dict | None:
        state = ids_observer.read_observation()
        return state if state['totals']['capture_packets'] else None

    until(_engine_ready)
    until(EVE.exists)
    send(1)
    until(lambda: any(r.get('src_port') == FIRST_PROBE_PORT for r in events(EVE)))
    _check_rule_ownership(user, rule)
    run('systemd-tmpfiles', '--create', '--prefix=/var/log/suricata')
    _check_rule_ownership(user, rule)
    sample = until(fresh, 90)
    sys.stdout.write(f'Native capture totals {sample["totals"]!s}\n')
    sys.stdout.flush()
    first = EVE.stat().st_ino
    # Exercise the generated size-check service with a reduced fixture threshold.
    rotate = Path('/etc/lanrith/ids.logrotate')
    rotate.write_text(rotate.read_text().replace('size 16M', 'size 1'))
    run('systemctl', 'start', 'lanrith-ids-rotate.service')
    check_fixture(EVE.stat().st_ino != first and EVE.with_name('eve.json.1').stat().st_ino == first)
    _check_rule_ownership(user, rule)
    send(2)
    until(lambda: any(r.get('src_port') == SECOND_PROBE_PORT for r in events(EVE)))
    archived = events(EVE.with_name('eve.json.1'))
    check_fixture([r['src_port'] for r in archived if r['event_type'] == 'alert'] == [42001])
    check_fixture([r['src_port'] for r in events(EVE) if r['event_type'] == 'alert'] == [42002])
    state = until(lambda: s if (s := fresh()) and s['delta'] is not None else None, 90)
    sys.stdout.write(f'Native interval after rotation {state["delta"]!s}\n')
    sys.stdout.flush()
    # Fill four archive generations and verify delayed compression and pruning.
    for seq in range(3, 7):
        run('systemctl', 'start', 'lanrith-ids-rotate.service')
        send(seq)
        until(lambda port=42000 + seq: any(row.get('src_port') == port for row in events(EVE)))
    check_fixture(
        sorted(path.name for path in EVE.parent.glob('eve.json.*'))
        == ['eve.json.1', 'eve.json.2.gz', 'eve.json.3.gz', 'eve.json.4.gz']
    )
    for seq in range(2, 6):
        age = 6 - seq
        archive = EVE.with_name('eve.json.' + str(age) + ('.gz' if age > 1 else ''))
        check_fixture(
            [row['src_port'] for row in events(archive) if row['event_type'] == 'alert']
            == [42000 + seq]
        )


def _check_alert_projection(user: pwd.struct_passwd, rule: Path) -> None:
    # The EVE datagram sender must be the sensor uid; unexpected fields cannot reach the journal.
    injection = """import json, socket, sys, time

s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.sendto(
    json.dumps(
        {
            'event_type': 'alert',
            'timestamp': '2026-01-01T10:00:00+00:00',
            'in_iface': 'wan',
            'alert': {'signature_id': 1000002},
            'extra': 'WITHHELD_FIELD',
        }
    ).encode(),
    sys.argv[1],
)
"""
    run('python3', '-c', injection, '/run/lanrith-ids-observer.sock')
    run(
        'runuser',
        '-u',
        user.pw_name,
        '--',
        'python3',
        '-c',
        injection,
        '/run/lanrith-ids-observer.sock',
    )
    run('systemctl', 'restart', 'lanrith-ids.service')
    until(_engine_ready)
    _check_rule_ownership(user, rule)

    sys.stdout.write(f'Projected journal events {until(_journal)!s}\n')
    sys.stdout.flush()
    run('systemctl', 'stop', 'lanrith-ids-observer.socket', 'lanrith-ids-observer.service')
    run('systemctl', 'is-active', '--quiet', 'lanrith-ids.service')
    send(7)
    until(lambda: any(r.get('src_port') == LAST_PROBE_PORT for r in events(EVE)))


def main() -> None:
    """Start the sensor and observer units and check their output across log rotation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--isolated', action='store_true', required=True)
    parser.parse_args()
    check_fixture(os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture({p.name for p in Path('/sys/class/net').iterdir()} == {'lo'})
    check_fixture(
        '8.0.8 RELEASE' in subprocess.check_output(['/usr/bin/suricata', '-V'], text=True)
    )
    _install_sensor()

    rule = Path('/usr/share/lanrith/suricata.rules')
    rule.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PROJECT / 'mkosi/base/mkosi.extra/usr/share/lanrith/suricata.rules', rule)
    run('systemd-sysusers')
    user = pwd.getpwnam('lanrith-ids')
    run('ip', 'netns', 'add', 'peer')
    run('ip', 'link', 'add', 'wan', 'type', 'veth', 'peer', 'name', 'eth0', 'netns', 'peer')
    run('ip', 'address', 'add', '192.0.2.1/24', 'dev', 'wan')
    run('ip', 'link', 'set', 'wan', 'up')
    run('ip', '-n', 'peer', 'link', 'set', 'eth0', 'up')
    run('ip', '-n', 'peer', 'address', 'add', '192.0.2.2/24', 'dev', 'eth0')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', 'lanrith-ids.service')

    _check_log_rotation(user, rule)

    _check_alert_projection(user, rule)
    # A stopped sensor must leave a failed reopen visible to the maintenance caller.
    run('systemctl', 'stop', 'lanrith-ids.service')
    with tempfile.TemporaryDirectory(prefix='ids-logrotate-') as directory:
        result = subprocess.run(
            [
                '/usr/sbin/logrotate',
                '--force',
                '--state',
                Path(directory) / 'logrotate.state',
                '/etc/lanrith/ids.logrotate',
            ],
            check=False,
        )
    check_fixture(result.returncode != 0)
    sys.stdout.write(
        'Sensor ownership, consecutive rotation records, remote projection, and failed '
        'reopen verified.\n'
    )


if __name__ == '__main__':
    main()
