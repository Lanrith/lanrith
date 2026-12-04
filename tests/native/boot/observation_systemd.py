#!/usr/bin/python3
"""Run the observation units in an offline, disposable PID 1 guest."""

import json
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.contracts.release.release import canonical
from lanrith.runtime.update import image_operation
from lanrith.runtime.update import operations as runtime
from tests.native.boot.observation_cli import REQUIRED, WORK, fixture_cli, until
from tests.support.checks import check_fixture
from tests.support.logs.declarations import declaration as logs_declaration

EXPECTED_BOOT_FIELDS = 8


UNITS = Path('/etc/systemd/system')
HEALTH = 'lanrith-health.service'
OBSERVER = 'lanrith-observation.service'
HEARTBEAT = 'lanrith-telemetry-heartbeat.service'
TARGET = 'boot-complete.target'
BOOT = Path('/run/lanrith/boot.json')
RESULT = BOOT.with_name('health.json')
UNIT = '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n'


def run(*args: str | bytes | Path, ok: bool = True) -> subprocess.CompletedProcess:
    """Run a guest observation command and optionally require success."""
    process = subprocess.run(args, check=False, capture_output=True, text=True, timeout=35)
    if ok and process.returncode:
        raise AssertionError((args, process.returncode, process.stdout, process.stderr))
    return process


def _emitted() -> float | None:
    lines = run('journalctl', '-b', '-u', HEARTBEAT, '-o', 'json', '--no-pager').stdout.splitlines()
    for line in lines:
        row = json.loads(line)
        if '"event":"lanrith-heartbeat"' in row.get('MESSAGE', ''):
            return int(row['__MONOTONIC_TIMESTAMP']) / 10**6

    return None


def _install_fixture_units() -> tuple[str, list[str]]:
    WORK.mkdir()
    base = WORK / 'base.tar'
    base.write_bytes(b'synthetic base')
    minimal = config.load(ROOT / 'examples/minimal.yaml')
    build.assembly(config.normalize(minimal), base, WORK / 'assembly', version='0.1.32', sequence=1)
    overlay = WORK / 'assembly/mkosi.extra'
    check_fixture(not (overlay / 'usr/lib/systemd/system' / HEARTBEAT).exists())
    feature = config.render(logs_declaration())
    accounts = WORK / 'accounts.conf'
    accounts.write_text('u alloy - "Synthetic heartbeat account" /\n')
    run('systemd-sysusers', str(accounts))
    timer = HEARTBEAT.replace('.service', '.timer')
    for name in (HEARTBEAT, timer):
        (UNITS / name).write_text(feature['usr/lib/systemd/system/' + name])
    shutil.copytree(overlay / 'usr/share/lanrith', '/usr/share/lanrith', dirs_exist_ok=True)
    shutil.copytree(overlay / 'usr/lib/lanrith', '/usr/lib/lanrith', dirs_exist_ok=True)
    shutil.copy2(overlay / 'usr/bin/lanrith-runtime', '/usr/bin/lanrith-runtime')
    shutil.copy2(ROOT / 'mkosi/base/mkosi.extra/usr/bin/lanrith-status', '/usr/bin/lanrith-status')
    Path('/usr/bin/lanrith-status').chmod(0o755)
    require_dir = UNITS / (TARGET + '.requires')
    require_dir.mkdir(exist_ok=True)
    (require_dir / HEALTH).symlink_to('../' + HEALTH)
    for name in (HEALTH, OBSERVER):
        (UNITS / name).write_text((overlay / 'usr/lib/systemd/system' / name).read_text())
    required = next(
        line.split('=', 1)[1].split()
        for line in (UNITS / HEALTH).read_text().splitlines()
        if line.startswith('Requires=')
    )
    for unit in {*required, *REQUIRED, 'alloy.service'}:
        (UNITS / unit).write_text(UNIT)
    cli = ['/usr/bin/python3', str(Path(__file__).with_name('observation_cli.py').resolve())]
    dropin = UNITS / (HEALTH + '.d')
    dropin.mkdir()
    (dropin / 'fixture.conf').write_text(
        '[Service]\nExecStart=\nExecStart=' + ' '.join([*cli, 'health']) + '\n'
    )
    (UNITS / TARGET).write_text(
        '[Unit]\nDescription=Offline boot-complete target\nDefaultDependencies=no\n'
    )
    run(
        'systemd-tmpfiles',
        '--create',
        str(overlay / 'usr/lib/tmpfiles.d/80-lanrith-update.conf'),
        '--prefix=/run/lanrith',
        '--prefix=/run/lanrith-image-locks',
    )
    return timer, cli


def _stage_installed_state() -> tuple[dict, Path]:
    installed = runtime.installed()
    state = Path(installed['state_directory'])
    state.mkdir(exist_ok=True, mode=0o700)
    state.chmod(0o700)
    entry = WORK / 'esp/EFI/Linux' / installed['uki_name']
    entry.parent.mkdir(parents=True)
    entry.touch()
    # bootctl reads/writes a synthetic EFI variable only. All systemctl calls,
    # target ordering, timeouts, health receipts and promotion writes are real.
    Path('/usr/bin/bootctl').unlink(missing_ok=True)
    Path('/usr/bin/bootctl').write_text(
        '#!/usr/bin/python3\nfrom pathlib import Path\nimport sys\n'
        'root=Path('
        + repr(str(WORK))
        + ')\nargs=sys.argv[1:]\n'
        + "if args==['--print-esp-path']: print(root/'esp')\n"
        + "elif args==['--print-stub-path']: print("
        + repr(str(entry))
        + ')\n'
        + "elif args==['set-default',"
        + repr(entry.name)
        + "] and not (root/'refuse').exists():\n"
        + "    (root/'default').write_bytes(bytes(4)+(args[1]+chr(0)).encode('utf-16-le'))\n"
        + 'else: sys.exit(1)\n'
    )
    Path('/usr/bin/bootctl').chmod(0o755)
    return installed, state


def _check_health_interruption(cli: list[str], status: Callable[[], dict], legacy: bytes) -> None:
    env = {**os.environ, 'FIXTURE_HOLD': 'old'}
    with subprocess.Popen([*cli, 'health'], env=env, stdout=subprocess.DEVNULL) as older:
        until((WORK / 'entered-old').exists)
        check_fixture(status()['health']['state'] == 'checking')
        run('systemctl', 'stop', REQUIRED[0])
        check_fixture(run(*cli, 'accept', '1', ok=False).returncode)
        check_fixture(status()['health']['result'] == 'failed')
        latest = RESULT.read_bytes()
        (WORK / 'release-old').touch()
        check_fixture(older.wait(timeout=10) == 0 and RESULT.read_bytes() == latest)
    check_fixture(BOOT.read_bytes() == legacy and status()['boot']['accepted'])
    run('systemctl', 'start', REQUIRED[0])
    (WORK / 'delay').touch()
    run('systemctl', 'start', '--no-block', HEALTH)
    until((WORK / 'entered-service').exists)
    check_fixture(status()['health']['state'] == 'checking')
    run('systemctl', 'kill', '--kill-whom=main', '-s', 'SIGKILL', HEALTH)
    until(lambda: status()['health']['state'] == 'interrupted')
    check_fixture(status()['health']['result'] == 'unavailable' and BOOT.read_bytes() == legacy)
    (WORK / 'delay').unlink()
    run('systemctl', 'start', HEALTH)
    check_fixture(status()['health']['result'] == 'passed')


def _check_invalid_observations(status: Callable[[], dict]) -> None:
    baseline = json.loads(RESULT.read_bytes())
    for mutation, expected in (
        ({'boot_id': '00000000-0000-0000-0000-000000000000'}, 'invalid'),
        ({'configuration_sha256': '0' * 64}, 'invalid'),
        ({'started_monotonic_ns': time.monotonic_ns() + 10**12}, 'invalid'),
        ({'started_monotonic_ns': 0, 'finished_monotonic_ns': 1}, 'stale'),
    ):
        RESULT.write_bytes(canonical({**baseline, **mutation}))
        health = status()['health']
        if not (health['state'] == expected and health['result'] == 'unavailable'):
            raise AssertionError(health)
    RESULT.write_bytes(canonical({**baseline, 'private-test-field': 'fixture-private-detail'}))
    public = status()
    check_fixture(
        public['health']['result'] == 'unavailable'
        and 'fixture-private-detail' not in json.dumps(public)
    )
    RESULT.unlink()


_UNPRIVILEGED = ('setpriv', '--reuid=nobody', '--regid=nogroup', '--clear-groups')


def _status() -> dict:
    return json.loads(run(*_UNPRIVILEGED, '/usr/bin/lanrith-status').stdout)


def _invocations() -> int:
    return len((WORK / 'invocations').read_text().splitlines())


def _elapsed(start: float) -> float:
    return round(time.monotonic() - start, 3)


def _check_observer_timeout(cli: list[str], legacy: bytes) -> tuple[float, float]:
    # Hold only the observer's process once, past its real startup deadline.
    od = UNITS / (OBSERVER + '.d')
    od.mkdir()
    (od / 'delay.conf').write_text(
        '[Service]\nExecStartPre=/bin/sh -c "if test -e '
        + str(WORK / 'slow')
        + '; then sleep 30; fi"\n'
    )
    run('systemctl', 'daemon-reload')
    (WORK / 'slow').touch()
    _check_invalid_observations(_status)
    with subprocess.Popen(
        [*cli, 'health'], env={**os.environ, 'FIXTURE_HOLD': 'late'}, stdout=subprocess.DEVNULL
    ) as late:
        until((WORK / 'entered-late').exists)
        slow = time.monotonic()
        check_fixture(run('systemctl', 'start', OBSERVER, ok=False).returncode)
        deadline = _elapsed(slow)
        check_fixture(
            run('systemctl', 'show', '-P', 'Result', OBSERVER).stdout.strip() == 'timeout'
        )
        latest = _status()['health']
        check_fixture(latest['state'] == 'checking' and latest['result'] == 'unavailable')
        (WORK / 'slow').unlink()
        (WORK / 'release-late').touch()
        check_fixture(late.wait(timeout=10) == 0)
    recovered_start = _invocations()
    until(
        lambda: (
            run('systemctl', 'show', '-P', 'Result', OBSERVER).stdout.strip() == 'success'
            and run('systemctl', 'show', '-P', 'SubState', OBSERVER).stdout.strip() == 'dead'
        )
    )
    recovered = _elapsed(slow)
    check_fixture(_status()['health']['result'] == 'passed' and BOOT.read_bytes() == legacy)
    check_fixture(_invocations() == recovered_start)
    return deadline, recovered


def qualify() -> None:
    """Exercise boot acceptance and pending observations through the installed systemd units."""
    check_fixture(os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture('rdinit=/fixture-init' in Path('/proc/cmdline').read_text().split())
    check_fixture({i['ifname'] for i in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'})
    check_fixture(not runtime.INSTALLED.exists())
    timer, cli = _install_fixture_units()
    installed, state = _stage_installed_state()
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', *REQUIRED)
    run('ip', 'link', 'set', 'lo', 'up')

    check_fixture(_status()['health']['state'] == 'missing' and _status()['boot'] is None)
    check_fixture(run('/usr/bin/lanrith-runtime', 'health', ok=False).returncode)
    check_fixture(_status()['health']['result'] == 'failed' and _status()['boot'] is None)
    run('systemctl', 'start', timer, TARGET)
    target_at = (
        int(run('systemctl', 'show', '-P', 'ActiveEnterTimestampMonotonic', TARGET).stdout) / 10**6
    )
    first_count = _invocations()
    run('systemctl', 'start', OBSERVER)
    published = _elapsed(target_at)
    pending = _status()
    check_fixture(not pending['boot']['accepted'] and pending['health']['result'] == 'passed')
    check_fixture(
        len(pending['boot']) == EXPECTED_BOOT_FIELDS and pending['boot_scope'] == 'historical'
    )
    if first_count != _invocations():
        raise AssertionError((first_count, _invocations()))
    check_fixture(run(*_UNPRIVILEGED, '/usr/bin/lanrith-runtime', 'telemetry', ok=False).returncode)
    (WORK / 'refuse').touch()
    check_fixture(
        run(*cli, 'accept', '1', ok=False).returncode and not _status()['boot']['accepted']
    )
    (WORK / 'refuse').unlink()
    run(*cli, 'accept', '1')
    accepted_at = time.monotonic()
    check_fixture(_invocations() > first_count and _status()['boot']['accepted'])
    legacy = BOOT.read_bytes()

    heartbeat_at = until(_emitted, timeout=135)
    first_heartbeat = round(heartbeat_at - target_at, 3)
    after_commit = round(heartbeat_at - accepted_at, 3)
    check_fixture(first_heartbeat >= 0 and after_commit >= 0)
    read_accepted = run(*_UNPRIVILEGED, 'cat', str(state / 'accepted-image.json'), ok=False)
    check_fixture(read_accepted.returncode)
    check_fixture(run(*_UNPRIVILEGED, 'test', '-w', str(RESULT), ok=False).returncode)

    _check_health_interruption(cli, _status, legacy)

    deadline, recovered = _check_observer_timeout(cli, legacy)
    check_fixture(
        run('systemctl', 'show', '-P', 'TimeoutStartUSec', OBSERVER).stdout.strip() == '5s'
    )
    # A subsequent committed-identity change must withdraw unprivileged evidence.
    image_operation.save_accepted(
        {**installed, 'deployment_sequence': 2, 'uki_name': installed['image_id'] + '_2.efi'}
    )
    check_fixture(
        _status()['boot'] is None
        and run(*_UNPRIVILEGED, '/usr/bin/lanrith-runtime', 'telemetry', ok=False).returncode
    )
    sys.stdout.write(
        (
            json.dumps(
                {
                    'systemd': run('systemctl', '--version').stdout.splitlines()[0],
                    'pending_seconds': published,
                    'first_heartbeat_seconds_after_target': first_heartbeat,
                    'heartbeat_seconds_after_commit': after_commit,
                    'observer_deadline_seconds': deadline,
                    'retry_completed_seconds': recovered,
                }
            )
        )
        + '\n'
    )
    sys.stdout.flush()


if __name__ == '__main__':
    if sys.argv[1:2] == ['cli']:
        sys.exit(fixture_cli(sys.argv[2:]))
    qualify()
