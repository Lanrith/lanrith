#!/usr/bin/env python3
"""Check real Chrony IPC and health identities in disposable offline namespaces."""

import argparse
import hashlib
import json
import os
import pwd
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
sys.path.insert(1, str(ROOT / 'tests'))
from lanrith.compiler import render as config
from lanrith.runtime.ntp import ntp_health_runtime as runtime
from tests.support.checks import check_fixture
from tests.support.metrics.declarations import fixture

NET_ADMIN_CAPABILITY_MASK = 0x1000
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


def _stage_observer_programs() -> tuple[Path, Path, Path]:
    # Stage exact runtime bytes outside potentially private checkout parents.
    library = Path('/run/ntp-native/lanrith')
    library.mkdir(parents=True)
    for name in (
        '__init__.py',
        'contracts/release/release.py',
        'runtime/policy/policy_runtime.py',
        'runtime/metrics/router_metrics_runtime.py',
        'runtime/ntp/ntp_health_runtime.py',
    ):
        (library / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / 'lanrith' / name, library / name)
        (library / name).chmod(0o644)
    entry = library.parent / 'observe.py'
    entry.write_text(
        'import os,pathlib\nfrom lanrith.runtime.ntp.ntp_health_runtime import main\n'
        'status=dict(line.split(":",1) for line in '
        'pathlib.Path("/proc/self/status").read_text().splitlines())\n'
        'assert int(status["CapEff"],16)==int(status["CapBnd"],16)==0 and '
        'status["NoNewPrivs"].strip()=="1"\n'
        'raise SystemExit(main())\n'
    )
    entry.chmod(0o644)
    reader = library.parent / 'read.py'
    reader.write_text(
        'import json,pathlib,sys\nfrom lanrith.runtime.ntp.ntp_health_runtime import '
        'read_observation\n'
        'status=dict(line.split(":",1) for line in '
        'pathlib.Path("/proc/self/status").read_text().splitlines())\n'
        'assert int(status["CapEff"],16)==int(status["CapBnd"],16)==0x1000\n'
        'assert status["NoNewPrivs"].strip()=="1"\n'
        'try: value=read_observation()\nexcept (OSError,ValueError):sys.exit(10)\n'
        'print(json.dumps(value))\n'
    )
    reader.chmod(0o644)
    return library, entry, reader


def _install_observer_units(library: Path, files: dict) -> Path:
    installed = Path('/usr/lib/lanrith/lanrith')
    installed.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(library, installed)
    wrapper = installed.parent / 'ntp-health'
    wrapper.write_text(
        '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0,"/usr/lib/lanrith")\n'
        'from lanrith.runtime.ntp.ntp_health_runtime import main\nsys.exit(main())\n'
    )
    wrapper.chmod(0o755)
    for name in ('lanrith-ntp-health.service', 'lanrith-ntp-health.timer'):
        Path('/run/systemd/system', name).write_text(files['usr/lib/systemd/system/' + name])
    # The fixture creates the network namespace; no substitute service runs
    # in place of the real observer. Dependency ordering is a full-image test.
    Path('/run/systemd/system/lanrith-services.service').write_text(
        '[Service]\nType=oneshot\nExecStart=/usr/bin/true\nRemainAfterExit=yes\n'
    )
    dropin = Path('/run/systemd/system/lanrith-ntp-health.service.d')
    dropin.mkdir()
    proof = installed.parent / 'ntp-role-proof.py'
    proof.write_text(
        'import json,os,pathlib,sys\n'
        's=dict(line.split(":",1) for line in '
        'pathlib.Path("/proc/self/status").read_text().splitlines())\n'
        'pathlib.Path(sys.argv[1]).write_text(json.dumps({"uid":os.geteuid(),"gid":os.getegid(),'
        '"effective":int(s["CapEff"],16),"bounding":int(s["CapBnd"],16),'
        '"nnp":s["NoNewPrivs"].strip(),"namespace":os.stat("/proc/self/ns/net").st_ino}))\n'
    )
    (dropin / 'fixture.conf').write_text(
        '[Service]\nInaccessiblePaths=' + str(ROOT) + '\n'
        'ExecStartPre=/usr/bin/python3 /usr/lib/lanrith/ntp-role-proof.py '
        '/run/lanrith-ntp-health/role.json\n'
    )
    Path('/run/systemd/system/lanrith-router-metrics.service').write_text(
        files['usr/lib/systemd/system/lanrith-router-metrics.service']
    )
    host_dropin = Path('/run/systemd/system/lanrith-router-metrics.service.d')
    host_dropin.mkdir()
    (host_dropin / 'fixture.conf').write_text(
        '[Service]\nInaccessiblePaths=' + str(ROOT) + '\n'
        'ExecStartPre=/usr/bin/python3 /usr/lib/lanrith/ntp-role-proof.py '
        '/var/lib/node_exporter/textfile_collector/role.json\n'
    )
    wrapper = installed.parent / 'router-metrics'
    wrapper.write_text(
        '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0,"/usr/lib/lanrith")\n'
        'from lanrith.runtime.metrics.router_metrics_runtime import main\nsys.exit(main())\n'
    )
    wrapper.chmod(0o755)
    Path('/usr/share/lanrith').mkdir(parents=True, exist_ok=True)
    Path('/usr/share/lanrith/router-metrics.json').write_text(
        files['usr/share/lanrith/router-metrics.json']
    )
    Path('/var/lib/node_exporter/textfile_collector').mkdir(parents=True, exist_ok=True)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', 'lanrith-ntp-health.timer')
    run('systemctl', 'is-active', 'lanrith-ntp-health.timer')
    return dropin


def _report_query_failure(dropin: Path) -> None:
    # Synthetic failure diagnostics under the same sandbox;
    # these cannot turn the original failed observation green.
    debug = Path('/usr/lib/lanrith/ntp-debug.py')
    debug.write_text(
        'import os,pathlib,subprocess\n'
        'for name in ("/run/chrony","/run/chrony/chronyd.sock"):\n'
        ' print(name,os.stat(name),flush=True)\n'
        'r=subprocess.run(["/usr/bin/chronyc","-h","/run/chrony/chronyd.sock","-n","-c","tracking"],'
        'capture_output=True,timeout=3)\n'
        'print(r.returncode,r.stdout,r.stderr,flush=True)\n'
    )
    (dropin / 'debug.conf').write_text(
        '[Service]\nExecStart=\nExecStart=/usr/bin/python3 /usr/lib/lanrith/ntp-debug.py\n'
    )
    run('systemctl', 'daemon-reload')
    subprocess.run(
        ['/usr/bin/systemctl', 'start', 'lanrith-ntp-health.service'],
        check=False,
        capture_output=True,
        timeout=10,
    )
    sys.stderr.buffer.write(
        run(
            'journalctl',
            '--no-pager',
            '-u',
            'lanrith-ntp-health.service',
            '-n',
            '20',
        )
    )


def _check_service_identities(account: pwd.struct_passwd, observed: dict) -> None:
    proof = json.loads((runtime.OUTPUT.parent / 'role.json').read_text())
    check_fixture(proof['uid'] == account.pw_uid and proof['gid'] == account.pw_gid)
    check_fixture(proof['effective'] == proof['bounding'] == 0 and proof['nnp'] == '1')
    check_fixture(proof['namespace'] == runtime.NAMESPACE.stat().st_ino)
    run(
        'systemctl',
        '--job-mode=ignore-dependencies',
        'start',
        'lanrith-router-metrics.service',
    )
    host_output = Path('/var/lib/node_exporter/textfile_collector')
    text = (host_output / 'lanrith_router.prom').read_text()
    check_fixture('lanrith_router_metrics_query_success{collector="chrony"} 1\n' in text)
    check_fixture('lanrith_router_chrony_synchronised 0\n' in text)
    check_fixture(
        'lanrith_router_chrony_observation_timestamp_seconds '
        + str(observed['observed_timestamp_seconds'])
        + '\n'
        in text
    )
    host_proof = json.loads((host_output / 'role.json').read_text())
    check_fixture(host_proof['uid'] == host_proof['gid'] == 0)
    check_fixture(
        host_proof['effective'] == host_proof['bounding'] == NET_ADMIN_CAPABILITY_MASK
        and host_proof['nnp'] == '1'
    )
    check_fixture(
        host_proof['namespace'] == Path('/proc/self/ns/net').stat().st_ino != proof['namespace']
    )


def _check_control_permissions(
    namespace: list, account: pwd.struct_passwd, reader: Path, observed: dict
) -> None:
    check_fixture(observed['network_namespace_inode'] == runtime.NAMESPACE.stat().st_ino)
    check_fixture(stat.S_IMODE(runtime.CONTROL.parent.stat().st_mode) == stat.S_IRWXU)
    check_fixture(stat.S_IMODE(runtime.CONTROL.stat().st_mode) == PUBLIC_EXECUTABLE_MODE)
    # Host root's metrics capability and group permit only the
    # bounded health snapshot; they cannot reach raw control IPC.
    run(
        *namespace,
        *role('root', (account.pw_gid,), net_admin=True),
        '/usr/bin/chronyc',
        '-h',
        str(runtime.CONTROL),
        '-n',
        '-c',
        'tracking',
        expected=1,
    )
    run(*role('root', net_admin=True), '/usr/bin/python3', str(reader), expected=10)
    run(*role('nobody'), '/usr/bin/test', '-r', str(runtime.OUTPUT), expected=1)
    run(
        *namespace,
        *role('nobody'),
        '/usr/bin/chronyc',
        '-h',
        str(runtime.CONTROL),
        '-n',
        '-c',
        'tracking',
        expected=1,
    )


def _write_probe_result(output: Path, checks: list, *, systemd: bool) -> None:
    result = {
        'schema': 1,
        'test': 'offline-chrony-health-identities',
        'result': 'pass',
        'assessed_at': datetime.now(UTC).isoformat(),
        'checks': checks,
        'chrony_version': run('chronyd', '-v').decode().strip(),
        'full_generated_observer_sandbox': systemd,
        'boot_dependency_order_qualified': False,
        'full_generated_host_collector_sandbox': systemd,
        'daemon_clock_adjustment': False,
        'external_network': False,
        'private_image_qualified': False,
        'production_changed': False,
        'source_sha256': {
            name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            for name in (
                'lanrith/compiler/metrics/metrics.py',
                'lanrith/build/assembly.py',
                'lanrith/build/executables.py',
                'lanrith/build/runtime_files.py',
                'lanrith/build/runtime_boundary.py',
                'lanrith/build/root_access.py',
                'lanrith/compiler/runtime_plan.py',
                'lanrith/runtime/ntp/ntp_health_runtime.py',
                'lanrith/runtime/metrics/router_metrics_runtime.py',
                'lanrith/runtime/policy/policy_runtime.py',
                'tests/native/ntp/ntp_health_native.py',
                'tests/support/checks.py',
            )
        },
    }
    if output is not None:
        with output.open('x') as stream:
            json.dump(result, stream, sort_keys=True, indent=2)
            stream.write('\n')
    sys.stdout.write(
        'Native Chrony observer, host reader, age and ordinary-user boundaries passed.\n'
    )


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
    check_fixture(not (runtime.CONTROL.exists() or runtime.OUTPUT.exists()))
    account = pwd.getpwnam('_chrony')
    run('ip', 'netns', 'add', 'lanrith-services')
    namespace = ['nsenter', '--net=/run/netns/lanrith-services', '--']
    run(*namespace, 'ip', 'link', 'set', 'lo', 'up')
    runtime.CONTROL.parent.mkdir(mode=0o700, exist_ok=True)
    runtime.CONTROL.parent.chmod(0o700)
    os.chown(runtime.CONTROL.parent, account.pw_uid, account.pw_gid)
    runtime.OUTPUT.parent.mkdir(mode=0o750)
    os.chown(runtime.OUTPUT.parent, account.pw_uid, account.pw_gid)
    return account, namespace


def _check_daemon_identity(account: pwd.struct_passwd, daemon: subprocess.Popen) -> None:
    deadline = time.monotonic() + 5
    while not runtime.CONTROL.exists():
        check_fixture(daemon.poll() is None and time.monotonic() < deadline)
        time.sleep(0.02)
    status = dict(
        line.split(':', 1)
        for line in Path('/proc/' + str(daemon.pid) + '/status').read_text().splitlines()
    )
    check_fixture(int(status['CapEff'], 16) == int(status['CapBnd'], 16) == 0)
    check_fixture(status['NoNewPrivs'].strip() == '1')
    check_fixture(int(status['Uid'].split()[1]) == account.pw_uid)


def _check_stale_observation(
    observed: dict, checks: list, account: pwd.struct_passwd, reader: Path
) -> None:
    observed['observed_monotonic_ns'] -= 91 * 10**9
    runtime.OUTPUT.write_text(json.dumps(observed))
    runtime.OUTPUT.chmod(0o640)
    run(
        *role('root', (account.pw_gid,), net_admin=True),
        '/usr/bin/python3',
        str(reader),
        expected=10,
    )
    checks.append('stale-observation-rejected')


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


def qualify(output: Path, *, systemd: bool = False) -> None:
    """Verify access to published NTP health data under the selected fixture mode."""
    account, namespace = _prepare_health_namespace(output, systemd=systemd)
    library, entry, reader = _stage_observer_programs()
    value = fixture()
    value['services']['ntp']['enabled'] = True
    files = config.render(value)
    if systemd:
        dropin = _install_observer_units(library, files)

    def observe() -> dict:
        if systemd:
            run('systemctl', 'start', 'lanrith-ntp-health.service')
            check_fixture(
                run(
                    'systemctl', 'show', '--value', '-p', 'Result', 'lanrith-ntp-health.service'
                ).strip()
                == b'success'
            )
            for key, expected in (
                ('User', '_chrony'),
                ('Group', '_chrony'),
                ('CapabilityBoundingSet', ''),
                ('NetworkNamespacePath', str(runtime.NAMESPACE)),
                ('NoNewPrivileges', 'yes'),
            ):
                check_fixture(
                    run('systemctl', 'show', '--value', '-p', key, 'lanrith-ntp-health.service')
                    .decode()
                    .strip()
                    == expected
                )
        else:
            run(*namespace, *role('_chrony'), '/usr/bin/python3', str(entry))
        return json.loads(
            run(*role('root', (account.pw_gid,), net_admin=True), '/usr/bin/python3', str(reader))
        )

    checks = []
    daemon = None
    with tempfile.TemporaryDirectory(prefix='lanrith-ntp.', dir='/etc/chrony') as temporary:
        policy = _write_health_fixture_policy(temporary)
        try:
            for _ in range(2):
                daemon = subprocess.Popen(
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
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                _check_daemon_identity(account, daemon)
                observed = observe()
                if systemd and not observed['query_success']:
                    _report_query_failure(dropin)
                check_fixture(observed['query_success'] and not observed['synchronised'])
                if systemd:
                    _check_service_identities(account, observed)
                _check_control_permissions(namespace, account, reader, observed)
                checks.append('real-unsynchronised-query-and-host-read-without-raw-control')
                daemon.terminate()
                daemon.communicate(timeout=5)
                daemon = None
                check_fixture(not runtime.CONTROL.exists())
                failed = observe()
                check_fixture(not (failed['query_success'] or failed['synchronised']))
                checks.append('daemon-unavailable-is-failed-query')
            _check_stale_observation(observed, checks, account, reader)
        finally:
            if daemon is not None:
                daemon.terminate()
                daemon.communicate(timeout=5)
            if systemd:
                run('systemctl', 'stop', 'lanrith-ntp-health.timer', 'lanrith-ntp-health.service')
            run('ip', 'netns', 'delete', 'lanrith-services')
    _write_probe_result(output, checks, systemd=systemd)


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
