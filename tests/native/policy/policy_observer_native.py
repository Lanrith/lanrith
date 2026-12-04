"""Exercise optional descriptor setup with real systemd and restricted root.

The helper executable is a descriptor-reporting fixture, not the policy engine.
This qualifies launcher ownership, descriptors and boot-failure isolation only.
"""

import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import time
from pathlib import Path

from lanrith.compiler.policy import policy_agent
from lanrith.contracts.release.release import require
from lanrith.runtime.policy import policy_runtime
from tests.support.extensions.extension_observations import OBSERVER, settings

OBSERVER_UID = 1801


ROOT = Path(__file__).resolve().parents[3]
HELPER = 'lanrith-policy-helper.service'
BOOTSTRAP = 'lanrith-policy-bootstrap.service'
BINDINGS = 'lanrith-policy-bindings.service'
READER = 'lanrith-policy-reader.service'
SOCKETS = ('lanrith-policy-helper-requests.socket', 'lanrith-policy-helper-status.socket')
GATE = 'systemd-boot-check-no-failures.service'
CORE = 'example-observer-core-failure.service'
REPORT = Path('/run/lanrith-policy/fixture-identity.json')


def command(*args: str | bytes | Path, check: bool = True) -> subprocess.CompletedProcess:
    """Run a policy observer probe and return the captured result."""
    result = subprocess.run(args, check=False, capture_output=True, timeout=20)
    require(
        not check or result.returncode == 0,
        'Observer native fixture command failed: ' + result.stderr.decode(errors='replace')[-2048:],
    )
    return result


def observation() -> dict:
    """Wait for the helper's descriptor report and decode it."""
    deadline = time.monotonic() + 5
    while not REPORT.exists():
        require(time.monotonic() < deadline, 'Native helper descriptor report did not arrive.')
        time.sleep(0.05)
    return json.loads(REPORT.read_bytes())


def _check_observer_environment() -> None:
    require(
        os.geteuid() == 0
        and Path('/proc/1/comm').read_text().strip() == 'systemd'
        and (
            Path('/run/.containerenv').exists()
            or Path('/.dockerenv').exists()
            or 'rdinit=/fixture-init' in Path('/proc/cmdline').read_text().split()
        )
        and not Path('/usr/share/lanrith/installed.json').exists(),
        'Observer fixture requires an uninitialized disposable systemd container.',
    )
    require(
        {entry['ifname'] for entry in json.loads(command('ip', '-json', 'link').stdout)} == {'lo'},
        'Observer fixture requires no external network.',
    )


def _prepare_observer_accounts(wrapper: Path) -> tuple[Path, Path, tuple]:
    groups = (
        (1701, 'router-policy-reader'),
        (1702, 'router-policy-operator'),
        (1801, 'fixture-policy-observer'),
    )
    for gid, name in groups:
        require(
            command('getent', 'group', str(gid), name, check=False).returncode != 0,
            'Observer fixture service group already exists.',
        )
        command('groupadd', '--gid', str(gid), name)
    state = Path('/var/lib/lanrith/policy-agent')
    require(not state.exists(), 'Observer fixture policy state already exists.')
    state.mkdir(mode=0o700, parents=True)
    REPORT.parent.mkdir(mode=0o700)
    policy_runtime.CONFIG.mkdir(mode=0o700, parents=True)
    wrapper.parent.mkdir(parents=True, exist_ok=True)
    library = wrapper.parent / 'lanrith'
    return library, state, groups


def _install_observer_tools(library: Path, wrapper: Path, executable: Path, recovery: Path) -> None:
    require(not library.exists(), 'Observer runtime library already exists.')
    library.mkdir()
    for module in (
        '__init__.py',
        'contracts/release/release.py',
        'runtime/policy/policy_runtime.py',
    ):
        (library / module).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / 'lanrith' / module, library / module)
    wrapper.write_text(
        '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0,"/usr/lib/lanrith")\n'
        'from lanrith.runtime.policy.policy_runtime import main\nsys.exit(main())\n'
    )
    wrapper.chmod(0o755)
    executable.write_text(
        '#!/usr/bin/python3 -I\nimport json,os,pathlib,socket,time\n'
        'names=os.environ["LISTEN_FDNAMES"].split(":")\n'
        'listeners={}\n'
        'for fd,name in enumerate(names,3):\n'
        ' s=socket.socket(fileno=fd)\n'
        ' assert s.family==socket.AF_UNIX and '
        's.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN)==1\n'
        ' listeners[name]=s.getsockname();s.detach()\n'
        'assert os.environ["LISTEN_PID"]==str(os.getpid()) and '
        'int(os.environ["LISTEN_FDS"])==len(names)\n'
        'status=dict(line.split(":",1) for line in '
        'pathlib.Path("/proc/self/status").read_text().splitlines() if ":" in line)\n'
        'value={"pid":os.getpid(),"uid":os.getuid(),"gid":os.getgid(),"groups":os.getgroups(),'
        '"cap_eff":status["CapEff"].strip(),"listeners":listeners}\n'
        'pathlib.Path("/run/lanrith-policy/fixture-identity.json").write_text(json.dumps(value))\n'
        'with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as ready:\n'
        ' ready.connect(os.environ["NOTIFY_SOCKET"]);ready.sendall(b"READY=1\\n")\n'
        'while True:time.sleep(1)\n'
    )
    executable.chmod(0o755)
    recovery.write_text('#!/bin/sh\nexit 0\n')
    recovery.chmod(0o755)


def _install_observer_units(units: Path) -> Path:
    files = policy_agent.render(settings(), observer=OBSERVER)
    contract = Path('/etc/router-policy-agent/runtime/runtime.json')
    require(not contract.exists(), 'Observer runtime contract already exists.')
    contract.parent.mkdir(parents=True, exist_ok=True)
    contract.write_text(files['etc/router-policy-agent/runtime/runtime.json'])
    contract.chmod(0o600)
    config = policy_runtime.CONFIG / 'helper.json'
    config.write_text(
        json.dumps({'observer_uid': 1801, 'observations_socket': str(policy_runtime.OBSERVATIONS)})
    )
    config.chmod(0o600)
    policy_runtime.prepare_observation_directory()
    (units / HELPER).write_text(files['usr/lib/systemd/system/' + HELPER])
    for name in (BOOTSTRAP,):
        (units / name).write_text(
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n'
        )
    for name in (BINDINGS, READER):
        (units / name).write_text('[Service]\nType=exec\nExecStart=/usr/bin/sleep 600\n')
    for name in SOCKETS:
        text = (ROOT / 'mkosi/base/mkosi.extra/usr/lib/systemd/system' / name).read_text()
        (units / name).write_text(text)
    (units / CORE).write_text('[Service]\nType=oneshot\nExecStart=/usr/bin/false\n')
    return contract


def _report_start_failure(started: subprocess.CompletedProcess) -> None:
    status = command(
        'systemctl',
        'show',
        '--property=Id,FragmentPath,DropInPaths,Result,LoadState,ActiveState,SubState',
        HELPER,
        BOOTSTRAP,
        BINDINGS,
        *SOCKETS,
        check=False,
    )
    journal = command(
        'journalctl',
        '-b',
        '--no-pager',
        '-n',
        '30',
        '-u',
        HELPER,
        '-u',
        BOOTSTRAP,
        '-u',
        BINDINGS,
        '-u',
        SOCKETS[0],
        '-u',
        SOCKETS[1],
        check=False,
    )
    raise ValueError(
        'Observer fixture startup failed: '
        + (started.stderr + status.stdout + journal.stdout).decode(errors='replace')[-10000:]
    )


def _check_observation_socket(expected: dict) -> None:
    expected['observations'] = str(policy_runtime.OBSERVATIONS)
    info = policy_runtime.OBSERVATIONS.stat()
    require(
        (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, 1801, 0o660),
        'Observer socket permission projection differs.',
    )
    client = socket.socket(socket.AF_UNIX)
    try:
        client.connect(str(policy_runtime.OBSERVATIONS))
    finally:
        client.close()
    client_code = (
        'import socket;client=socket.socket(socket.AF_UNIX);'
        'client.connect("/run/lanrith-policy-observations/observations.sock");client.close()'
    )
    for uid, allowed in ((1801, True), (1802, False)):
        client = subprocess.run(
            ['/usr/bin/python3', '-I', '-c', client_code],
            check=False,
            user=uid,
            group=uid,
            extra_groups=[],
            capture_output=True,
            timeout=3,
        )
        require(
            (client.returncode == 0) == allowed,
            'Native observer socket group boundary differs.',
        )


def _check_observer_scenario(scenario: str, observations: list) -> None:
    if scenario != 'available':
        command('systemctl', 'stop', HELPER)
        REPORT.unlink()
        policy_runtime.OBSERVATIONS.unlink()
        if scenario == 'unsafe-path':
            target = REPORT.parent / 'retained'
            target.write_text('retained synthetic state')
            policy_runtime.OBSERVATIONS.symlink_to(target)
        else:
            policy_runtime.OBSERVATIONS.parent.rmdir()
    started = command('systemctl', 'start', HELPER, check=False)
    if started.returncode:
        _report_start_failure(started)
    observed = observation()
    require(
        observed['uid'] == observed['gid'] == 0
        and OBSERVER_UID in observed['groups']
        and int(observed['cap_eff'], 16) == 1 << 12,
        'Launcher/helper acquired extra capabilities or lost its group binding.',
    )
    expected = {
        'requests': '/run/router-policy-ipc/requests.sock',
        'status': '/run/router-policy-ipc/status.sock',
    }
    if scenario == 'available':
        _check_observation_socket(expected)
    elif scenario == 'unsafe-path':
        require(
            target.read_text() == 'retained synthetic state'
            and policy_runtime.OBSERVATIONS.is_symlink(),
            'Unsafe path was replaced.',
        )
    else:
        require(
            not policy_runtime.OBSERVATIONS.parent.exists(),
            'Missing observer directory was recreated.',
        )
    require(observed['listeners'] == expected, 'Mandatory/optional helper descriptors differ.')
    command('systemctl', 'is-active', '--quiet', HELPER, *SOCKETS)
    command('systemctl', 'stop', GATE)
    command('systemctl', 'start', GATE)
    observations.append({'scenario': scenario, **observed})


def qualify() -> dict:
    """Exercise descriptor delivery to the installed policy observation helper."""
    _check_observer_environment()
    units = Path('/run/systemd/system')
    names = (HELPER, BOOTSTRAP, BINDINGS, READER, *SOCKETS, CORE)
    executable = Path('/usr/bin/router-policy-helper')
    recovery = Path('/usr/bin/router-policy-recover')
    wrapper = Path('/usr/lib/lanrith/policy-runtime')
    require(
        not executable.exists()
        and not recovery.exists()
        and not wrapper.exists()
        and all(not (units / name).exists() for name in names)
        and not policy_runtime.CONFIG.exists()
        and not policy_runtime.OBSERVATIONS.parent.exists()
        and not REPORT.parent.exists(),
        'Observer fixture refuses existing runtime/executable state.',
    )
    library, state, groups = _prepare_observer_accounts(wrapper)
    _install_observer_tools(library, wrapper, executable, recovery)
    contract = _install_observer_units(units)
    observations = []
    try:
        command('systemctl', 'daemon-reload')
        command('systemd-analyze', 'verify', *(str(units / name) for name in names))
        for scenario in ('available', 'unsafe-path', 'missing-directory'):
            _check_observer_scenario(scenario, observations)
        require(
            command('systemctl', 'start', CORE, check=False).returncode != 0,
            'Synthetic core failure did not fail.',
        )
        command('systemctl', 'stop', GATE)
        require(
            command('systemctl', 'start', GATE, check=False).returncode != 0,
            'Mandatory core failure escaped native boot gate.',
        )
    finally:
        command('systemctl', 'stop', *names, GATE, check=False)
        command('systemctl', 'reset-failed', *names, GATE, check=False)
        for name in names:
            (units / name).unlink(missing_ok=True)
        for path in (executable, recovery, wrapper, contract):
            path.unlink(missing_ok=True)
        shutil.rmtree(library)
        shutil.rmtree(policy_runtime.ROOT)
        if policy_runtime.OBSERVATIONS.parent.exists():
            shutil.rmtree(policy_runtime.OBSERVATIONS.parent)
        shutil.rmtree(state)
        for _, name in reversed(groups):
            command('groupdel', name)
        command('systemctl', 'daemon-reload')
    return {
        'result': 'pass',
        'test': 'offline-systemd-policy-observer-launch',
        'checks': [
            'exact-generated-unit',
            'two-required-sockets-preserved',
            'optional-third-descriptor',
            'root-owned-group-scoped-socket',
            'no-extra-capabilities',
            'unprivileged-socket-group-boundary',
            'unsafe-path-denied-with-core-running',
            'missing-directory-keeps-core-running',
            'optional-unavailability-keeps-native-boot-gate-healthy',
            'mandatory-core-failure-still-blocks-acceptance',
        ],
        'observations': observations,
        'private_image_qualified': False,
        'actual_policy_engine_qualified': False,
        'limits': [
            (
                'descriptor-reporting helper fixture; actual component IPC still requires '
                'qualification'
            ),
            'no full signed image, persistent state or private console acceptance',
        ],
        'source_sha256': {
            name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            for name in (
                'lanrith/compiler/extensions/extension_observations.py',
                'lanrith/build/extension_observations.py',
                'lanrith/build/extensions.py',
                'lanrith/compiler/policy/policy_agent.py',
                'lanrith/runtime/policy/policy_runtime.py',
                'tests/unit/compiler/extensions/test_extension_observations.py',
                'tests/support/extensions/extension_observations.py',
                'tests/native/policy/policy_observer_native.py',
            )
        },
    }
