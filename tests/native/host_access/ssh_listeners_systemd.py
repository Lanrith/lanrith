#!/usr/bin/env python3
"""Qualify delayed SSH administration on a disposable systemd guest with no NIC."""

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
from lanrith.compiler import render as config
from tests.support.checks import check_fixture

UNIT = 'ssh.service'
SOCKET = 'lanrith-ssh.socket'
SNIPPET = 'etc/ssh/sshd_config.d/00-lanrith.conf'
V4 = '192.168.10.1'
V6 = 'fd42:1000:1000:10::1'
PORT = 2222


def run(*args: str | bytes | Path, check: bool = True) -> subprocess.CompletedProcess:
    """Run an SSH listener check and return its text diagnostics."""
    return subprocess.run(args, check=check, text=True, capture_output=True, timeout=35)


def write(path: str | Path, content: str) -> None:
    """Write an SSH guest configuration file and create its parent directories."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def stage(files: dict, *, provision_key: bool = True) -> None:
    """Stage listener files and optionally provision the fixture host key."""
    generators = Path('/run/systemd/system-generators')
    generators.mkdir(exist_ok=True)
    (generators / 'systemd-ssh-generator').symlink_to('/dev/null')
    platform = Path('/opt/fixture-platform')
    for name in (
        'usr/sbin/sshd',
        'usr/bin/ssh-keygen',
        'usr/lib/openssh/sshd-session',
        'usr/lib/openssh/sshd-auth',
        'usr/lib/x86_64-linux-gnu/libwrap.so.0',
        'usr/lib/x86_64-linux-gnu/libwtmpdb.so.0',
        'etc/ssh/sshd_config',
        'usr/lib/systemd/system/ssh.service',
    ):
        dest = Path('/') / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(platform / name, dest)
    if run('getent', 'passwd', 'sshd', check=False).returncode:
        run(
            'useradd', '--system', '--home-dir', '/run/sshd', '--shell', '/usr/sbin/nologin', 'sshd'
        )
    for filename in ('10-lanrith-firewall.conf', '20-lanrith-persistent-host-key.conf'):
        path = Path('etc/systemd/system/ssh.service.d') / filename
        write(Path('/') / path, (platform / path).read_text())
    for path, content in files.items():
        if (
            path == SNIPPET
            or path.endswith('/' + SOCKET)
            or 'ssh.service.d/' in path
            or path.startswith('usr/lib/systemd/system/lanrith-ssh-')
        ):
            write('/' + path, content)
    if provision_key:
        key = Path('/var/lib/lanrith/ssh-host-keys/ssh_host_ed25519_key')
        key.parent.mkdir(parents=True, exist_ok=True)
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key)
    for directory in ('/run/sshd', '/var/tmp/lanrith-update'):
        Path(directory).mkdir(exist_ok=True)


def parser_profiles(value: dict) -> None:
    """Check the effective sshd options produced by each generated profile."""

    def effective() -> dict:
        output = run(
            '/usr/sbin/sshd', '-T', '-C', 'user=admin,host=fixture,addr=192.168.10.20'
        ).stdout
        return dict(line.split(' ', 1) for line in output.splitlines())

    default = effective()
    check_fixture(
        [
            default[k]
            for k in (
                'allowagentforwarding',
                'allowtcpforwarding',
                'allowstreamlocalforwarding',
                'x11forwarding',
            )
        ]
        == ['yes'] * 4
    )
    keys = (
        'maxauthtries',
        'logingracetime',
        'clientaliveinterval',
        'clientalivecountmax',
        'maxstartups',
    )
    check_fixture([default[k] for k in keys] == ['6', '120', '0', '3', '10:30:100'])
    value['administration'].update(
        ssh_forwarding={'agent': True, 'tcp': False, 'unix': False, 'x11': False},
        ssh_limits={
            'max_auth_tries': 3,
            'login_grace_seconds': 30,
            'client_alive_interval_seconds': 300,
            'client_alive_count_max': 2,
        },
    )
    write('/' + SNIPPET, config.render(value)[SNIPPET])
    declared = effective()
    check_fixture([declared[k] for k in keys] == ['3', '30', '300', '2', '10:30:100'])
    check_fixture(
        [
            declared[k]
            for k in (
                'allowagentforwarding',
                'allowtcpforwarding',
                'allowstreamlocalforwarding',
                'x11forwarding',
            )
        ]
        == ['yes', 'no', 'no', 'no']
    )
    value['administration']['root_access'] = 'disabled'
    value['administration']['ssh_forwarding']['agent'] = False
    files = config.render(value)
    write('/' + SNIPPET, files[SNIPPET])
    check_fixture(effective()['allowagentforwarding'] == 'no')
    path = 'etc/systemd/system/ssh.service.d/60-lanrith-rootless.conf'
    write('/' + path, files[path])


def wait(predicate: Callable[[], object], timeout: int = 50) -> None:
    """Wait for the listener condition and include journal output on timeout."""
    until = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= until:
            raise AssertionError(run('journalctl', '-b', '-n', '100', '-o', 'cat').stdout)
        time.sleep(0.3)


def check_banner(address: str, port: int = PORT) -> None:
    """Connect to the address and verify its SSH identification banner."""
    with socket.create_connection((address, port), timeout=5) as client:
        with client.makefile('rb') as stream:
            line = stream.readline(255)
        if not line.startswith(b'SSH-2.0-OpenSSH_'):
            raise AssertionError(
                (
                    line,
                    run('journalctl', '-b', '-u', UNIT, '-n', '25', '-o', 'cat').stdout,
                )
            )


def _check_late_address() -> None:
    for name in ('nftables.service', 'lanrith-firewall-floor.service'):
        write(
            '/run/systemd/system/' + name,
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/true\n',
        )
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', UNIT)
    listeners = run('ss', '-Hltn', 'sport', '=', str(PORT)).stdout
    check_fixture(
        {line.split()[3] for line in listeners.splitlines()} == {f'{V4}:{PORT}', f'[{V6}]:{PORT}'}
    )
    pid = run('systemctl', 'show', '-P', 'MainPID', UNIT).stdout
    run('ip', 'link', 'add', 'management', 'type', 'dummy')
    run('ip', 'link', 'set', 'management', 'up')
    run('ip', 'address', 'add', V4 + '/24', 'dev', 'management')
    check_banner(V4)
    run('ip', '-6', 'address', 'add', V6 + '/64', 'dev', 'management', 'nodad')
    check_banner(V6)
    check_fixture(run('systemctl', 'show', '-P', 'MainPID', UNIT).stdout == pid)
    run('systemctl', 'stop', UNIT, SOCKET)
    check_fixture(not run('ss', '-Hln', 'sport', '=', str(PORT)).stdout)


def qualify() -> None:
    """Exercise listener activation, binding failures and recovery in the disposable guest."""
    check_fixture(sys.argv[1:] == ['--disposable-systemd'])
    check_fixture(os.geteuid() == 0 and 'rdinit=/fixture-init' in Path('/proc/cmdline').read_text())
    check_fixture({row['ifname'] for row in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'})
    value = config.load(ROOT / 'examples/minimal.yaml')
    value['administration']['ssh_port'] = PORT
    files = config.render(value)
    stage(files)
    parser_profiles(value)
    sys.stdout.write('Audited Debian sshd -T accepted default, agent-only and rootless profiles.\n')
    sys.stdout.flush()
    # The guest has no persistent identities or firewall from an appliance.
    _check_late_address()


if __name__ == '__main__':
    try:
        qualify()
    except subprocess.CalledProcessError as error:
        sys.stderr.write(str(error.stderr) + '\n')
        sys.stderr.write(str(run('journalctl', '-b', '-n', '80', '-o', 'cat').stdout) + '\n')
        raise
