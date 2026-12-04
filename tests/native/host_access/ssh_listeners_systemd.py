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
CHECK = '/usr/lib/lanrith/verify-ssh-listeners'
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
            or path.endswith('/ssh-listeners.json')
            or 'ssh.service.d/' in path
            or path.startswith('usr/lib/systemd/system/lanrith-ssh-listeners.')
        ):
            write('/' + path, content)
    helper = Path(CHECK)
    helper.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / 'mkosi/base/mkosi.extra' / CHECK[1:], helper)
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


def check_banner(address: str) -> None:
    """Connect to the address and verify its SSH identification banner."""
    with socket.create_connection((address, PORT), timeout=5) as client:
        with client.makefile('rb') as stream:
            line = stream.readline(255)
        if not line.startswith(b'SSH-2.0-OpenSSH_'):
            raise AssertionError(
                (
                    line,
                    run('journalctl', '-b', '-u', UNIT, '-n', '25', '-o', 'cat').stdout,
                )
            )


def _check_late_address(files: dict) -> None:
    write(
        '/run/systemd/system/nftables.service',
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n',
    )
    write(
        '/run/systemd/system/lanrith-ssh-host-key.service',
        '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
        'ExecStart=/usr/bin/test -s /var/lib/lanrith/ssh-host-keys/ssh_host_ed25519_key\n',
    )
    run('systemctl', 'stop', 'ssh.socket', check=False)
    run('systemctl', 'mask', '--runtime', 'ssh.socket')
    lan = Path('/run/systemd/network/01-managed-lan.network')
    full = files['etc/systemd/network/40-home.network']
    write(lan, full.replace(f'Address={V6}/64\n', ''))
    run('ip', 'link', 'add', 'lan', 'type', 'veth', 'peer', 'name', 'peer')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', 'systemd-networkd.service')
    run('systemctl', 'start', UNIT)
    check_fixture(run('systemctl', 'show', '-P', 'Result', UNIT).stdout.strip() == 'exec-condition')
    check_fixture(
        run(CHECK, check=False).returncode
        and run('systemctl', 'is-active', 'lanrith-ssh-listeners.timer').returncode == 0
    )
    run('ip', 'link', 'set', 'peer', 'up')
    wait(lambda: run('systemctl', 'is-active', '--quiet', UNIT, check=False).returncode == 0)
    check_fixture(f'{V4}:{PORT}' in run('ss', '-nlt').stdout)
    check_fixture(V6 in run(CHECK, check=False).stderr)
    sys.stdout.write(
        'Delayed carrier recovered IPv4 SSH automatically. Missing IPv6 kept readiness '
        'incomplete.\n'
    )
    sys.stdout.flush()
    # Hold a synthetic ordinary TCP socket on the late address. The verifier
    # must distinguish it from sshd's listener, even when the address is ready.
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as other:
        other.setsockopt(socket.IPPROTO_IPV6, 78, 1)  # Linux IPV6_FREEBIND
        other.bind((V6, PORT))
        other.listen()
        write(lan, full)
        run('networkctl', 'reload')
        wait(
            lambda: any(
                a['local'] == V6 and not a.get('tentative')
                for row in json.loads(run('ip', '-j', 'address', 'show', 'dev', 'lan').stdout)
                for a in row['addr_info']
            )
        )
        check_fixture(run(CHECK, check=False).returncode)
        run('systemctl', 'start', 'lanrith-ssh-listeners.service')
        check_fixture(f'{V4}:{PORT}' in run('ss', '-nlt').stdout)
    wait(lambda: run(CHECK, check=False).returncode == 0)
    previous = run('systemctl', 'show', '-P', 'ExecReload', UNIT).stdout
    if 'pid=0' in previous:
        raise AssertionError(previous)
    for _ in range(2):
        run('systemctl', 'start', 'lanrith-ssh-listeners.service')
    check_fixture(previous == run('systemctl', 'show', '-P', 'ExecReload', UNIT).stdout)
    journal = run('journalctl', '-b', '-o', 'cat', '-u', 'lanrith-ssh-listeners.service').stdout
    sys.stdout.write(str(journal) + '\n')
    sys.stdout.flush()
    if 'SSH listener check failed' in journal:
        raise AssertionError(journal)
    for address in (V4, V6):
        check_banner(address)
    run('systemctl', 'stop', UNIT)
    check_fixture(
        run(
            'systemctl', 'is-active', '--quiet', 'lanrith-ssh-listeners.timer', check=False
        ).returncode
    )
    sys.stdout.write(
        'Late IPv6 recovered with a validated reload. Healthy repair and explicit stop were '
        'idempotent.\n'
    )
    sys.stdout.flush()


def _check_out_of_band_listener(value: dict) -> None:
    value['hardware']['interfaces']['oob'] = {'match': {'mac': '02:00:00:00:01:03'}}
    value['networks']['oob'] = {'interface': 'oob', 'role': 'management', 'ipv4': '192.0.2.0/24'}
    value['administration'].update(networks=['oob'], root_access='enabled')
    files = config.render(value)
    for path in (
        SNIPPET,
        'usr/share/lanrith/ssh-listeners.json',
        'etc/systemd/system/ssh.service.d/10-lanrith-firewall.conf',
    ):
        write('/' + path, files[path])
    Path('/etc/systemd/system/ssh.service.d/60-lanrith-rootless.conf').unlink()
    write(
        '/run/systemd/system/lanrith-firewall-floor.service',
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n',
    )
    write('/run/systemd/network/01-oob.network', files['etc/systemd/network/40-oob.network'])
    run('ip', 'link', 'add', 'oob', 'type', 'veth', 'peer', 'name', 'unplugged')
    run('networkctl', 'reload')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', UNIT)
    check_fixture(Path('/sys/class/net/oob/carrier').read_text().strip() == '0')
    run(CHECK)
    run('ip', 'link', 'set', 'unplugged', 'up')
    check_banner('192.0.2.1')
    sys.stdout.write(
        'Single-address OOB listener became ready without carrier and served SSH after reconnect.\n'
    )
    sys.stdout.flush()


def _check_bind_failure() -> None:
    # Lose the last address in the narrow gap after the address condition has
    # already passed. This exercises the package's specific main-process 255.
    run('systemctl', 'stop', UNIT)
    trigger = Path('/run/fixture-remove-ssh-address')
    write(trigger, '#!/bin/sh\nip address del 192.0.2.1/24 dev oob\n')
    trigger.chmod(0o700)
    dropin = Path('/etc/systemd/system/ssh.service.d/99-fixture.conf')
    write(dropin, '[Service]\nExecStartPre=/run/fixture-remove-ssh-address\n')
    run('systemctl', 'daemon-reload')
    check_fixture(run('systemctl', 'start', UNIT, check=False).returncode)
    check_fixture(run('systemctl', 'show', '-P', 'ExecMainStatus', UNIT).stdout.strip() == '255')
    dropin.unlink()
    run('systemctl', 'daemon-reload')
    run('networkctl', 'reconfigure', 'oob')
    wait(lambda: run(CHECK, check=False).returncode == 0)
    check_banner('192.0.2.1')
    sys.stdout.write('All-address bind failure after the startup check recovered automatically.\n')
    sys.stdout.flush()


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
    _check_late_address(files)

    _check_out_of_band_listener(value)

    _check_bind_failure()


if __name__ == '__main__':
    try:
        qualify()
    except subprocess.CalledProcessError as error:
        sys.stderr.write(str(error.stderr) + '\n')
        sys.stderr.write(str(run('journalctl', '-b', '-n', '80', '-o', 'cat').stdout) + '\n')
        raise
