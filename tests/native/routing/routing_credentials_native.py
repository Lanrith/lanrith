#!/usr/bin/env python3
"""Qualify image-selected FRR startup and TCP MD5 key reversal under a disposable PID 1."""

import argparse
import grp
import ipaddress
import json
import os
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from functools import partial
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from tests.native.routing.routing_native import (
    PEERS,
    VPN,
    WORK_A,
    WORK_B,
    connect_peers,
    eventually,
    ns,
    peer_config,
    run,
    scenario,
    vty,
)
from tests.support.checks import check_fixture

SERVICE_DIRECTORY_MODE = 0o750
GROUP_READ_FILE_MODE = 0o640
IP_ROUTE_UNREACHABLE = 2


FRR = 'frr.service'
PREPARE = 'lanrith-routing-credentials.service'
GATE = 'lanrith-credential-bgp-token.service'
CONFIG = Path('/run/lanrith-routing/frr.conf')
IMAGE_DIRS = ['usr/share/lanrith', 'usr/lib/lanrith']


def copy(source: Path, dest: Path) -> None:
    """Copy a routing fixture file while preserving its metadata."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, dest)


def attempt(*command: str | bytes | Path) -> subprocess.CompletedProcess:
    """Collect the output and exit status of a routing credential check."""
    return subprocess.run(command, check=False, text=True, capture_output=True, timeout=30)


def make_slots(work: Path, keys: list[str]) -> list:
    """Build the slot trees with their assigned routing credentials."""
    value = scenario()
    source = work / 'vpn_bgp'
    value['credentials'] = {'vpn_bgp': {'file': str(source)}}
    base = work / 'base.tar'
    base.write_bytes(b'synthetic')
    trees = []
    for i, key in enumerate(keys):
        source.touch(mode=0o600)
        source.write_text(key + '\n')
        workspace = work / str(i)
        build.assembly(value, base, workspace, version='0.1.0', sequence=i + 1)
        trees.append(workspace / 'mkosi.extra')
    source.unlink()
    return trees


def setup_manager(package: Path, tree: Path) -> None:
    """Stage FRR under systemd and verify the Debian unit's reload behavior."""
    # The guest supplies PID 1. RootDirectory selects the immutable appliance
    # binaries, libraries, FRR accounts and YANG modules for vendor commands.
    units = Path('/etc/systemd/system')
    group = run('chroot', str(package), 'getent', 'group', 'frr').split(':')[2]
    run('groupadd', '--non-unique', '--gid', group, 'frr')
    run('mount', '-t', 'tmpfs', 'tmpfs', str(package / 'run'))
    for directory in [Path('/run/frr'), package / 'run/frr']:
        directory.mkdir(mode=0o755)
        os.chown(directory, int(run('chroot', str(package), 'id', '-u', 'frr')), int(group))
    for rel in ['usr/bin/lanrith-credentials', 'etc/frr/daemons', 'etc/nftables.conf']:
        copy(tree / rel, Path('/') / rel)
    for name in (FRR, 'nftables.service'):
        vendor = package / 'usr/lib/systemd/system' / name
        copy(vendor, Path('/usr/lib/systemd/system') / name)
        drop = units / (name + '.d')
        drop.mkdir(exist_ok=True)
        inputs = (
            'BindPaths=/run/frr\nBindReadOnlyPaths=/etc/frr/daemons\n'
            if name == FRR
            else 'BindReadOnlyPaths=/etc/nftables.conf\n'
        )
        (drop / '90-fixture-package.conf').write_text(
            f'[Service]\nRootDirectory={package}\nMountAPIVFS=yes\nBindLogSockets=yes\n' + inputs
        )
    for name in (PREPARE, GATE):
        copy(tree / 'usr/lib/systemd/system' / name, Path('/usr/lib/systemd/system') / name)
    for name in (PREPARE, FRR):
        shutil.copytree(
            tree / 'etc/systemd/system' / (name + '.d'), units / (name + '.d'), dirs_exist_ok=True
        )
    for rel in IMAGE_DIRS:
        (Path('/') / rel).mkdir(parents=True, exist_ok=True)
    run('systemctl', 'daemon-reload')
    check_fixture(
        run('systemctl', 'show', FRR, '-p', 'FragmentPath', '--value').strip()
        == '/usr/lib/systemd/system/frr.service'
    )
    check_fixture(run('systemctl', 'show', FRR, '-p', 'CanReload', '--value').strip() == 'no')
    check_fixture(not run('systemctl', 'show', FRR, '-p', 'ExecReload', '--value').strip())
    sys.stdout.write(str(run('systemctl', '--version').splitlines()[0]) + '\n')
    sys.stdout.flush()
    sys.stdout.write(
        str(run('chroot', str(package), '/usr/lib/frr/bgpd', '--version').splitlines()[0]) + '\n'
    )
    sys.stdout.flush()
    sys.stdout.write('Debian FRR unit: CanReload=no, ExecReload empty.\n')
    sys.stdout.flush()


def peer(name: str, key: str, package: Path) -> None:
    """Start the selected BGP peer using its fixture key and isolated service root."""
    unit = 'fixture-' + name
    directory = Path('/run') / unit
    directory.mkdir(mode=0o700, exist_ok=True)
    (package / 'run' / unit).mkdir(mode=0o700, exist_ok=True)
    conf = directory / 'bgpd.conf'
    conf.touch(mode=0o600)
    conf.write_text(peer_config(name, key))
    run(
        'systemd-run',
        '--quiet',
        '--collect',
        '--unit=' + unit,
        '-p',
        'RootDirectory=' + str(package),
        '-p',
        'MountAPIVFS=yes',
        '-p',
        'BindPaths=' + str(directory),
        '-p',
        'NetworkNamespacePath=/run/netns/' + name,
        '/usr/lib/frr/bgpd',
        '-S',
        '-Z',
        '-f',
        str(conf),
        '-i',
        str(directory / 'pid'),
        '--vty_socket',
        str(directory),
        '-A',
        '127.0.0.1',
        '--limit-fds',
        '1024',
    )


def sessions() -> dict:
    """Read the current IPv6 unicast BGP peer summary."""
    result = vty(Path('/run/frr'), 'show bgp ipv6 unicast summary json')
    return json.loads(result).get('peers', {})


def route(prefix: str, expected: str | None) -> bool:
    """Compare the kernel's route for the test prefix with the expected next hop."""
    dest = str(ipaddress.ip_network(prefix).network_address + 1)
    reply = attempt('ip', '-j', '-6', 'route', 'get', dest)
    if expected is None:
        return reply.returncode == IP_ROUTE_UNREACHABLE and 'unreachable' in reply.stderr.lower()
    return reply.returncode == 0 and json.loads(reply.stdout)[0].get('gateway') == expected


def ready(name: str, prefix: str) -> bool:
    """Check that the peer has both an established session and a usable route."""
    return sessions().get(PEERS[name], {}).get('state') == 'Established' and route(
        prefix, PEERS[name]
    )


def pinned() -> dict:
    """Wait for the selected peer routes and capture their connection counters."""
    for name, prefix in [('node-a', WORK_A), ('node-b', WORK_B)]:
        eventually(partial(ready, name, prefix), name + ' route')
    return {
        name: sessions()[PEERS[name]]['connectionsEstablished'] for name in ('node-a', 'node-b')
    }


def md5_failures() -> int:
    """Read the kernel's TCP authentication failure count."""
    rows = Path('/proc/net/netstat').read_text().splitlines()
    index = next(i for i, line in enumerate(rows) if line.startswith('TcpExt:'))
    return int(
        dict(zip(rows[index].split(), rows[index + 1].split(), strict=True))['TCPMD5Failure']
    )


def _stop_slot() -> None:
    run('systemctl', 'stop', FRR, PREPARE, GATE)
    check_fixture(not CONFIG.parent.exists())
    check_fixture(not (Path('/run/frr') / 'bgpd.pid').exists())


def _select_slot(trees: list, slot: int) -> None:
    for rel in IMAGE_DIRS:
        dest = Path('/') / rel
        if (
            subprocess.run(['/usr/bin/mountpoint', '-q', dest], check=False, timeout=5).returncode
            == 0
        ):
            run('umount', str(dest))
        run('mount', '--bind', str(trees[slot] / rel), str(dest))
        run('mount', '--make-private', str(dest))
        run('mount', '-o', 'remount,bind,ro', str(dest))
    info = json.loads(Path('/usr/share/lanrith/installed.json').read_bytes())
    check_fixture(
        info['deployment_sequence'] == slot + 1 and info['credential_delivery'] == 'image'
    )


def _check_slot_rotations(trees: list[Path], keys: list[str], package: Path) -> None:
    for phase, slot in [
        ('original', 0),
        ('candidate', 1),
        ('fallback', 0),
        ('restored-candidate', 1),
    ]:
        _select_slot(trees, slot)
        start = time.monotonic()
        run('systemctl', 'start', FRR)
        eventually(lambda: Path('/run/frr/bgpd.vty').is_socket(), 'packaged bgpd')
        before = pinned()
        check_fixture(
            CONFIG.stat().st_uid == 0 and CONFIG.stat().st_gid == grp.getgrnam('frr').gr_gid
        )
        check_fixture(
            stat.S_IMODE(CONFIG.stat().st_mode) == GROUP_READ_FILE_MODE
            and stat.S_IMODE(CONFIG.parent.stat().st_mode) == SERVICE_DIRECTORY_MODE
        )
        run(
            'setpriv',
            '--reuid=nobody',
            '--regid=frr',
            '--clear-groups',
            'test',
            '-r',
            str(CONFIG),
        )
        check_fixture(
            attempt('runuser', '-u', 'nobody', '--', 'test', '-r', str(CONFIG)).returncode == 1
        )
        check_fixture(
            CONFIG.read_text().count(keys[slot]) == 1 and keys[1 - slot] not in CONFIG.read_text()
        )
        if phase != 'original':
            wrong = md5_failures()
            peer('vpn', keys[1 - slot], package)
            eventually(
                lambda baseline=wrong: md5_failures() > baseline,
                'peer authentication mismatch at the router',
            )
            check_fixture(sessions().get(PEERS['vpn'], {}).get('state') != 'Established')
            check_fixture(route(VPN, None) and pinned() == before)
            run('systemctl', 'stop', 'fixture-vpn.service')
        peer_start = time.monotonic()
        peer('vpn', keys[slot], package)
        eventually(partial(ready, 'vpn', VPN), 'authenticated VPN route')
        sys.stdout.write(
            f'{phase} route ready {time.monotonic() - start:.1f}s '
            'from service activation, '
            f'{time.monotonic() - peer_start:.1f}s from matching peer start\n'
        )
        sys.stdout.flush()
        reload_result = attempt('systemctl', 'reload', FRR)
        check_fixture(reload_result.returncode and 'not applicable' in reload_result.stderr)
        check_fixture(ready('vpn', VPN) and pinned() == before)
        run('systemctl', 'stop', 'fixture-vpn.service')
        _stop_slot()


def _check_damaged_credentials(trees: list[Path], work: Path) -> None:
    # Damage only a disposable copy of the selected image's input.
    _select_slot(trees, 0)
    target = Path('/usr/lib/lanrith/credentials/core')
    broken = work / 'invalid'
    broken.mkdir(mode=0o700)
    run('mount', '--bind', str(broken), str(target))
    for reason in ('missing', 'malformed'):
        if reason == 'malformed':
            file = broken / 'vpn_bgp'
            file.touch(mode=0o600)
            file.write_text('invalid synthetic token')
        check_fixture(attempt('systemctl', 'start', FRR).returncode)
        check_fixture(
            run('systemctl', 'show', GATE, '-p', 'Result', '--value').strip() == 'exit-code'
        )
        check_fixture(not (CONFIG.exists() or Path('/run/frr/bgpd.pid').exists()))
        run('systemctl', 'reset-failed', GATE)
    sys.stdout.write('Both image inputs failed closed before FRR startup.\n')
    sys.stdout.flush()


def qualify(package: Path) -> None:
    """Exercise routing credential changes against the installed FRR service and peers."""
    check_fixture(os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture(
        socket.if_nameindex() == [(1, 'lo')]
        and not Path('/usr/share/lanrith/installed.json').exists()
    )
    check_fixture(package.is_mount() and (package / 'usr/share/lanrith/platform-version').is_file())
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        keys = [secrets.token_hex(24), secrets.token_hex(24)]
        trees = make_slots(work, keys)
        setup_manager(package, trees[0])
        for name in PEERS:
            run('ip', 'netns', 'add', name)
            ns(name, 'ip', 'link', 'set', 'lo', 'up')
        run('ip', 'netns', 'attach', 'router', str(os.getpid()))
        connect_peers()
        for name in ('node-a', 'node-b'):
            peer(name, None, package)

        try:
            _check_slot_rotations(trees, keys, package)

            _check_damaged_credentials(trees, work)
        finally:
            for dest in [
                Path('/usr/lib/lanrith/credentials/core'),
                *(Path('/') / rel for rel in IMAGE_DIRS),
            ]:
                if (
                    subprocess.run(
                        ['/usr/bin/mountpoint', '-q', dest], check=False, timeout=5
                    ).returncode
                    == 0
                ):
                    run('umount', str(dest))
            journal = run('journalctl', '-b', '--no-pager')
            check_fixture(
                all(key not in journal for key in keys), 'Routing key disclosed in the journal'
            )
            if sys.exc_info()[0]:
                sys.stdout.write(
                    (
                        str(
                            run(
                                'journalctl',
                                '-b',
                                '-u',
                                GATE,
                                '-u',
                                PREPARE,
                                '-u',
                                FRR,
                                '--no-pager',
                                '-n',
                                '35',
                            )
                        )
                    )
                    + '\n'
                )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--appliance-root', required=True, type=Path)
    qualify(parser.parse_args().appliance_root)
