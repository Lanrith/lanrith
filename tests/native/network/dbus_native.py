#!/usr/bin/env python3
"""Exercise Avahi's selected D-Bus roles against an offline appliance filesystem."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.compiler import render as config
from tests.support.discovery.declarations import declaration


def launch(root: Path, library: Path) -> None:
    """Stage the generated bus policy and start the isolated D-Bus fixture."""
    value = declaration()
    value['services']['discovery']['local_clients'] = {
        'admin': 'status',
        'tcpdump': 'browse',
        'www-data': 'publish',
    }
    files = config.render(value)
    with tempfile.TemporaryDirectory() as temporary:
        fixture = Path(temporary)
        fixture.chmod(0o755)
        shutil.copytree(library, fixture / 'jeepney', ignore=shutil.ignore_patterns('__pycache__'))
        (fixture / 'dbus_native.py').write_bytes(
            Path(__file__).with_name('dbus_guest.py').read_bytes()
        )
        group = (root / 'etc/group').read_text().splitlines()
        for i, row in enumerate(group):
            if row.startswith('netdev:'):
                group[i] = ':'.join([*row.split(':')[:3], 'nobody'])
        (fixture / 'group').write_text('\n'.join(group) + '\n')
        (fixture / 'avahi.conf').write_text(files['etc/avahi/avahi-daemon.conf'])
        local = fixture / 'system.d'
        shutil.copytree(root / 'etc/dbus-1/system.d', local, symlinks=True)
        (local / 'lanrith-avahi.conf').write_text(files['etc/dbus-1/system.d/lanrith-avahi.conf'])
        for path in (
            fixture / 'dbus_native.py',
            fixture / 'group',
            fixture / 'avahi.conf',
            local / 'lanrith-avahi.conf',
        ):
            path.chmod(0o644)
        subprocess.run(
            [
                '/usr/bin/bwrap',
                '--unshare-pid',
                '--unshare-net',
                '--unshare-ipc',
                '--unshare-uts',
                '--hostname',
                'lanrith-fixture',
                '--die-with-parent',
                '--cap-add',
                'ALL',
                '--ro-bind',
                str(root),
                '/',
                '--dev',
                '/dev',
                '--proc',
                '/proc',
                '--tmpfs',
                '/run',
                '--tmpfs',
                '/var',
                '--tmpfs',
                '/tmp',
                '--tmpfs',
                '/opt',
                '--symlink',
                '/run',
                '/var/run',
                '--ro-bind',
                str(fixture),
                '/opt/fixture',
                '--ro-bind',
                str(fixture / 'group'),
                '/etc/group',
                '--ro-bind',
                str(fixture / 'avahi.conf'),
                '/etc/avahi/avahi-daemon.conf',
                '--ro-bind',
                str(local),
                '/etc/dbus-1/system.d',
                '--setenv',
                'PYTHONDONTWRITEBYTECODE',
                '1',
                '--setenv',
                'PATH',
                '/usr/sbin:/usr/bin',
                '--',
                '/usr/bin/python3',
                '/opt/fixture/dbus_native.py',
                '--isolated',
            ],
            check=True,
            timeout=90,
        )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, help='extracted immutable appliance root')
    parser.add_argument(
        '--jeepney', type=Path, help='test-only pure Python jeepney package directory'
    )
    parser.add_argument('--client', choices=('none', 'status', 'browse', 'publish'))
    parser.add_argument('--isolated', action='store_true')
    args = parser.parse_args()
    if args.client or args.isolated:
        from tests.native.network import dbus_guest

        if args.client:
            dbus_guest.client(args.client)
        else:
            dbus_guest.isolated()
    elif args.image and args.jeepney:
        launch(args.image.resolve(), args.jeepney.resolve())
    else:
        parser.error('supply --image and --jeepney')
