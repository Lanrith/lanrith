"""Exercise Avahi's selected D-Bus roles inside the isolated appliance."""

from __future__ import annotations

import argparse
import grp
import os
import pwd
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING

from jeepney import DBusAddress, DBusErrorResponse, MatchRule, new_method_call
from jeepney.io.blocking import open_dbus_connection
from jeepney.wrappers import unwrap_msg

if TYPE_CHECKING:
    from collections.abc import Sequence
    from subprocess import Popen
    from typing import Unpack

    from jeepney.io.blocking import DBusConnection

    from lanrith.contracts.process import SpawnOptions


AVAHI_ENTRY_GROUP_ESTABLISHED = 2


AVAHI = 'org.freedesktop.Avahi'
ROLES = {
    'root': 'status',
    'admin': 'status',
    'tcpdump': 'browse',
    'www-data': 'publish',
    'discovery-bridge-collector': 'browse',
    'discovery-bridge-publisher': 'publish',
    'daemon': 'none',
    'nobody': 'none',
}


def _call(
    bus: DBusConnection,
    address: DBusAddress,
    method: str,
    payload: tuple[str, tuple] = ('', ()),
    *,
    allow: bool = True,
) -> tuple | None:
    signature, arguments = payload
    message = new_method_call(address, method, signature, arguments)
    try:
        reply = unwrap_msg(bus.send_and_get_reply(message, timeout=5))
    except DBusErrorResponse as error:
        if allow or error.name != 'org.freedesktop.DBus.Error.AccessDenied':
            raise
        return None
    if not allow:
        raise AssertionError((address.interface, method))
    return reply


def client(role: str) -> None:
    """Exercise D-Bus access using the selected fixture client's role."""
    with open_dbus_connection('SYSTEM') as bus:
        (owner,) = bus.bus_proxy.GetNameOwner(AVAHI)
        if bus.bus_proxy.GetConnectionUnixUser(owner) != (pwd.getpwnam('avahi').pw_uid,):
            raise AssertionError
        if not bus.bus_proxy.GetId()[0]:
            raise AssertionError

        def address(interface: str, path: str = '/', dest: str = owner) -> DBusAddress:
            return DBusAddress(path, bus_name=dest, interface=AVAHI + '.' + interface)

        for name in (owner, AVAHI):
            state = _call(bus, address('Server', dest=name), 'GetState', allow=role != 'none')
            if role != 'none' and state != (2,):
                raise AssertionError
        # A deliberately unimplemented method must be blocked by the bus, even for root.
        _call(bus, address('Server'), 'FixtureUnlistedMethod', allow=False)
        index = socket.if_nametoindex('lan')
        browser = _call(
            bus,
            address('Server2'),
            'RecordBrowserPrepare',
            ('iisqqu', (index, 0, 'lanrith-bus-fixture.local', 1, 1, 2)),
            allow=role == 'browse',
        )
        if browser:
            (path,) = browser
            rule = MatchRule(type='signal', path=path, interface=AVAHI + '.RecordBrowser')
            bus.bus_proxy.AddMatch(rule)
            with bus.filter(rule) as signals:
                _call(bus, address('RecordBrowser', path), 'Start')
                bus.recv_until_filtered(signals, timeout=8)
            _call(bus, address('RecordBrowser', path), 'Free')
        group = _call(bus, address('Server'), 'EntryGroupNew', allow=role == 'publish')
        if group:
            (path,) = group
            _call(
                bus,
                address('EntryGroup', path),
                'AddRecord',
                (
                    'iiusqquay',
                    (index, 0, 0, 'lanrith-bus-fixture.local', 1, 1, 10, bytes([192, 0, 2, 25])),
                ),
            )
            rule = MatchRule(
                type='signal', path=path, interface=AVAHI + '.EntryGroup', member='StateChanged'
            )
            bus.bus_proxy.AddMatch(rule)
            with bus.filter(rule, bufsize=4) as signals:
                _call(bus, address('EntryGroup', path), 'Commit')
                while (
                    bus.recv_until_filtered(signals, timeout=8).body[0]
                    != AVAHI_ENTRY_GROUP_ESTABLISHED
                ):
                    pass
            _call(bus, address('EntryGroup', path), 'Reset')
            _call(bus, address('EntryGroup', path), 'Free')


def _wait_for_avahi(avahi: Popen) -> None:
    for _ in range(100):
        if avahi.poll() is not None:
            raise AssertionError
        state = subprocess.run(
            [
                '/usr/bin/busctl',
                '--auto-start=no',
                'call',
                AVAHI,
                '/',
                AVAHI + '.Server',
                'GetState',
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=4,
        )
        if state.stdout.strip() == 'i 2':
            break
        time.sleep(0.1)
    else:
        msg = 'Avahi did not enter RUNNING state'
        raise AssertionError(msg)


def isolated() -> None:
    """Run the D-Bus checks inside the staged fixture's network namespace."""
    # The outer fixture creates this mount and a network namespace with only lo.
    if not (Path('/opt/fixture/dbus_native.py').is_file() and socket.if_nameindex() == [(1, 'lo')]):
        raise AssertionError
    for args in (
        ['link', 'set', 'lo', 'up'],
        ['link', 'add', 'lan', 'type', 'dummy'],
        ['address', 'add', '192.0.2.1/24', 'dev', 'lan'],
        ['link', 'set', 'lan', 'multicast', 'on', 'up'],
    ):
        subprocess.run(['/usr/bin/ip', *args], check=True)
    Path('/run/dbus').mkdir()
    messagebus = pwd.getpwnam('messagebus')
    os.chown('/run/dbus', messagebus.pw_uid, messagebus.pw_gid)
    Path('/run/avahi-daemon').mkdir()
    with ExitStack() as stack:

        def start(args: Sequence[str | Path], **identity: Unpack[SpawnOptions]) -> Popen:
            process = subprocess.Popen(args, **identity)
            stack.callback(process.wait, timeout=5)
            stack.callback(process.terminate)
            return process

        dbus = start(
            ['/usr/bin/dbus-daemon', '--system', '--nofork', '--nopidfile', '--nosyslog'],
            user=messagebus.pw_uid,
            group=messagebus.pw_gid,
            extra_groups=[],
        )
        for _ in range(100):
            if Path('/run/dbus/system_bus_socket').is_socket():
                break
            if dbus.poll() is not None:
                raise AssertionError
            time.sleep(0.05)
        avahi = start(['/usr/sbin/avahi-daemon', '--no-chroot', '--no-rlimits'])
        _wait_for_avahi(avahi)
        if 'nobody' not in grp.getgrnam('netdev').gr_mem:
            raise AssertionError
        for user, role in ROLES.items():
            account = pwd.getpwnam(user)
            subprocess.run(
                [sys.executable, '/opt/fixture/dbus_native.py', '--client', role],
                user=account.pw_uid,
                group=account.pw_gid,
                extra_groups=os.getgrouplist(user, account.pw_gid),
                check=True,
                timeout=20,
            )
        sys.stdout.write(
            'Avahi ownership, requested replies, signals, eight client identities and record '
            'withdrawal passed.\n'
        )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument('--client', choices=('none', 'status', 'browse', 'publish'))
    operation.add_argument('--isolated', action='store_true')
    args = parser.parse_args()
    if args.client:
        client(args.client)
    else:
        isolated()
