"""Create only the signed translator's TUN and routes; never grant permission."""

import errno
import fcntl
import ipaddress as ip
import json
import os
import pwd
import socket
import struct
import subprocess
import sys
from pathlib import Path

from lanrith.contracts.release.release import read, require

IPV6 = 6
NETLINK_ERROR_HEADER_BYTES = 20
NETLINK_ERROR = 2
IFF_TUN = 0x0001
IFF_MULTI_QUEUE = 0x0100
IFF_NO_PI = 0x1000
IFF_TUN_EXCL = 0x8000


def run(*arguments: str | bytes | Path, json_output: bool = False) -> str | list[dict]:
    """Run a translator command and optionally decode its JSON response."""
    result = subprocess.run(arguments, check=True, capture_output=True, text=True, timeout=15)
    return json.loads(result.stdout) if json_output else result.stdout


def existing(manifest: dict, uid: int) -> int | None:
    """Return the verified device index, or None when its name is absent."""
    name = manifest.get('interface', 'nat46')
    links = run('ip', '-d', '-j', 'link', 'show', json_output=True)
    for link in links:
        if link['ifname'] != name:
            continue
        info = link.get('linkinfo', {})
        data = info.get('info_data', {})
        require(
            info.get('info_kind') == 'tun'
            and data.get('type') == 'tun'
            and data.get('user') in (uid, 'lanrith-' + name)
            and data.get('persist') is True
            and data.get('multi_queue', False) is manifest['multi_queue']
            and link.get('ifalias') == 'lanrith-' + name + ':' + manifest['config_sha256'],
            'Refusing an unowned or mismatched translation interface.',
        )
        return link['ifindex']
    return None


def delete_index(index: int) -> None:
    """Delete the selected link by interface index and verify the kernel acknowledgement."""
    # RTM_DELLINK takes the authenticated ifindex. A subsequent reuse of the
    # name cannot make this request target its replacement.
    info = struct.pack('=BxHiII', socket.AF_UNSPEC, 0, index, 0, 0)
    request = struct.pack('=IHHII', 16 + len(info), 17, 5, 1, 0)  # REQUEST | ACK
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.settimeout(15)
        sock.sendto(request + info, (0, 0))
        reply = sock.recv(4096)
    length, kind, _, sequence, _ = struct.unpack_from('=IHHII', reply)
    require(
        NETLINK_ERROR_HEADER_BYTES <= length <= len(reply)
        and kind == NETLINK_ERROR
        and sequence == 1,
        'Invalid kernel link acknowledgement.',
    )
    (code,) = struct.unpack_from('=i', reply, 16)
    if code and code != -errno.ENODEV:
        raise OSError(-code, os.strerror(-code))


def create_link(manifest: dict, uid: int) -> int:
    """Create the declared TUN link with the selected owner and return its interface index."""
    # TAYGA 0.9.7 always attaches with IFF_MULTI_QUEUE, even with zero workers.
    name = manifest['interface']
    flags = IFF_TUN | IFF_TUN_EXCL | (IFF_MULTI_QUEUE if manifest['multi_queue'] else IFF_NO_PI)

    # Publish persistence only after ownership and alias are installed. An exception
    # before then closes the last descriptor and removes this new device.
    with Path('/dev/net/tun').open('rb+', buffering=0) as tun:
        fcntl.ioctl(tun, 0x400454CA, struct.pack('16sH', name.encode(), flags))  # TUNSETIFF
        fcntl.ioctl(tun, 0x400454CC, uid)  # TUNSETOWNER
        index = socket.if_nametoindex(name)
        run(
            'ip',
            'link',
            'set',
            'dev',
            name,
            'alias',
            'lanrith-' + name + ':' + manifest['config_sha256'],
        )
        fcntl.ioctl(tun, 0x400454CB, 1)  # TUNSETPERSIST
    return index


def routes(prefix: str) -> list[dict]:
    """Read the kernel route inventory for the specified prefix."""
    family = '-' + str(ip.ip_network(prefix).version)
    return run(
        'ip', family, '-j', 'route', 'show', 'table', 'main', 'exact', prefix, json_output=True
    )


def direct(row: dict, prefix: str, name: str) -> bool:
    """Check that the route is directly attached to the selected translation interface."""
    # iproute2 omits defaults (boot protocol, main table and unicast type).
    v4 = isinstance(ip.ip_network(prefix), ip.IPv4Network)
    attributes = {'dst', 'dev', 'scope', 'table', 'protocol', 'type', 'metric', 'flags', 'pref'}
    return (
        row.keys() <= attributes
        and row.get('dst') == prefix
        and row.get('dev') == name
        and row.get('table', 'main') in ('main', 254)
        and row.get('type', 'unicast') == 'unicast'
        and row.get('protocol', 'boot') == 'boot'
        and row.get('scope', 'global') == ('link' if v4 else 'global')
        and row.get('metric', 0) == (0 if v4 else 1024)
        and row.get('pref', 'medium') == 'medium'
        and set(row.get('flags', [])) <= {'linkdown'}
    )


def owned_route(name: str, prefix: str) -> bool:
    """Check that the prefix is absent or owned by the selected interface."""
    rows = routes(prefix)
    require(
        not rows or (len(rows) == 1 and direct(rows[0], prefix, name)),
        f'Conflicting translation route {prefix} on {name}.',
    )
    return bool(rows)


def address_state(name: str) -> dict:
    """Read the address inventory for the selected translation interface."""
    (row,) = run('ip', '-j', 'address', 'show', 'dev', name, json_output=True)
    return row


def setup(manifest: dict, uid: int, index: int | None) -> None:
    """Admit the TUN for its generated networkd configuration after checking route conflicts."""
    name = manifest['interface']
    tag = 'lr-' + manifest['config_sha256'][:32]
    for prefix in manifest['routes']:
        owned_route(name, prefix)
    created = index is None
    if created:
        index = create_link(manifest, uid)
    try:
        require(existing(manifest, uid) == index, 'Translation interface changed during setup.')
        state = address_state(name)
        if tag not in state.get('altnames', []):
            require(
                not state['addr_info'] and 'UP' not in state['flags'],
                'Refusing to configure an unmarked TUN with existing network state.',
            )
            run('ip', 'link', 'property', 'add', 'dev', name, 'altname', tag)
        run('systemctl', 'reload', 'systemd-networkd.service')
        run(
            '/usr/lib/systemd/systemd-networkd-wait-online',
            '--interface=' + name + ':no-carrier',
            '--timeout=8',
        )
    except BaseException:
        if created and existing(manifest, uid) == index:
            delete_index(index)
        raise


def configure(manifest: dict, operation: str) -> None:
    """Serialize the requested lifecycle operation against the installed translation manifest."""
    name = manifest['interface']
    uid = pwd.getpwnam('lanrith-' + name).pw_uid
    require(operation in ('start', 'stop'), 'Unknown translator operation.')
    # Both the unit and direct recovery invocations serialize this translator.
    directory = Path('/run/lanrith-translator-locks')
    directory.mkdir(mode=0o700, exist_ok=True)
    with (directory / name).open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        index = existing(manifest, uid)
        if operation == 'stop':
            if index is not None:
                current = existing(manifest, uid)
                require(current in (None, index), 'Translation interface changed during stop.')
                if current is not None:
                    delete_index(index)
        else:
            setup(manifest, uid, index)


def reset_connections(manifest: dict) -> None:
    """Retire only this component's two connection families during restart.

    Native TAYGA allocation state is untouched. Both original tuple directions
    are covered, so callbacks and SNAT replies cannot retain an earlier process's
    connection state. No global conntrack flush or allocation observation occurs.
    """
    for prefix in (manifest['pool'], manifest['prefix']):
        family = 'ipv4' if isinstance(ip.ip_network(prefix), ip.IPv4Network) else 'ipv6'
        for field in ('--orig-src', '--orig-dst'):
            result = subprocess.run(
                ['/usr/sbin/conntrack', '-D', '-f', family, field, prefix],
                check=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=2,
                env={'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'},
            )
            empty = result.returncode == 1 and result.stderr.strip().endswith(
                ': 0 flow entries have been deleted.'
            )
            require(result.returncode == 0 or empty, 'Translator connection retirement failed.')


def main() -> None:
    """Run the translator lifecycle operation selected by the installed service unit."""
    require(
        len(sys.argv) in (2, 3) and sys.argv[1] in ('start', 'stop', 'reset'),
        'Expected start, stop or reset.',
    )
    _, operation, *names = sys.argv
    name = names[0] if names else 'nat46'
    require(name in ('nat46', 'nat64', 'nat64-internal'), 'Unknown translator.')
    manifest = json.loads(read(Path('/usr/share/lanrith', name + '.json'), 1024 * 1024))
    if operation == 'reset':
        reset_connections(manifest)
    else:
        configure(manifest, operation)


if __name__ == '__main__':
    main()
