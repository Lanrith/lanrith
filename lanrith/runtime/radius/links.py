"""Check configured links in the routing namespace for the isolated RADIUS service."""

import errno
import fcntl
import json
import os
import re
import socket
import struct
import time
from contextlib import suppress

# The Linux ifreq and vlan_ioctl_args layouts on the amd64 image. Only
# getters are used. No route socket, capabilities or policy agent required.
IFNAMSIZ = 16
SIOCGIFFLAGS = 0x8913
SIOCGIFVLAN = 0x8982
GET_REALDEV = 8
GET_VID = 9
IFF_UP = 0x1
IFF_RUNNING = 0x40
ACTIVE = IFF_UP | IFF_RUNNING
SOCKET = '/run/lanrith-radius-links.sock'
MAX_REPLY = 16384
TIMEOUT = 0.75


def _active(channel: socket.socket, name: str) -> int:
    encoded = name.encode('ascii')
    if not 0 < len(encoded) < IFNAMSIZ or b'\0' in encoded:
        return 0

    index = socket.if_nametoindex(name)
    data = fcntl.ioctl(channel, SIOCGIFFLAGS, struct.pack('16s24x', encoded))
    flags = struct.unpack_from('H', data, 16)[0]
    return index if flags & ACTIVE == ACTIVE else 0


def _attribute(channel: socket.socket, name: str, field: int) -> bytes:
    query = struct.pack('i24s28x', field, name.encode('ascii'))
    return fcntl.ioctl(channel, SIOCGIFVLAN, query)[28:52]


def _untagged(channel: socket.socket, name: str) -> bool:
    try:
        _attribute(channel, name, GET_VID)
    except OSError as error:
        # The VLAN ioctl returns EINVAL for a non-VLAN netdevice. Other
        # errors leave the identity unknown, including a vanished link.
        return error.errno == errno.EINVAL
    return False


def _version(channel: socket.socket, mapping: dict, vlan: int) -> str:
    name, parent = mapping['interface'], mapping['parent']
    index, lower = _active(channel, name), _active(channel, parent)
    if not index or not lower:
        return ''

    if vlan:
        actual = _attribute(channel, name, GET_REALDEV).partition(b'\0')[0]
        vid = struct.unpack_from('i', _attribute(channel, name, GET_VID))[0]
        if actual != parent.encode('ascii') or vid != vlan:
            return ''
    elif name != parent or not _untagged(channel, name):
        return ''

    if socket.if_nametoindex(name) != index or socket.if_nametoindex(parent) != lower:
        return ''
    return f'{lower}/{index}'


def _versions(mappings: dict) -> dict:
    versions = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as channel:
        for name, (mapping, vlan) in mappings.items():
            with suppress(OSError):
                if version := _version(channel, mapping, vlan):
                    versions[name] = version
    return versions


def serve(scopes: dict) -> None:
    """Only sample the signed mappings, once per connection. Never read a request."""
    if os.getenv('LISTEN_PID') != str(os.getpid()) or os.getenv('LISTEN_FDS') != '1':
        raise ValueError
    mappings = {
        name: (scope['links'][name], vlan)
        for scope in scopes.values()
        for name, vlan in scope['networks'].items()
    }
    with socket.socket(fileno=3) as listener:
        while True:
            client, _ = listener.accept()
            with client, suppress(OSError):
                client.settimeout(TIMEOUT)
                client.sendall(json.dumps(_versions(mappings)).encode())


def _read() -> dict:
    deadline = time.clock_gettime(time.CLOCK_BOOTTIME) + TIMEOUT
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(TIMEOUT)
        channel.connect(SOCKET)
        credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        if struct.unpack('3i', credentials)[1] != 0:
            raise ValueError
        with channel.makefile('rb') as stream:
            data = stream.read(MAX_REPLY + 1)
        if len(data) > MAX_REPLY or time.clock_gettime(time.CLOCK_BOOTTIME) > deadline:
            raise ValueError

    versions = json.loads(data)
    if not isinstance(versions, dict) or not all(
        re.fullmatch(r'[1-9][0-9]{0,9}/[1-9][0-9]{0,9}', v) for v in versions.values()
    ):
        raise ValueError
    return versions


def current(scope: dict) -> dict:
    """Keep only this attachment's networks with a fresh, host-verified link."""
    try:
        observed = _read()
    except (OSError, ValueError, TypeError, RecursionError):
        observed = {}
    networks = {name: vlan for name, vlan in scope['networks'].items() if name in observed}
    versions = {name: observed[name] for name in networks}
    return {**scope, 'networks': networks, 'versions': versions}
