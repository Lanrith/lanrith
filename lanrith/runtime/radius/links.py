"""Check local network mappings as the unprivileged FreeRADIUS account."""

import errno
import fcntl
import socket
import struct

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


def current(scope: dict) -> dict:
    """Keep only the network names that still resolve to this attachment."""
    networks = {}
    versions = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as channel:
            for name, vlan in scope['networks'].items():
                try:
                    version = _version(channel, scope['links'][name], vlan)
                except (KeyError, OSError, TypeError, ValueError):
                    continue

                if version:
                    networks[name] = vlan
                    versions[name] = version
    except OSError:
        networks.clear()
        versions.clear()
    return {**scope, 'networks': networks, 'versions': versions}
