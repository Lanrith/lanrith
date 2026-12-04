"""Bounded NFLOG tuple decoding for generated host default-deny observations.

This module grants no packet permission. A caller must verify the kernel socket
peer and bind prefixes to the exact generated, unconditional drop statement.
Packet bytes, MAC headers, marks, UID information and unknown attributes never
appear in the returned metadata. Fragmented/encrypted or unsupported headers
are rejected rather than guessed. No deployment endpoint is admitted here.
"""

import ctypes
import ipaddress
import os
import socket
import struct
import time
from pathlib import Path
from socket import SocketType

from lanrith.contracts.firewall.nflog import GROUP, SNAPLEN, require

NETLINK_HEADER_BYTES = 16
NETLINK_ERROR_HEADER_BYTES = 20
NETLINK_ERROR = 2
MAX_NETLINK_ATTRIBUTES = 32
NETLINK_ATTRIBUTE_HEADER_BYTES = 4
MIN_IPV4_HEADER_BYTES = 20
IPV4 = 4
MAX_IPV4_HEADER_BYTES = 60
IPV6_HEADER_BYTES = 40
IPV6 = 6
MAX_EXTENSION_HEADERS = 4
MIN_EXTENSION_HEADER_BYTES = 8
UDP_HEADER_BYTES = 8
MIN_TCP_HEADER_BYTES = 20
NETFILTER_HEADER_BYTES = 4
MAX_PACKET_MESSAGE_BYTES = 4096
NFLOG_PACKET_HEADER_BYTES = 4
NFLOG_TIMESTAMP_BYTES = 16
MAX_NFLOG_PREFIX_BYTES = 80
MICROSECONDS_PER_SECOND = 1_000_000
UINT32_BYTES = 4
FORWARD_HOOK = 2
MAX_NETLINK_MESSAGES = 128
NETLINK_DONE = 3


MESSAGE = 4 << 8  # NFNL_SUBSYS_ULOG / NFULNL_MSG_PACKET
MAX_DATAGRAM = 65536


def discard_configuration_capability() -> None:
    """Nonroot receiver keeps no effective, permitted, inheritable or ambient cap.

    The unit's bounding set is NET_ADMIN only, needed for the initial group
    bind. NoNewPrivileges and empty permitted/ambient sets prevent regaining it
    through exec. Never run this long-lived receiver as UID zero.
    """

    def status() -> dict:
        return dict(
            line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines()
        )

    before = status()
    require(
        os.getuid() != 0
        and os.geteuid() != 0
        and int(before['CapBnd'], 16) == 1 << 12
        and int(before['CapEff'], 16) == int(before['CapPrm'], 16) == 1 << 12
    )

    class Header(ctypes.Structure):
        _fields_ = [('version', ctypes.c_uint32), ('pid', ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [
            ('effective', ctypes.c_uint32),
            ('permitted', ctypes.c_uint32),
            ('inheritable', ctypes.c_uint32),
        ]

    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    libc.prctl.restype = ctypes.c_int
    libc.capset.argtypes = [ctypes.POINTER(Header), ctypes.POINTER(Data)]
    libc.capset.restype = ctypes.c_int
    # PR_SET_NO_NEW_PRIVS, PR_CAP_AMBIENT / PR_CAP_AMBIENT_CLEAR_ALL.
    require(libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(47, 4, 0, 0, 0) == 0)
    require(libc.capset(ctypes.byref(Header(0x20080522, 0)), (Data * 2)()) == 0)
    after = status()
    require(
        all(int(after[key], 16) == 0 for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb'))
        and after['NoNewPrivs'].strip() == '1'
    )


def attribute(kind: int, data: bytes) -> bytes:
    """Encode a netlink attribute and pad it to its required alignment."""
    length = len(data) + 4
    return struct.pack('=HH', length, kind) + data + b'\0' * (align(length) - length)


def _wait_for_ack(source: SocketType) -> None:
    deadline = time.monotonic() + 2
    # Packets may arrive after binding and before its ACK. This bounded
    # startup gap must not turn ordinary traffic into endless restart.
    for _ in range(128):
        require(time.monotonic() < deadline)
        source.settimeout(max(0.001, deadline - time.monotonic()))
        data, _ancillary, flags, sender = source.recvmsg(MAX_DATAGRAM)
        require(
            not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            and sender == (0, 0)
            and NETLINK_HEADER_BYTES <= len(data) <= MAX_DATAGRAM
        )
        length, kind, flags, sequence, _pid = struct.unpack_from('=IHHII', data)
        require(NETLINK_HEADER_BYTES <= length <= len(data))
        if kind == MESSAGE:
            continue
        require(length >= NETLINK_ERROR_HEADER_BYTES and kind == NETLINK_ERROR and sequence == 1)
        (error,) = struct.unpack_from('=i', data, 16)
        if error:
            raise OSError(-error, 'Kernel rejected the fixed NFLOG group.')
        return
    msg = 'Firewall observation configuration budget exhausted.'
    raise ValueError(msg)


def kernel_listener() -> SocketType:
    """Bind only the fixed logging group; never unbind a different owner.

    NFLOG configuration needs NET_ADMIN at startup. A long-running caller must
    discard that capability after binding; this helper alone is not a service.
    The finite ACK check closes the socket on an occupied/unsupported group.
    """
    source = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, 12)
    try:
        source.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        source.bind((0, 0))
        source.settimeout(2)
        body = struct.pack('!BBH', 0, 0, GROUP) + b''.join(
            attribute(kind, data)
            for kind, data in (
                (1, b'\x01'),
                (2, struct.pack('!IBB', SNAPLEN, 2, 0)),
                (3, struct.pack('!I', 32768)),
                (4, struct.pack('!I', 1)),
                (5, struct.pack('!I', 1)),
                (6, struct.pack('!H', 1)),
            )
        )
        request = (
            struct.pack('=IHHII', 16 + len(body), MESSAGE + 1, 5, 1, source.getsockname()[0]) + body
        )
        source.sendto(request, (0, 0))
        _wait_for_ack(source)
    except BaseException:
        source.close()
        raise

    return source


def align(length: int) -> int:
    """Round a netlink length up to the next four-byte boundary."""
    return (length + 3) & ~3


def attributes(data: bytes) -> dict[int, bytes]:
    """Decode bounded netlink attributes and index their payloads by type."""
    result, offset = {}, 0
    while offset < len(data):
        require(offset + 4 <= len(data) and len(result) < MAX_NETLINK_ATTRIBUTES)
        length, kind = struct.unpack_from('=HH', data, offset)
        require(
            NETLINK_ATTRIBUTE_HEADER_BYTES <= length <= len(data) - offset
            and align(length) <= len(data) - offset
        )
        require(kind not in result and not kind & 0xC000)
        result[kind] = data[offset + 4 : offset + length]
        offset += align(length)
    return result


def tuple_fields(data: bytes, family: int) -> dict:
    """Read transport and address fields from a captured IP header."""
    require(isinstance(data, bytes) and 0 < len(data) <= SNAPLEN)
    if family == socket.AF_INET:
        require(len(data) >= MIN_IPV4_HEADER_BYTES and data[0] >> 4 == IPV4)
        offset = (data[0] & 15) * 4
        total = struct.unpack_from('!H', data, 2)[0]
        fragments = struct.unpack_from('!H', data, 6)[0]
        require(
            MIN_IPV4_HEADER_BYTES <= offset <= MAX_IPV4_HEADER_BYTES
            and offset <= len(data)
            and total >= offset
            and not fragments & 0xBFFF
        )
        protocol, source, destination = data[9], data[12:16], data[16:20]
    elif family == socket.AF_INET6:
        require(len(data) >= IPV6_HEADER_BYTES and data[0] >> 4 == IPV6)
        payload = struct.unpack_from('!H', data, 4)[0]
        require(payload > 0)  # Jumbo payloads have a different length contract.
        total, offset = 40 + payload, 40
        protocol, source, destination = data[6], data[8:24], data[24:40]
        extensions = 0
        while protocol in (
            socket.IPPROTO_HOPOPTS,
            socket.IPPROTO_ROUTING,
            socket.IPPROTO_DSTOPTS,
            socket.IPPROTO_AH,
        ):
            require(extensions < MAX_EXTENSION_HEADERS and offset + 2 <= min(len(data), total))
            length = (
                (data[offset + 1] + 2) * 4
                if protocol == socket.IPPROTO_AH
                else (data[offset + 1] + 1) * 8
            )
            require(
                length >= MIN_EXTENSION_HEADER_BYTES and offset + length <= min(len(data), total)
            )
            protocol, offset = data[offset], offset + length
            extensions += 1
    else:
        msg = 'Unsupported firewall observation family.'
        raise ValueError(msg)
    result = {
        'family': 4 if family == socket.AF_INET else 6,
        'source_ip': str(ipaddress.ip_address(source)),
        'destination_ip': str(ipaddress.ip_address(destination)),
        'source_port': None,
        'destination_port': None,
    }
    if protocol in (socket.IPPROTO_TCP, socket.IPPROTO_UDP):
        minimum = MIN_TCP_HEADER_BYTES if protocol == socket.IPPROTO_TCP else UDP_HEADER_BYTES
        require(offset + minimum <= min(len(data), total))
        source_port, destination_port = struct.unpack_from('!HH', data, offset)
        if protocol == socket.IPPROTO_UDP:
            length = struct.unpack_from('!H', data, offset + 4)[0]
            require(UDP_HEADER_BYTES <= length <= total - offset)
        else:
            length = (data[offset + 12] >> 4) * 4
            require(
                MIN_TCP_HEADER_BYTES <= length <= total - offset and offset + length <= len(data)
            )
        result.update(
            protocol='tcp' if protocol == socket.IPPROTO_TCP else 'udp',
            source_port=source_port,
            destination_port=destination_port,
        )
    elif protocol == (socket.IPPROTO_ICMP if family == socket.AF_INET else socket.IPPROTO_ICMPV6):
        require(offset + 8 <= min(len(data), total))
        result.update(
            protocol='icmp' if family == socket.AF_INET else 'icmpv6',
            icmp_type=data[offset],
            icmp_code=data[offset + 1],
        )
    else:
        msg = 'Unsupported or fragmented firewall observation protocol.'
        raise ValueError(msg)
    return result


def packet(data: bytes, prefixes: dict) -> dict:
    """Convert a selected NFLOG packet into its bounded observation record."""
    require(NETFILTER_HEADER_BYTES <= len(data) <= MAX_PACKET_MESSAGE_BYTES)
    family, version, group = struct.unpack_from('!BBH', data)
    require(version == 0 and group == GROUP and family in (socket.AF_INET, socket.AF_INET6))
    fields = attributes(data[4:])
    require({1, 3, 4, 9, 10, 12} <= fields.keys())
    header, stamp, prefix = fields[1], fields[3], fields[10]
    require(
        len(header) == NFLOG_PACKET_HEADER_BYTES
        and len(stamp) == NFLOG_TIMESTAMP_BYTES
        and 1 < len(prefix) <= MAX_NFLOG_PREFIX_BYTES
        and prefix[-1:] == b'\0'
    )
    require(b'\0' not in prefix[:-1])
    token = prefix[:-1].decode('ascii')
    require(token in prefixes)
    rule = prefixes[token]
    ethernet, hook, padding = struct.unpack('!HBB', header)
    require(padding == 0 and ethernet == (0x0800 if family == socket.AF_INET else 0x86DD))
    require(hook == (1 if rule['hook'] == 'input' else 2) and rule['hook'] in ('input', 'forward'))
    seconds, microseconds = struct.unpack('!QQ', stamp)
    observed_ns = seconds * 10**9 + microseconds * 1000
    require(seconds > 0 and microseconds < MICROSECONDS_PER_SECOND and observed_ns <= 2**63 - 1)
    indices = {}
    for kind, name in ((4, 'in_ifindex'), (5, 'out_ifindex')):
        require(kind not in fields or len(fields[kind]) == UINT32_BYTES)
        indices[name] = struct.unpack('!I', fields[kind])[0] if kind in fields else None
        require(indices[name] is None or 1 <= indices[name] < 2**31)
    require(
        indices['in_ifindex'] is not None
        and (hook != FORWARD_HOOK or indices['out_ifindex'] is not None)
    )
    require(len(fields[12]) == UINT32_BYTES)
    return {
        'schema': 1,
        **tuple_fields(fields[9], family),
        **indices,
        'observed_ns': observed_ns,
        'kernel_sequence': struct.unpack('!I', fields[12])[0],
        'hook': rule['hook'],
        'rule_id': rule['id'],
        'revision': rule['revision'],
        'decision': 'drop',
        'scope': 'host-default-deny',
        'sampling': 'rate-limited',
    }


def decode(data: bytes, sender: tuple[int, int], prefixes: dict) -> list[dict]:
    """Decode one datagram only when recvmsg identifies the kernel as sender.

    The netlink header PID is not an authentication mechanism. The caller must
    supply the actual recvmsg peer; userspace peers are rejected even if their
    message header claims PID zero. Truncated datagrams must never be passed in.
    """
    require(sender == (0, 0) and isinstance(data, bytes) and 0 < len(data) <= MAX_DATAGRAM)
    result, offset, count = [], 0, 0
    while offset < len(data):
        require(offset + 16 <= len(data) and count < MAX_NETLINK_MESSAGES)
        length, kind, _flags, _sequence, _pid = struct.unpack_from('=IHHII', data, offset)
        require(
            NETLINK_HEADER_BYTES <= length <= len(data) - offset
            and align(length) <= len(data) - offset
        )
        if kind == MESSAGE:
            result.append(packet(data[offset + 16 : offset + length], prefixes))
        else:
            require(
                kind == NETLINK_DONE and length == NETLINK_ERROR_HEADER_BYTES
            )  # NFLOG multipart terminator.
            require(data[offset + 16 : offset + 20] == struct.pack('!BBH', 0, 0, GROUP))
        offset += align(length)
        count += 1
    return result
