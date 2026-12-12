"""Check leases on isolated Ethernet peers using the rendered Kea subnet options."""

import argparse
import ipaddress
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

BROADCAST = b'\xff' * 4
EMPTY = bytes(4)
COOKIE = b'\x63\x82\x53\x63'
IPV4 = 0x0800
DHCP_PORTS = (67, 68)
OFFER, ACK = 2, 5
HEADER = 240
MIN_FRAME = 42 + HEADER
MAC_LENGTH = 6
CHECKSUM_OFFSET = 10
END = 255


def require(condition: object, reason: str) -> None:
    """Do not emit private packet or subnet contents on failure."""
    if not condition:
        raise ValueError(reason)


def frame(
    mac: bytes,
    xid: bytes,
    options: bytes,
    renewal: tuple[bytes, bytes, bytes] | None = None,
) -> bytes:
    """Build a DHCPv4 broadcast or renewal on a dedicated unconfigured peer."""
    address, server, peer = renewal or (EMPTY, BROADCAST, b'\xff' * MAC_LENGTH)
    flags = 0x8000 if address == EMPTY else 0
    header = struct.pack('!BBBB4sHH4s12x16s192x', 1, 1, 6, 0, xid, 0, flags, address, mac)
    body = (header + COOKIE + options + bytes([55, 3, 1, 3, 6, 255])).ljust(300, b'\0')
    udp = struct.pack('!HHHH', 68, 67, 8 + len(body), 0) + body
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, address, server)
    checksum = sum(struct.unpack('!10H', ip))
    while checksum >> 16:
        checksum = (checksum & 0xFFFF) + (checksum >> 16)
    ip = ip[:CHECKSUM_OFFSET] + struct.pack('!H', checksum ^ 0xFFFF) + ip[CHECKSUM_OFFSET + 2 :]
    return peer + mac + struct.pack('!H', IPV4) + ip + udp


def decode(data: bytes) -> dict:
    """Reject truncated and duplicate DHCP options."""
    result = {}
    while data:
        code, data = data[0], data[1:]
        if code == END:
            return result
        if code:
            require(data and data[0] < len(data) and code not in result, 'Invalid DHCP option')
            result[code] = data[1 : data[0] + 1]
            data = data[data[0] + 1 :]
    msg = 'Missing end of DHCP options'
    raise ValueError(msg)


def reply(stream: socket.socket, xid: bytes, mac: bytes, expected: int) -> tuple:
    """Filter replies by client MAC and transaction identity."""
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        stream.settimeout(max(0.01, deadline - time.monotonic()))
        packet = stream.recv(4096)
        if len(packet) < MIN_FRAME or packet[12:14] != b'\x08\x00' or packet[14:15] != b'\x45':
            continue
        if packet[23:24] != b'\x11' or struct.unpack_from('!HH', packet, 34) != DHCP_PORTS:
            continue
        payload = packet[42:]
        if payload[4:8] != xid or payload[28:34] != mac:
            continue
        require(payload[0:1] == b'\x02' and payload[236:240] == COOKIE, 'Invalid DHCP response')
        options = decode(payload[HEADER:])
        require(options[53] == bytes([expected]), 'Unexpected DHCP response')
        return payload[16:20], options, packet[6:12]
    msg = 'No matching DHCP reply'
    raise TimeoutError(msg)


def validate(subnet: dict, address: bytes, options: dict) -> None:
    """Check the advertised router, DNS and membership in a dynamic lease pool."""
    configured = {item['name']: item['data'] for item in subnet['option-data']}
    for name, code in (('routers', 3), ('domain-name-servers', 6)):
        expected = b''.join(socket.inet_aton(item.strip()) for item in configured[name].split(','))
        require(options[code] == expected, 'Incorrect router or DNS server')
    pools = [entry['pool'].split('-') for entry in subnet['pools']]
    ip = ipaddress.IPv4Address(address)
    require(
        any(
            ipaddress.IPv4Address(lo.strip()) <= ip <= ipaddress.IPv4Address(hi.strip())
            for lo, hi in pools
        ),
        'Address outside configured dynamic pools',
    )


def exchange(interface: str, subnet: dict, prior: dict | None) -> dict:
    """Complete DORA or renew the retained lease without rediscovering the server."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(IPV4)) as stream:
        stream.bind((interface, IPV4))
        mac = stream.getsockname()[4]
        xid = os.urandom(4)
        require(len(mac) == MAC_LENGTH, 'Expected an Ethernet peer')
        request = bytes([53, 1, 3])
        if prior is None:
            stream.send(frame(mac, xid, bytes([53, 1, 1])))
            address, offer, peer = reply(stream, xid, mac, OFFER)
            validate(subnet, address, offer)
            server = offer[54]
            request += bytes([50, 4]) + address + bytes([54, 4]) + server
            stream.send(frame(mac, xid, request))
        else:
            address, server, peer = (
                bytes.fromhex(prior[key]) for key in ('address', 'server', 'peer')
            )
            stream.send(frame(mac, xid, request, (address, server, peer)))
        confirmed, options, _ = reply(stream, xid, mac, ACK)
        require(confirmed == address and options[54] == server, 'Lease or server changed')
        validate(subnet, confirmed, options)
        return {'address': address.hex(), 'server': server.hex(), 'peer': peer.hex()}


def main() -> None:
    """Use peer<ID> links in a disposable network namespace, with private lease storage."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kea', type=Path)
    parser.add_argument('leases', type=Path)
    parser.add_argument('--renew', action='store_true')
    args = parser.parse_args()
    previous = json.loads(args.leases.read_bytes()) if args.renew else {}
    leases = {}
    for subnet in json.loads(args.kea.read_bytes())['Dhcp4']['subnet4']:
        key = str(subnet['id'])
        leases[key] = exchange('peer' + key, subnet, previous[key] if args.renew else None)
        outcome = 'renewed' if args.renew else 'DORA verified'
        sys.stdout.write(f'subnet {key} {outcome}\n')
        sys.stdout.flush()
    require(leases and (not args.renew or leases == previous), 'Lease inventory changed')
    if not args.renew:
        with args.leases.open('x') as output:
            json.dump(leases, output)


if __name__ == '__main__':
    main()
