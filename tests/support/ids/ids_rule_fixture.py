"""Benign Ethernet PCAP with known directions, TCP flags, echo and ND."""

import collections
import ipaddress
import json
import socket
import struct
import subprocess
import time
from pathlib import Path

from lanrith.compiler import render as config
from lanrith.compiler.ids import ids
from tests.support.network.intent import minimal

FIXTURE_ALERT_SID = 1_000_001
NEIGHBOR_SOLICITATION = 135
IPV4_ADDRESS_BYTES = 4
CONTROL_PACKET_COUNT = 6


def checksum(data: bytes) -> int:
    """Compute the Internet checksum of the packet bytes, padding an odd final byte."""
    data += bytes(len(data) % 2)
    total = sum(word[0] for word in struct.iter_unpack('!H', data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return ~total & 65535


def frame(source: str, destination: str, proto: int, flag: int, sequence: int) -> bytes:
    """Encode a numbered IPv4 or IPv6 fixture frame for the IDS replay."""
    src, dst = (ipaddress.ip_address(a).packed for a in (source, destination))
    if proto == socket.IPPROTO_TCP:
        body = struct.pack('!HHIIBBHHH', 40000 + sequence, 22, 1, 0, 0x50, flag, 8192, 0, 0)
        offset = 16
    elif proto == socket.IPPROTO_UDP:
        body = struct.pack('!HHHH', 40000 + sequence, 9000, 8, 0)
        offset = 6
    else:
        if flag == NEIGHBOR_SOLICITATION:
            body = struct.pack('!BBHI16s', flag, 0, 0, 0, dst)
        else:
            body = struct.pack('!BBHHH', flag, 0, 0, 1234, sequence)
        offset = 2
    if len(src) == IPV4_ADDRESS_BYTES:
        pseudo = src + dst + struct.pack('!BBH', 0, proto, len(body))
        header = struct.pack(
            '!BBHHHBBH4s4s', 0x45, 0, 20 + len(body), sequence, 0, 64, proto, 0, src, dst
        )
        header = header[:10] + struct.pack('!H', checksum(header)) + header[12:]
        family = 0x0800
    else:
        pseudo = src + dst + struct.pack('!I3xB', len(body), proto)
        header = struct.pack('!IHBB16s16s', 6 << 28, len(body), proto, 255, src, dst)
        family = 0x86DD
    body = body[:offset] + struct.pack('!H', checksum(pseudo + body)) + body[offset + 2 :]
    return bytes.fromhex('020000000001020000000002') + struct.pack('!H', family) + header + body


def replay(work: Path) -> int:
    """Replay the fixture capture and verify its expected alerts and control traffic."""
    value = minimal()
    value['uplink']['ipv4'] = {'address': '192.0.2.1/24', 'gateway': '192.0.2.2'}
    value['uplink']['ipv6'] = {
        'address': '2001:db8:10::2/48',
        'gateway': '2001:db8:10::1',
        'downstream_prefix': '2001:db8:10::/48',
        'delivery': 'on_link',
    }
    value['networks']['home']['ipv6'] = {'subnet_id': 16, 'gua': True}
    value['networks']['home']['ipv6_delivery'] = 'local'
    value['observability'] = {'ids': {'enabled': True}}
    yaml = ids.render(config.normalize(value))['etc/suricata/lanrith.yaml']
    (work / 'rules.yaml').write_text(yaml)
    gateway, client6 = '2001:db8:10::1', '2001:db8:10:10::2'
    outside, client4 = '198.51.100.2', '192.168.10.2'
    cases = [
        (outside, client4, 6, 0x10),
        (client4, outside, 6, 2),
        (client6, gateway, 58, 128),
        (gateway, client6, 58, 135),
        ('192.168.10.3', client4, 6, 2),
        (outside, client4, 17, 0),
    ]
    for _ in range(8):
        cases.extend(
            [(outside, client4, 6, 2), (gateway, client6, 6, 0xC2), (gateway, client6, 58, 128)]
        )
    start = int(time.time())
    with (work / 'traffic.pcap').open('wb') as output:
        output.write(struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for seq, case in enumerate(cases):
            packet = frame(*case, seq)
            output.write(struct.pack('<IIII', start, seq * 1000, len(packet), len(packet)) + packet)
    subprocess.run(
        [
            '/usr/bin/suricata',
            '--runmode=single',
            '-c',
            str(work / 'rules.yaml'),
            '-l',
            str(work),
            '-r',
            str(work / 'traffic.pcap'),
            '--init-errors-fatal',
        ],
        check=True,
    )
    rows = [
        row
        for row in map(json.loads, (work / 'eve.json').read_text().splitlines())
        if row['event_type'] == 'alert'
    ]
    if collections.Counter(row['alert']['signature_id'] for row in rows) != {
        1000001: 6,
        1000002: 6,
    }:
        raise AssertionError(rows)
    if {row['ip_v'] for row in rows if row['alert']['signature_id'] == FIXTURE_ALERT_SID} != {4, 6}:
        message = 'Replay did not exercise both address families.'
        raise AssertionError(message)
    if not all(row['pcap_cnt'] > CONTROL_PACKET_COUNT for row in rows):
        message = 'An alert was raised for a control packet.'
        raise AssertionError(message)
    return len(cases)
