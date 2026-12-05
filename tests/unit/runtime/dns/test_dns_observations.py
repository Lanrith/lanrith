"""Verify bounded DNS event decoding and observation spooling."""

import json
import os
import socket
import struct
import tempfile
import unittest
from collections.abc import Iterable
from pathlib import Path
from unittest.mock import patch

from lanrith.runtime.observations import dns_metadata as wire
from lanrith.runtime.observations import dns_observations_runtime as runtime

MAX_SINGLE_BYTE_VARINT = 127
WIRE_FIXED32 = 5


NOW = 1793500000 * 10**9


def integer(value: int) -> bytes:
    """Encode an integer in protobuf varint format."""
    result = b''
    while value > MAX_SINGLE_BYTE_VARINT:
        result += bytes([(value & 127) | 128])
        value >>= 7
    return result + bytes([value])


def proto(fields: Iterable[tuple[int, int, int | bytes]]) -> bytes:
    """Serialize the fixture fields with their protobuf tags and wire types."""
    result = b''
    for number, kind, value in fields:
        result += integer(number * 8 + kind)
        result += (
            integer(value)
            if kind == 0
            else (struct.pack('<I', value) if kind == WIRE_FIXED32 else integer(len(value)) + value)
        )
    return result


def dns(*, response: bool = True, txt: bool = False, ipv6: bool = False) -> bytes:
    """Generate a DNS question or response for the selected fixture address family."""
    question = b'\x06answer\x07example\0' + struct.pack('!HH', 16 if txt else 28 if ipv6 else 1, 1)
    header = struct.pack('!6H', 1234, 0x8180 if response else 0x0100, 1, int(response), 0, 0)
    data = (
        b'PRIVATE-TXT-PAYLOAD'
        if txt
        else socket.inet_pton(socket.AF_INET6, '2001:db8::7')
        if ipv6
        else b'\xcb\x00\x71\x07'
    )
    return (
        header
        + question
        + (
            b'\xc0\x0c'
            + struct.pack('!HHIH', 16 if txt else 28 if ipv6 else 1, 1, 120, len(data))
            + data
            if response
            else b''
        )
    )


def frame(
    *,
    response: bool = True,
    txt: bool = False,
    ipv6: bool = False,
    fields: list[tuple[int, int, int | bytes]] | None = None,
) -> bytes:
    """Wrap the selected DNS message and observation fields in a dnstap frame."""
    value = (
        fields
        if fields is not None
        else [
            (1, 0, 6 if response else 5),
            (2, 0, 2 if ipv6 else 1),
            (3, 0, 1),
            (
                4,
                2,
                socket.inet_pton(socket.AF_INET6, '2001:db8::2') if ipv6 else b'\xc0\x00\x02\x02',
            ),
            (6, 0, 20000),
            (8, 0, NOW // 10**9),
            (9, 5, 1000000),
            *([(12, 0, NOW // 10**9), (13, 5, 2000000)] if response else []),
            (14 if response else 10, 2, dns(response=response, txt=txt, ipv6=ipv6)),
        ]
    )
    return proto([(15, 0, 1), (14, 2, proto(value))])


class DnsMetadataTests(unittest.TestCase):
    """Decode bounded DNS metadata and verify message identity and timestamps."""

    def test_query_response_ipv4_ipv6_identity_and_time(self) -> None:
        """Decode IPv4 and IPv6 query and response identity and timestamps."""
        for ipv6 in (False, True):
            query = wire.normalize(frame(response=False, ipv6=ipv6), now_ns=NOW)
            response = wire.normalize(frame(ipv6=ipv6), now_ns=NOW)

            self.assertEqual(query['transaction'], response['transaction'])
            self.assertEqual(response['query'], 'answer.example')
            self.assertEqual(response['latency_ms'], 1.0)
            self.assertEqual(response['observed_ns'], NOW + 2000000)
            self.assertEqual(query['query_observed_ns'], NOW + 1000000)
            self.assertEqual(response['query_observed_ns'], query['query_observed_ns'])
            self.assertEqual(query['result'], 'UNOBSERVED_RESPONSE')
            self.assertEqual(response['result'], 'NOERROR')
            self.assertEqual(
                response['answer_records'][0]['value'], '2001:db8::7' if ipv6 else '203.0.113.7'
            )

    def test_wire_txt_and_identity_are_not_exported(self) -> None:
        """Wire txt and identity are not exported."""
        result = wire.normalize(frame(txt=True), now_ns=NOW)

        self.assertEqual(result['answer_records'], [])
        self.assertTrue(result['answers_omitted'])
        self.assertNotIn('PRIVATE', json.dumps(result))
        self.assertNotIn('wire', result)
        for kind in (1, 2, 3, 4, 7, 8, 9, 10):
            self.assertIsNone(wire.normalize(frame(fields=[(1, 0, kind)]), now_ns=NOW))

    def test_malformed_protobuf_wire_dns_and_stale_times(self) -> None:
        """Reject malformed protobuf, invalid DNS messages and stale observation times."""
        invalid = [
            b'\x80',
            b'\x80' * 10 + b'\0',
            b'\0',
            b'\x0b',
            b'\x0a\x08x',
            proto([(15, 0, 1), (15, 0, 1)]),
            proto([(15, 2, b'1')]),
            proto([(15, 0, 1), (14, 2, proto([(1, 2, b'6')]))]),
            b'x' * (wire.FRAME_LIMIT + 1),
        ]
        for value in invalid:
            with self.subTest(value=value[:20]), self.assertRaises(ValueError):
                wire.normalize(value, now_ns=NOW)
        for now in (NOW - 6 * 10**9, NOW + 7000 * 10**9):
            with self.assertRaises(ValueError):
                wire.normalize(frame(), now_ns=now)
        for value in (
            dns()[:11],
            dns() + b'x',
            dns()[:12] + b'\xc0\x0c' + dns()[14:],
            dns()[:12] + b'\xc0\xff' + dns()[14:],
        ):
            with self.subTest(value=value[:20]), self.assertRaises(ValueError):
                wire.message(value, response=True)
        with self.assertRaises(ValueError):
            wire.message(dns(response=False), response=True)

    def test_dnstap_family_transport_port_and_nanosecond_bounds(self) -> None:
        """Enforce dnstap family, transport, port and nanosecond limits."""
        original = wire.protobuf(wire.field(wire.protobuf(frame()), 14, 2))
        for number, kind, value in (
            (2, 0, 2),
            (3, 0, 3),
            (6, 0, 0),
            (6, 0, 65536),
            (4, 2, b'bad'),
            (9, 5, 10**9),
            (13, 5, 10**9),
            (12, 2, b'wrong-wire'),
        ):
            changed = {**original, number: (kind, value)}

            payload = frame(
                fields=[(key, wire_type, item) for key, (wire_type, item) in changed.items()]
            )

            with self.subTest(number=number, value=value), self.assertRaises(ValueError):
                wire.normalize(payload, now_ns=NOW)

    def test_ready_start_fragmentation_stop_and_invalid_order(self) -> None:
        """Ready start fragmentation stop and invalid order."""
        payload = frame()
        raw = (
            wire.control(4)
            + wire.control(2)
            + struct.pack('!I', len(payload))
            + payload
            + wire.control(3, content=False)
        )
        stream, frames, replies = wire.FrameStream(), [], []
        for byte in raw:
            found, reply = stream.feed(bytes([byte]))
            frames += found
            replies += reply
        self.assertEqual(frames, [payload])
        self.assertEqual(replies, [wire.control(1), wire.control(5, content=False)])
        self.assertEqual(stream.state, 'finished')
        for raw in (
            wire.control(2),
            wire.control(3, content=False),
            struct.pack('!I', 1) + b'x',
            wire.control(4) + wire.control(4),
            struct.pack('!I', wire.FRAME_LIMIT + 1),
            struct.pack('!II', 0, 513),
            b'x' * (2 * wire.FRAME_LIMIT + 1),
        ):
            with self.subTest(raw=raw[:20]), self.assertRaises(ValueError):
                wire.FrameStream().feed(raw)


@unittest.skipUnless(os.geteuid() == 0, 'Spool custody needs isolated root.')
class DnsSpoolTests(unittest.TestCase):
    """Check DNS spool rotation, capacity and counters across process restarts."""

    def setUp(self) -> None:
        """Create a temporary DNS observation spool with the expected directory permissions."""
        self.temporary = tempfile.TemporaryDirectory(prefix='dns-spool-test.', dir='/run')
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name)
        self.path.chmod(0o750)

    def spool(self) -> runtime.Spool:
        """Open the fixture spool with the current kernel boot identity."""
        return runtime.Spool(self.path, boot=Path('/proc/sys/kernel/random/boot_id'))

    def test_rotation_bounds_restarts_and_exact_overwrites(self) -> None:
        """Bound spool rotation and account for overwritten records across restarts."""
        with patch.object(runtime, 'LIMIT', 1024), patch.object(runtime, 'LINE', 1024):
            spool = self.spool()
            for count in range(30):
                spool.append({'fixture_index': count, 'padding': 'x' * 250})
            spool.health()

            self.assertEqual(spool.counters['emitted'], 30)

            remaining = sum(
                len((self.path / name).read_bytes().splitlines()) for name in spool.counts
            )

            self.assertEqual(spool.counters['overwritten'], 30 - remaining)
            self.assertLessEqual(
                sum(path.stat().st_size for path in self.path.glob('events*')), 3 * 1024
            )
            previous = spool.epoch
            restarted = self.spool()

            self.assertNotEqual(previous, restarted.epoch)
            self.assertEqual(restarted.counters['emitted'], 0)
            self.assertEqual(restarted.counts, spool.counts)

    def test_custody_rejects_links_extra_files_and_wrong_modes(self) -> None:
        """Custody rejects links extra files and wrong modes."""
        file = self.path / 'events.jsonl'
        file.symlink_to('/etc/passwd')

        with self.assertRaises((ValueError, OSError)):
            self.spool()
        file.unlink()
        file.write_text('{}\n')
        file.chmod(0o644)

        with self.assertRaises(ValueError):
            self.spool()
        file.chmod(0o640)
        alias = self.path / 'events.jsonl.1'
        os.link(file, alias)

        with self.assertRaises(ValueError):
            self.spool()
        alias.unlink()
        (self.path / 'unexpected').write_text('no adoption')

        with self.assertRaises(ValueError):
            self.spool()

    def test_partial_write_repair_and_record_bound(self) -> None:
        """Repair a partial spool write and enforce the per-record bound."""
        file = self.path / 'events.jsonl'
        file.write_bytes(b'{}\npartial')
        file.chmod(0o640)
        spool = self.spool()

        self.assertEqual(file.read_bytes(), b'{}\n')
        with patch.object(runtime.os, 'write', return_value=2), self.assertRaises(OSError):
            spool.append({'fixture_index': 1})
        self.assertEqual(file.read_bytes(), b'{}\n')
        spool.append(
            {'fixture_index': 2, 'sequence': 99, 'producer_epoch': 'forged', 'boot_id': 'forged'}
        )
        written = file.read_bytes()

        self.assertEqual(
            json.loads(written.splitlines()[-1]),
            {
                'fixture_index': 2,
                'sequence': 1,
                'producer_epoch': spool.epoch,
                'boot_id': spool.boot,
            },
        )
        spool.append({'too_big': 'x' * runtime.LINE})

        self.assertEqual(spool.counters['rejected'], 1)
        self.assertEqual(file.read_bytes(), written)


if __name__ == '__main__':
    unittest.main()
