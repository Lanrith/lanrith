"""Kernel identity, bounded tuples and logging/drop separation."""

import ipaddress
import json
import socket
import struct
import unittest
from typing import NamedTuple
from unittest.mock import Mock, patch

from lanrith.compiler import render as config
from lanrith.compiler.firewall.instrumentation import instrument
from lanrith.runtime.observations import firewall_metadata as wire
from tests.support.network.intent import minimal

RULE = {'hook': 'forward', 'id': 'native-default-drop:' + 'a' * 24, 'revision': 'a' * 64}
PREFIXES = {'LN_D1_SYNTHETIC_F': RULE}


def attribute(kind: int, value: bytes) -> bytes:
    """Encode and align a netlink fixture attribute."""
    length = 4 + len(value)
    return struct.pack('=HH', length, kind) + value + b'\0' * (wire.align(length) - length)


def ip_packet(
    family: int = 4, protocol: int = 17, *, fragment: bool = False, extensions: bool = False
) -> bytes:
    """Construct a synthetic IP packet with the requested family and transport."""
    if protocol == socket.IPPROTO_UDP:
        transport = struct.pack('!HHHH', 12345, 54321, 8 + 7, 0) + b'PRIVATE'
    elif protocol == socket.IPPROTO_TCP:
        transport = struct.pack('!HHIIBBHHH', 12345, 54321, 0, 0, 0x50, 2, 65535, 0, 0) + b'PRIVATE'
    else:
        transport = bytes([8 if family == wire.IPV4 else 128, 0]) + b'\0' * 6 + b'PRIVATE'
    if family == wire.IPV4:
        return (
            struct.pack(
                '!BBHHHBBH4s4s',
                0x45,
                0,
                20 + len(transport),
                1,
                0x2000 if fragment else 0x4000,
                64,
                protocol,
                0,
                ipaddress.ip_address('192.0.2.2').packed,
                ipaddress.ip_address('198.51.100.2').packed,
            )
            + transport
        )
    first = 44 if fragment else 0 if extensions else protocol
    ext = bytes([protocol, 0]) + b'\0' * 6 if fragment or extensions else b''
    return (
        struct.pack(
            '!IHBB16s16s',
            6 << 28,
            len(ext) + len(transport),
            first,
            64,
            ipaddress.ip_address('2001:db8::2').packed,
            ipaddress.ip_address('2001:db8:1::2').packed,
        )
        + ext
        + transport
    )


class LogMetadata(NamedTuple):
    """Netfilter log prefix and hook reported by the synthetic kernel message."""

    prefix: str = 'LN_D1_SYNTHETIC_F'
    hook: int = 2


_LOG_METADATA_DEFAULTS = LogMetadata()


def frame(
    family: int = 4,
    protocol: int = 17,
    *,
    metadata: LogMetadata = _LOG_METADATA_DEFAULTS,
    attrs: list[tuple[int, bytes]] | None = None,
    payload: bytes | None = None,
) -> bytes:
    """Wrap the fixture packet in a netfilter log message with the selected hook."""
    body = struct.pack('!BBH', 2 if family == wire.IPV4 else 10, 0, wire.GROUP)
    values = (
        attrs
        if attrs is not None
        else [
            (1, struct.pack('!HBB', 0x0800 if family == wire.IPV4 else 0x86DD, metadata.hook, 0)),
            (3, struct.pack('!QQ', 1793500000, 123456)),
            (4, struct.pack('!I', 3)),
            (5, struct.pack('!I', 4)),
            (9, payload if payload is not None else ip_packet(family, protocol)),
            (10, metadata.prefix.encode() + b'\0'),
            (12, struct.pack('!I', 0)),
        ]
    )
    body += b''.join(attribute(kind, value) for kind, value in values)
    length = 16 + len(body)
    return (
        struct.pack('=IHHII', length, wire.MESSAGE, 0, 0, 0)
        + body
        + b'\0' * (wire.align(length) - length)
    )


class FirewallMetadataTests(unittest.TestCase):
    """Check kernel acknowledgments, tuple bounds and firewall event metadata."""

    def test_startup_accepts_the_kernel_ack_after_an_early_packet(self) -> None:
        """Startup accepts the kernel ack after an early packet."""
        source = Mock()
        source.getsockname.return_value = (20000, 0)

        ack = struct.pack('=IHHIIi', 20, 2, 0, 1, 20000, 0)
        source.recvmsg.side_effect = [(frame(), [], 0, (0, 0)), (ack, [], 0, (0, 0))]
        with patch.object(wire.socket, 'socket', return_value=source):
            self.assertIs(wire.kernel_listener(), source)

        self.assertEqual(source.recvmsg.call_count, 2)
        source.close.assert_not_called()

    def test_failed_or_untrusted_ack_closes_only_the_new_socket(self) -> None:
        """Close only the new socket after a failed or untrusted acknowledgement."""
        ack = struct.pack('=IHHIIi', 20, 2, 0, 1, 20000, 0)
        denied = struct.pack('=IHHIIi', 20, 2, 0, 1, 20000, -1)
        for response in (
            (ack, [], 0, (1234, 0)),
            (ack, [], wire.socket.MSG_TRUNC, (0, 0)),
            (denied, [], 0, (0, 0)),
            (b'bad', [], 0, (0, 0)),
        ):
            source = Mock()
            source.getsockname.return_value = (20000, 0)
            source.recvmsg.return_value = response

            with (
                self.subTest(response=response),
                patch.object(wire.socket, 'socket', return_value=source),
                self.assertRaises((ValueError, OSError)),
            ):
                wire.kernel_listener()
            source.close.assert_called_once()

    def test_both_families_and_three_protocols_export_no_payload_or_extra_attributes(self) -> None:
        """Export only the expected metadata across both IP families and three transports."""
        for family in (4, 6):
            for protocol, name in (
                (6, 'tcp'),
                (17, 'udp'),
                (1 if family == wire.IPV4 else 58, 'icmp' if family == wire.IPV4 else 'icmpv6'),
            ):
                with self.subTest(family=family, protocol=protocol):
                    (row,) = wire.decode(frame(family, protocol), (0, 0), PREFIXES)

                    self.assertEqual(
                        (row['family'], row['protocol'], row['decision']), (family, name, 'drop')
                    )
                    self.assertEqual(row['observed_ns'], 1793500000123456000)
                    self.assertEqual(row['rule_id'], RULE['id'])
                    self.assertNotIn('PRIVATE', json.dumps(row))
                    self.assertNotIn('payload', row)
                    self.assertEqual(row['source_port'], 12345 if protocol in (6, 17) else None)

    def test_userspace_sender_cannot_claim_kernel_identity_in_the_header(self) -> None:
        """Userspace sender cannot claim kernel identity in the header."""
        data = frame()

        self.assertEqual(struct.unpack_from('=I', data, 12)[0], 0)
        for peer in ((1234, 0), (0, 1), (1234, 1)):
            with self.subTest(peer=peer), self.assertRaises(ValueError):
                wire.decode(data, peer, PREFIXES)

    def test_wrong_prefix_or_hook_cannot_become_a_default_deny_claim(self) -> None:
        """Wrong prefix or hook cannot become a default deny claim."""
        for changes in ({'prefix': 'LN_D1_OTHER_F'}, {'hook': 1}, {'hook': 0}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                wire.decode(frame(metadata=LogMetadata(**changes)), (0, 0), PREFIXES)

    def test_fragments_encryption_and_truncated_transport_are_rejected(self) -> None:
        """Fragments encryption and truncated transport are rejected."""
        for family in (4, 6):
            for data in (
                ip_packet(family, fragment=True),
                ip_packet(family, 50),
                ip_packet(family)[: 25 if family == wire.IPV4 else 45],
            ):
                with self.subTest(family=family), self.assertRaises(ValueError):
                    wire.tuple_fields(data, 2 if family == wire.IPV4 else 10)

    def test_bounded_ipv6_extension_header_preserves_the_real_transport(self) -> None:
        """Bounded IPv6 extension header preserves the real transport."""
        row = wire.tuple_fields(ip_packet(6, extensions=True), 10)

        self.assertEqual((row['protocol'], row['source_port']), ('udp', 12345))
        data = bytearray(ip_packet(6, extensions=True))
        data[41] = 255

        with self.assertRaises(ValueError):
            wire.tuple_fields(bytes(data), 10)

    def test_duplicate_missing_nested_and_overlong_attributes_are_rejected(self) -> None:
        """Duplicate missing nested and overlong attributes are rejected."""
        for value in (
            attribute(4, b'abcd') * 2,
            b'\xff\xff\x01\x00',
            attribute(0x8004, b'abcd'),
            b'\0',
            b''.join(attribute(i, b'') for i in range(33)),
        ):
            with self.subTest(length=len(value)), self.assertRaises(ValueError):
                wire.attributes(value)
        with self.assertRaises(ValueError):
            wire.decode(frame(attrs=[(1, b'abcd')]), (0, 0), PREFIXES)

    def test_netlink_bounds_control_messages_and_multipart_group_are_checked(self) -> None:
        """Netlink bounds control messages and multipart group are checked."""
        done = struct.pack('=IHHII', 20, 3, 0, 0, 0) + struct.pack('!BBH', 0, 0, wire.GROUP)

        self.assertEqual(len(wire.decode(frame() + done, (0, 0), PREFIXES)), 1)
        for data in (
            b'',
            frame()[:-1],
            frame() + b'\0',
            frame() * 129,
            frame() + done[:-2] + b'\0\0',
        ):
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                wire.decode(data, (0, 0), PREFIXES)

    def test_generated_rules_have_stable_identity_and_unconditional_drop_after_sampling(
        self,
    ) -> None:
        """Generated rules have stable identity and unconditional drop after sampling."""
        value = minimal()
        value['access'] = {
            'default': 'deny',
            'rules': [
                {
                    'action': 'deny',
                    'from': 'home',
                    'to': 'uplink',
                    'protocol': 'udp',
                    'ports': [54321],
                },
                {
                    'action': 'allow',
                    'from': 'home',
                    'to': 'uplink',
                    'protocol': 'udp',
                    'ports': [23456],
                },
            ],
        }
        for backend in ('tun', 'legacy'):
            with self.subTest(backend=backend):
                original = config.render(value, access_backend=backend)['etc/nftables.conf']
                result, manifest = instrument(original)

                self.assertEqual(instrument(original), (result, manifest))
                restored, chain, observed = [], None, []
                for index, line in enumerate(result.splitlines()):
                    if line.startswith(' chain '):
                        chain = line.split()[1]
                    if 'LN_D1_' in line:
                        observed.append(chain)

                        self.assertIn('limit rate 8/second burst 16 packets log ', line)
                        self.assertNotIn('drop', line)
                        self.assertEqual(result.splitlines()[index + 1], '  counter drop')
                    elif line == '  counter drop':
                        if chain == 'tp_access':
                            restored.append('  drop')
                    else:
                        restored.append(line)
                self.assertEqual('\n'.join(restored) + '\n', original)
                self.assertEqual(
                    set(observed), {'input', 'tp_access' if backend == 'tun' else 'forward'}
                )
                self.assertEqual(len(manifest['prefixes']), 2)
                with self.assertRaises(ValueError):
                    instrument(result)

    def test_tun_observation_requires_the_generated_final_default_drop(self) -> None:
        """TUN observation requires the generated final default drop."""
        original = config.render(minimal())['etc/nftables.conf']
        start = original.index(' chain tp_access {')
        end = original.index('\n }', start)
        for text in (
            original.replace('  goto tp_access\n', ''),
            original.replace(' chain tp_access {', ' chain tp_access {\n chain tp_access {'),
            original[: end - 7] + '  accept' + original[end:],
        ):
            with self.subTest(text=text[start:end]), self.assertRaises(ValueError):
                instrument(text)

    def test_replaced_or_ambiguous_tables_are_rejected(self) -> None:
        """Replaced or ambiguous tables are rejected."""
        original = config.render(minimal())['etc/nftables.conf']
        for text in (
            'table inet arbitrary {}\n',
            original.replace('policy drop;', 'policy accept;'),
            original + 'table inet lanrith {\n}\n',
            original.replace(' chain input {', ' chain other {'),
        ):
            with self.subTest(length=len(text)), self.assertRaises(ValueError):
                instrument(text)

    def test_valid_interface_name_does_not_become_a_reserved_logging_statement(self) -> None:
        """Valid interface name does not become a reserved logging statement."""
        value = minimal()
        value['hardware']['interfaces']['lan']['name'] = 'LN_D1_lan'
        original = config.render(value)['etc/nftables.conf']
        observed, contract = instrument(original)

        self.assertIn('iifname "LN_D1_lan"', observed)
        self.assertEqual(len(contract['prefixes']), 2)


if __name__ == '__main__':
    unittest.main()
