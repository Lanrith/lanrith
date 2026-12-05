"""Bounded dnstap/Frame Streams decoding; retain no DNS wire or TXT payloads.

Field numbers follow the CC0 dnstap.proto specification. Only the client edge
is exported; resolver and forwarder copies cannot become duplicate observations.
"""

import hashlib
import ipaddress
import struct

DNSTAP_CLIENT_QUERY = 5
DNSTAP_CLIENT_RESPONSE = 6
QUERY_SECONDS_FIELD = 8


FINAL_VARINT_SHIFT = 63
VARINT_CONTINUATION_BIT = 128
MAX_PROTOBUF_FIELDS = 64
WIRE_LENGTH_DELIMITED = 2
WIRE_FIXED32 = 5
DNS_POINTER_MASK = 0xC0
MAX_DNS_NAME_LENGTH = 254
DNS_HEADER_BYTES = 12
MAX_DNS_MESSAGE_BYTES = 65_535
MAX_RESOURCE_RECORDS = 192
MAX_REPORTED_RECORDS = 16
IPV4_ADDRESS_BYTES = 4
RR_AAAA = 28
IPV6_ADDRESS_BYTES = 16
RR_MX = 15
MIN_MX_RDATA_BYTES = 3
RR_OPT = 41
IPV4 = 4
MAX_PORT = 65_535
FRAME_LENGTH_BYTES = 4
CONTROL_HEADER_BYTES = 8
MAX_CONTROL_FRAME_BYTES = 512


FRAME_LIMIT = 131072
CONTENT = b'protobuf:dnstap.Dnstap'
TYPES = {
    1: 'A',
    2: 'NS',
    5: 'CNAME',
    6: 'SOA',
    12: 'PTR',
    15: 'MX',
    16: 'TXT',
    28: 'AAAA',
    33: 'SRV',
    64: 'SVCB',
    65: 'HTTPS',
}
RCODES = {0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED'}


def varint(data: bytes, offset: int) -> tuple:
    """Decode a bounded protobuf integer and return the next byte offset."""
    value = 0
    for shift in range(0, 70, 7):
        if offset == len(data):
            msg = 'Truncated protobuf integer.'
            raise ValueError(msg)
        byte = data[offset]
        offset += 1
        if shift == FINAL_VARINT_SHIFT and byte > 1:
            msg = 'Protobuf integer overflow.'
            raise ValueError(msg)
        value |= (byte & 127) << shift
        if byte < VARINT_CONTINUATION_BIT:
            return value, offset
    msg = 'Protobuf integer overflow.'
    raise ValueError(msg)


def protobuf(data: bytes) -> dict[int, tuple[int, int | bytes]]:
    """Parse the supported protobuf wire types within a dnstap frame."""
    if not isinstance(data, bytes) or len(data) > FRAME_LIMIT:
        msg = 'Protobuf frame bound.'
        raise ValueError(msg)
    result, offset = {}, 0
    while offset < len(data):
        if len(result) == MAX_PROTOBUF_FIELDS:
            msg = 'Protobuf field count bound.'
            raise ValueError(msg)
        key, offset = varint(data, offset)
        field, wire = key >> 3, key & 7
        if not 1 <= field < 1 << 29 or field in result:
            msg = 'Ambiguous protobuf field.'
            raise ValueError(msg)
        if wire == 0:
            value, offset = varint(data, offset)
        else:
            if wire == WIRE_LENGTH_DELIMITED:
                size, offset = varint(data, offset)
            elif wire in (1, 5):
                size = 8 if wire == 1 else 4
            else:
                msg = 'Unsupported protobuf field type.'
                raise ValueError(msg)
            if size > len(data) - offset:
                msg = 'Truncated protobuf field.'
                raise ValueError(msg)
            value = data[offset : offset + size]
            offset += size
            if wire == WIRE_FIXED32:
                value = struct.unpack('<I', value)[0]
        result[field] = (wire, value)
    return result


def field(
    value: dict[int, tuple[int, int | bytes]], number: int, wire: int, default: int | None = None
) -> int | bytes:
    """Read a protobuf field with the expected wire type or its supplied default."""
    if number not in value:
        if default is None:
            msg = 'Missing dnstap field.'
            raise ValueError(msg)
        return default
    actual, result = value[number]
    if actual != wire:
        msg = 'Incorrect dnstap field type.'
        raise ValueError(msg)
    return result


def name(data: bytes, offset: int) -> tuple:
    """Decode a DNS name and validate the bounds of compressed label references."""
    labels, seen, end, length = [], set(), None, 0
    for _ in range(128):
        if offset >= len(data) or offset in seen:
            msg = 'DNS compression cycle or truncation.'
            raise ValueError(msg)
        seen.add(offset)
        size = data[offset]
        offset += 1
        if size & DNS_POINTER_MASK == DNS_POINTER_MASK:
            if offset >= len(data):
                msg = 'Truncated DNS pointer.'
                raise ValueError(msg)
            target = ((size & 63) << 8) | data[offset]
            if target >= offset - 1:
                msg = 'DNS pointer must refer to prior data.'
                raise ValueError(msg)
            if end is None:
                end = offset + 1
            offset = target
            continue
        if size & DNS_POINTER_MASK or offset + size > len(data):
            msg = 'Invalid DNS label.'
            raise ValueError(msg)
        if not size:
            return '.'.join(labels) or '.', end if end is not None else offset
        length += size + 1
        if length > MAX_DNS_NAME_LENGTH:
            msg = 'DNS name bound.'
            raise ValueError(msg)
        # Escaped ASCII presentation cannot insert controls into logs or JSON.
        labels.append(
            ''.join(
                chr(c) if ord('!') <= c <= ord('~') and c not in (46, 92) else f'\\{c:03d}'
                for c in data[offset : offset + size]
            )
        )
        offset += size
    msg = 'DNS compression depth bound.'
    raise ValueError(msg)


def _answer_value(data: bytes, rrtype: int, offset: int, end: int) -> str | None:
    size = end - offset
    if (rrtype == 1 and size == IPV4_ADDRESS_BYTES) or (
        rrtype == RR_AAAA and size == IPV6_ADDRESS_BYTES
    ):
        return str(ipaddress.ip_address(data[offset:end]))
    if rrtype in (2, 5, 12) or (rrtype == RR_MX and size >= MIN_MX_RDATA_BYTES):
        target, consumed = name(data, offset + (2 if rrtype == RR_MX else 0))
        if consumed != end:
            msg = 'DNS name RDATA length differs.'
            raise ValueError(msg)
        return (
            str(struct.unpack_from('!H', data, offset)[0]) + ' ' if rrtype == RR_MX else ''
        ) + target
    return None


def _question(data: bytes) -> tuple[str, int, int]:
    query, offset = name(data, 12)
    if offset + 4 > len(data):
        msg = 'Truncated DNS question.'
        raise ValueError(msg)
    kind, qclass = struct.unpack_from('!HH', data, offset)
    offset += 4
    if qclass != 1:
        msg = 'Unsupported DNS question class.'
        raise ValueError(msg)
    return query, kind, offset


def message(data: bytes, *, response: bool) -> dict:
    """Extract the query and result metadata from a DNS message."""
    if not isinstance(data, bytes) or not DNS_HEADER_BYTES <= len(data) <= MAX_DNS_MESSAGE_BYTES:
        msg = 'DNS message bound.'
        raise ValueError(msg)
    _, flags, qd, an, ns, ar = struct.unpack('!6H', data[:12])
    if (
        bool(flags & 0x8000) != response
        or flags & 0x7800
        or qd != 1
        or an + ns + ar > MAX_RESOURCE_RECORDS
    ):
        msg = 'Unsupported DNS message.'
        raise ValueError(msg)
    query, kind, offset = _question(data)
    records, rcode = [], flags & 15
    for index in range(an + ns + ar):
        owner, offset = name(data, offset)
        if offset + 10 > len(data):
            msg = 'Truncated DNS record.'
            raise ValueError(msg)
        rrtype, rrclass, ttl, size = struct.unpack_from('!HHIH', data, offset)
        offset += 10
        end = offset + size
        if end > len(data):
            msg = 'Truncated DNS RDATA.'
            raise ValueError(msg)
        answer = None
        if response and index < an and rrclass == 1 and len(records) < MAX_REPORTED_RECORDS:
            answer = _answer_value(data, rrtype, offset, end)
        if answer is not None:
            records.append({'name': owner, 'type': TYPES[rrtype], 'value': answer, 'ttl': ttl})
        if response and index >= an + ns and rrtype == RR_OPT:
            rcode |= (ttl >> 24) << 4
        offset = end
    if offset != len(data):
        msg = 'Unexpected trailing DNS data.'
        raise ValueError(msg)
    return {
        'query': query,
        'type': TYPES.get(kind, str(kind)),
        'result': RCODES.get(rcode, str(rcode)) if response else 'UNOBSERVED_RESPONSE',
        'answer_records': records,
        'answer_count': an,
        'answers_omitted': len(records) < an,
    }


def normalize(frame: bytes, *, now_ns: int) -> dict | None:
    """Convert a supported dnstap message into a DNS observation."""
    envelope = protobuf(frame)
    if field(envelope, 15, 0) != 1:
        return None
    value = protobuf(field(envelope, 14, 2))
    phase = field(value, 1, 0)
    if phase not in (DNSTAP_CLIENT_QUERY, DNSTAP_CLIENT_RESPONSE):
        return None
    family, protocol = field(value, 2, 0), field(value, 3, 0)
    address = ipaddress.ip_address(field(value, 4, 2))
    port = field(value, 6, 0)
    if family != (1 if address.version == IPV4 else 2):
        msg = 'dnstap address family differs.'
        raise ValueError(msg)
    if protocol not in (1, 2) or not 1 <= port <= MAX_PORT:
        msg = 'dnstap client transport differs.'
        raise ValueError(msg)
    response = phase == DNSTAP_CLIENT_RESPONSE
    raw = field(value, 14 if response else 10, 2)
    seconds = field(value, 12 if response else QUERY_SECONDS_FIELD, 0)
    nanoseconds = field(value, 13 if response else 9, 5, 0)
    observed = seconds * 10**9 + nanoseconds
    if nanoseconds >= 10**9 or not now_ns - 6900 * 10**9 <= observed <= now_ns + 5 * 10**9:
        msg = 'dnstap timestamp bound.'
        raise ValueError(msg)
    result = message(raw, response=response)
    # Only identifiers/metadata cross this boundary, never packet bytes.
    transaction = repr(
        (str(address), port, protocol, raw[:2], result['query'].lower(), result['type'])
    ).encode()
    result.update(
        schema=1,
        phase='response' if response else 'query',
        observed_ns=observed,
        client_ip=str(address),
        client_port=port,
        protocol='udp' if protocol == 1 else 'tcp',
        transaction=hashlib.sha256(transaction).hexdigest(),
        latency_ms=None,
        query_observed_ns=observed if not response else None,
    )
    if response and QUERY_SECONDS_FIELD in value:
        query_nanoseconds = field(value, 9, 5, 0)
        if query_nanoseconds >= 10**9:
            msg = 'dnstap query timestamp bound.'
            raise ValueError(msg)
        started = field(value, QUERY_SECONDS_FIELD, 0) * 10**9 + query_nanoseconds
        if 0 <= observed - started <= 300 * 10**9:
            result['latency_ms'] = (observed - started) / 10**6
            result['query_observed_ns'] = started
    return result


def control(kind: int, *, content: bool = True) -> bytes:
    """Encode a Frame Streams control message."""
    body = struct.pack('!I', kind)
    if content:
        body += struct.pack('!II', 1, len(CONTENT)) + CONTENT
    return struct.pack('!II', 0, len(body)) + body


class FrameStream:
    """A single strict READY -> START -> STOP bidirectional stream."""

    def __init__(self) -> None:
        """Start with an empty buffer for partial frames."""
        self.buffer = bytearray()
        self.state = 'ready'

    def _handle_control(self, body: bytes, replies: list[bytes]) -> None:
        if self.state == 'ready' and body == control(4)[8:]:
            replies.append(control(1))
            self.state = 'start'
        elif self.state == 'start' and body == control(2)[8:]:
            self.state = 'data'
        elif self.state == 'data' and body == struct.pack('!I', 3):
            replies.append(control(5, content=False))
            self.state = 'finished'
        else:
            msg = 'Unexpected Frame Streams control.'
            raise ValueError(msg)

    def feed(self, data: bytes) -> tuple:
        """Consume received bytes and return complete frames and protocol replies."""
        if len(data) + len(self.buffer) > 2 * FRAME_LIMIT:
            msg = 'Frame Streams buffer bound.'
            raise ValueError(msg)
        self.buffer.extend(data)
        frames, replies = [], []
        while len(self.buffer) >= FRAME_LENGTH_BYTES:
            size = struct.unpack_from('!I', self.buffer)[0]
            prefix, is_control = 4, size == 0
            if is_control:
                if len(self.buffer) < CONTROL_HEADER_BYTES:
                    break
                size, prefix = struct.unpack_from('!I', self.buffer, 4)[0], 8
            if size > FRAME_LIMIT or (
                is_control and not FRAME_LENGTH_BYTES <= size <= MAX_CONTROL_FRAME_BYTES
            ):
                msg = 'Frame Streams frame bound.'
                raise ValueError(msg)
            if len(self.buffer) < prefix + size:
                break
            body = bytes(self.buffer[prefix : prefix + size])
            del self.buffer[: prefix + size]
            if is_control:
                self._handle_control(body, replies)
            elif self.state != 'data':
                msg = 'Frame Streams data outside START/STOP.'
                raise ValueError(msg)
            else:
                frames.append(body)
        return frames, replies
