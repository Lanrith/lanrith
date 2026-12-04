"""Observe verified directory TLS without binding or reading a credential."""

import hashlib
import ipaddress as ip
import json
import os
import pwd
import re
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path
from socket import SocketType

from lanrith.contracts.release.release import CERTIFICATE
from lanrith.runtime.policy.policy_runtime import decode, exact, read

MAX_PORT = 65_535
MAX_DIRECTORY_ENDPOINTS = 8
MAX_TRUST_CERTIFICATES = 16
PEM_LINE_LENGTH = 64
BER_LONG_FORM = 128
MAX_BER_CONTENT_BYTES = 4096
MAX_SINGLE_OCTET = 255
MAX_BER_LENGTH_OCTETS = 2
BER_SEQUENCE_TAG = 0x30
MAX_OBSERVATION_BYTES = 4096


MANIFEST = Path('/usr/share/lanrith/directory-health.json')
OBSERVATION = Path('/run/lanrith-directory-health/health.json')
HOST = re.compile(
    r'(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z'
)
STARTTLS_OID = b'1.3.6.1.4.1.1466.20037'
STARTTLS_REQUEST = b'\x30\x1d\x02\x01\x01\x77\x18\x80\x16' + STARTTLS_OID
FIELDS = {
    'schema',
    'boot_id',
    'observed_monotonic_ns',
    'observed_timestamp_seconds',
    'tls_verified',
    'endpoints_total',
    'endpoints_verified',
    'certificate_not_after_seconds',
}


class DirectoryHealthError(ValueError):
    """The immutable transport contract or bounded observation differs."""


def require(condition: object) -> None:
    """Reject a directory probe input or observation that fails its contract."""
    if not condition:
        msg = 'Directory health contract differs.'
        raise DirectoryHealthError(msg)


def load(path: Path = MANIFEST, *, owner: int = 0) -> dict:
    """Read the configured directory probe targets and transport policy."""
    value = exact(
        decode(read(path, 16 * 1024, owner=owner), 16 * 1024),
        {'schema', 'host', 'port', 'mode', 'addresses', 'ca_file'},
        'Directory health',
    )
    require(
        type(value['schema']) is int
        and value['schema'] == 1
        and type(value['port']) is int
        and 1 <= value['port'] <= MAX_PORT
        and value['mode'] in ('ldaps', 'starttls')
        and isinstance(value['host'], str)
        and '%' not in value['host']
        and isinstance(value['ca_file'], str)
        and re.fullmatch(r'/usr/share/lanrith/trust/[a-zA-Z0-9_.-]+\.pem', value['ca_file'])
        and isinstance(value['addresses'], list)
        and 1 <= len(value['addresses']) <= MAX_DIRECTORY_ENDPOINTS
    )
    require(all(isinstance(a, str) and '%' not in a for a in value['addresses']))
    addresses = [ip.ip_address(a) for a in value['addresses']]
    require(value['addresses'] == sorted({str(a) for a in addresses}))
    for address in addresses:
        require(
            not (
                address.is_multicast
                or address.is_unspecified
                or address.is_loopback
                or address.is_link_local
                or (isinstance(address, ip.IPv6Address) and address.ipv4_mapped)
            )
        )
    try:
        literal = ip.ip_address(value['host'])
    except ValueError:
        require(
            HOST.fullmatch(value['host']) is not None
            and not value['host'].replace('.', '').isdigit()
        )
    else:
        require(value['addresses'] == [str(literal)])
    return value


def trust_expiries(deadline: float) -> dict:
    """Read the expiry time of each configured trust certificate within the deadline."""
    # Inspect only the selected installed public bundle. Bounds match admission.
    authority = read(Path(load()['ca_file']), 64 * 1024).decode('ascii')
    blocks = CERTIFICATE.findall(authority)
    require(1 <= len(blocks) <= MAX_TRUST_CERTIFICATES and ''.join(blocks) == authority)
    deadline = min(deadline, time.monotonic() + 2)
    result = {}
    for block in blocks:
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest()
        try:
            parsed = subprocess.run(
                ['/usr/bin/openssl', 'x509', '-noout', '-enddate'],
                check=False,
                input=block.encode('ascii'),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=remaining(deadline),
                env={'LC_ALL': 'C'},
            )
        except subprocess.TimeoutExpired:
            msg = 'Directory trust metadata timed out.'
            raise DirectoryHealthError(msg) from None
        line = parsed.stdout.decode('ascii').strip()
        require(
            parsed.returncode == 0 and line.startswith('notAfter=') and len(line) <= PEM_LINE_LENGTH
        )
        result[fingerprint] = int(ssl.cert_time_to_seconds(line.removeprefix('notAfter=')))
    return result


def remaining(deadline: float) -> float:
    """Return the time left on the shared directory probe deadline."""
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        msg = 'Directory TLS deadline elapsed.'
        raise TimeoutError(msg)
    return seconds


def receive(stream: SocketType, size: int, deadline: float) -> bytes:
    """Read the requested number of bytes before the shared deadline."""
    data = bytearray()
    while len(data) < size:
        stream.settimeout(remaining(deadline))
        chunk = stream.recv(size - len(data))
        if not chunk:
            msg = 'Directory TLS response was truncated.'
            raise DirectoryHealthError(msg)
        data.extend(chunk)
    return bytes(data)


def length(first: int, more: bytes) -> int:
    """Decode and validate the length of a bounded BER field."""
    if first < BER_LONG_FORM:
        return first
    require(first in (129, 130) and len(more) == first - BER_LONG_FORM and more[0] != 0)
    size = int.from_bytes(more, 'big')
    require(
        BER_LONG_FORM <= size <= MAX_BER_CONTENT_BYTES
        and (size > MAX_SINGLE_OCTET or len(more) == 1)
    )
    return size


def field(data: bytes, offset: int, tag: int) -> tuple:
    """Read the expected BER tag and return its payload and next offset."""
    require(offset >= 0 and offset + 2 <= len(data) and data[offset] == tag)
    first = data[offset + 1]
    width = first - BER_LONG_FORM if first >= BER_LONG_FORM else 0
    require(0 <= width <= MAX_BER_LENGTH_OCTETS and offset + 2 + width <= len(data))
    size = length(first, data[offset + 2 : offset + 2 + width])
    start = offset + 2 + width
    require(start + size <= len(data))
    return data[start : start + size], start + size


def starttls(stream: SocketType, deadline: float) -> None:
    """Request LDAP StartTLS and verify the server's protocol response."""
    stream.settimeout(remaining(deadline))
    stream.sendall(STARTTLS_REQUEST)
    header = receive(stream, 2, deadline)
    require(header[0] == BER_SEQUENCE_TAG)
    width = header[1] - BER_LONG_FORM if header[1] >= BER_LONG_FORM else 0
    require(0 <= width <= MAX_BER_LENGTH_OCTETS)
    size = length(header[1], receive(stream, width, deadline))
    require(size <= MAX_BER_CONTENT_BYTES)
    data = receive(stream, size, deadline)
    message, offset = field(data, 0, 0x02)
    require(message == b'\x01')
    response, offset = field(data, offset, 0x78)
    require(offset == len(data))
    result, offset = field(response, 0, 0x0A)
    require(result == b'\x00')
    _, offset = field(response, offset, 0x04)  # matchedDN; never log peer text
    _, offset = field(response, offset, 0x04)  # diagnosticMessage
    if offset < len(response):
        name, offset = field(response, offset, 0x8A)
        require(name == STARTTLS_OID)
    # RFC 4511 4.14: responseName may be present; responseValue is absent.
    # No referrals or unsolicited controls can substitute for success.
    require(offset == len(response))


def probe(policy: dict) -> dict:
    """Check directory endpoints and assemble the current boot's observation."""
    authority = read(Path(policy['ca_file']), 64 * 1024).decode('ascii')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=authority)
    deadline = time.monotonic() + 16
    certificates = []
    for address in policy['addresses']:
        attempt = min(deadline, time.monotonic() + 2)
        try:
            with socket.socket(
                socket.AF_INET6 if ':' in address else socket.AF_INET, socket.SOCK_STREAM
            ) as stream:
                stream.settimeout(remaining(attempt))
                stream.connect((address, policy['port']))
                if policy['mode'] == 'starttls':
                    starttls(stream, attempt)
                stream.settimeout(remaining(attempt))
                with context.wrap_socket(stream, server_hostname=policy['host']) as secured:
                    certificates.append(
                        int(ssl.cert_time_to_seconds(secured.getpeercert()['notAfter']))
                    )
        except (OSError, ValueError, KeyError):
            continue
    verified = len(certificates) == len(policy['addresses'])
    return {
        'schema': 1,
        'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'observed_monotonic_ns': time.monotonic_ns(),
        'observed_timestamp_seconds': int(time.time()),
        'tls_verified': verified,
        'endpoints_total': len(policy['addresses']),
        'endpoints_verified': len(certificates),
        'certificate_not_after_seconds': min(certificates) if verified else 0,
    }


def publish(value: dict, path: Path = OBSERVATION) -> None:
    """Atomically publish a bounded directory health observation."""
    data = json.dumps(value, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
    require(len(data) <= MAX_OBSERVATION_BYTES)
    descriptor, temporary = tempfile.mkstemp(prefix='.health.', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o640)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        Path(temporary).replace(path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def read_observation(
    path: Path = OBSERVATION,
    *,
    owner: int | None = None,
    now: int | None = None,
    boot_id: str | None = None,
) -> dict:
    """Validate a published directory observation before returning it."""
    owner = pwd.getpwnam('lanrith-directory-health').pw_uid if owner is None else owner
    value = exact(decode(read(path, 4096, owner=owner), 4096), FIELDS, 'Directory observation')
    boot_id = (
        Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot_id is None else boot_id
    )
    now = time.monotonic_ns() if now is None else now
    require(
        type(value['schema']) is int
        and value['schema'] == 1
        and value['boot_id'] == boot_id
        and type(value['tls_verified']) is bool
        and all(
            type(value[k]) is int and 0 <= value[k] < 2**63
            for k in (
                'observed_monotonic_ns',
                'observed_timestamp_seconds',
                'endpoints_total',
                'endpoints_verified',
                'certificate_not_after_seconds',
            )
        )
        and 0 <= now - value['observed_monotonic_ns'] <= 90 * 10**9
        and 1 <= value['endpoints_total'] <= MAX_DIRECTORY_ENDPOINTS
        and 0 <= value['endpoints_verified'] <= value['endpoints_total']
        and value['tls_verified'] == (value['endpoints_total'] == value['endpoints_verified'])
        and (
            value['certificate_not_after_seconds'] > 0
            if value['tls_verified']
            else value['certificate_not_after_seconds'] == 0
        )
    )
    return value


def main() -> int:
    """Probe the configured TLS directory endpoint and publish its observation."""
    try:
        require(
            os.getuid() == os.geteuid() == pwd.getpwnam('lanrith-directory-health').pw_uid != 0
            and len(os.sys.argv) == 1
        )
        publish(probe(load()))
    except (OSError, KeyError, TypeError, ValueError) as error:
        print(
            'directory-health: ' + type(error).__name__ + '; observation unavailable',
            file=os.sys.stderr,
        )
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
