"""Observe verified directory TLS without binding or reading a credential."""

import ipaddress
import json
import os
import pwd
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

from lanrith.runtime.metrics.query import command
from lanrith.runtime.observations.directory_health import (
    FIELDS,
    MANIFEST,
    OBSERVATION,
    load,
    read_observation,
    remaining,
    require,
)

__all__ = ['FIELDS', 'MANIFEST', 'read_observation']

MAX_OBSERVATION_BYTES = 4096
MAX_HANDSHAKE_BYTES = 128 * 1024


def peer_expiry(policy: dict, address: str, deadline: float) -> int:
    """Verify TLS with the image CA and report the leaf certificate expiry."""
    endpoint = f'[{address}]' if ':' in address else address
    host = policy['host']
    try:
        ipaddress.ip_address(host)
    except ValueError:
        identity = ['-servername', host, '-verify_hostname', host]
    else:
        identity = ['-verify_ip', host]

    arguments = [
        '/usr/bin/openssl',
        's_client',
        '-connect',
        f'{endpoint}:{policy["port"]}',
        '-min_protocol',
        'TLSv1.2',
        '-verify_return_error',
        '-no-CApath',
        '-no-CAstore',
        '-CAfile',
        policy['ca_file'],
        '-showcerts',
        *identity,
    ]
    if policy['mode'] == 'starttls':
        arguments.extend(('-starttls', 'ldap'))
    handshake = command(arguments, deadline, limit=MAX_HANDSHAKE_BYTES)
    begin = handshake.index('-----BEGIN CERTIFICATE-----')
    end_marker = '-----END CERTIFICATE-----'
    end = handshake.index(end_marker, begin) + len(end_marker)
    result = subprocess.run(
        ['/usr/bin/openssl', 'x509', '-noout', '-enddate'],
        input=handshake[begin:end],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
        text=True,
        timeout=remaining(deadline),
    )
    return int(ssl.cert_time_to_seconds(result.stdout.strip().removeprefix('notAfter=')))


def probe(policy: dict) -> dict:
    """Check directory endpoints and assemble the current boot's observation."""
    deadline = time.monotonic() + 16
    certificates = []
    for address in policy['addresses']:
        try:
            certificates.append(peer_expiry(policy, address, min(deadline, time.monotonic() + 2)))
        except (OSError, ValueError, subprocess.SubprocessError):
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
