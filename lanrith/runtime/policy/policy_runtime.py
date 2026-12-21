"""Own the deployed policy helper from compiled JSON and immutable image pins.

The source YAML and its compiler are build inputs only.  This module accepts one
fixed, narrow runtime document and never searches for or reconstructs intent.
"""

import argparse
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from os import PathLike
from pathlib import Path
from typing import NamedTuple

from lanrith.runtime.records import PolicyRuntimeError, decode, exact, read

PRIVATE_FILE_MODE = 0o600
MAX_CREDENTIAL_BYTES = 4096
BINDING_LIFETIME_SECONDS = 90
# A 60s accounting interim leaves 30s for collection, the helper's 10s
# poll, kernel commit (2.25s) and jitter. Keep the source expiry unchanged.
BINDING_REFRESH_SECONDS = 8
COHORT_SCHEMA_VERSION = 2
MAX_NFT_LISTING_BYTES = 4096


CONTRACT = Path('/etc/router-policy-agent/runtime/runtime.json')
ROOT = Path('/run/lanrith-policy')
CONFIG = ROOT / 'config'
GENERATION = ROOT / 'generation'
BINDINGS = ROOT / 'bindings'
COLLECTOR = ROOT / 'collector'
EVIDENCE_SOCKET = '/run/lanrith-policy-evidence.sock'
STATUS_ATTRIBUTE = 'user.lanrith.binding-status'
BINDING_LIMIT = 1024 * 1024
READER = Path('/run/router-policy-reader')
OBSERVATIONS = Path('/run/lanrith-policy-observations/observations.sock')
HASH = re.compile(r'[0-9a-f]{64}\Z')
MAC = re.compile(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\Z')


def load_contract(path: Path = CONTRACT, *, owner: int = 0) -> dict:
    """Read the private, compiler-validated policy from the signed filesystem."""
    return decode(read(path, 64 * 1024, owner=owner, private=True), 64 * 1024)


def private_directory(path: Path, *, owner: int = 0, group: int = 0, parents: bool = False) -> None:
    """Verify the ownership and permissions of a private policy directory."""
    path.mkdir(mode=0o700, parents=parents, exist_ok=True)
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != owner
        or info.st_gid != group
        or stat.S_IMODE(info.st_mode) != stat.S_IRWXU
    ):
        msg = 'Policy runtime directory metadata differs.'
        raise PolicyRuntimeError(msg)


class FilePermissions(NamedTuple):
    """Ownership and access mode for a published policy file."""

    owner: int = 0
    group: int = 0
    mode: int = 0o600


_FILE_PERMISSIONS_DEFAULTS = FilePermissions()


def atomic(
    path: Path,
    value: dict,
    *,
    permissions: FilePermissions = _FILE_PERMISSIONS_DEFAULTS,
    status: dict | None = None,
) -> None:
    """Publish policy runtime bytes atomically at the selected path."""
    data = (
        value
        if isinstance(value, bytes)
        else json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'
    )
    private_directory(path.parent, owner=path.parent.stat().st_uid, group=path.parent.stat().st_gid)
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    temporary = Path(temporary)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), permissions.mode)
            os.fchown(stream.fileno(), permissions.owner, permissions.group)
            stream.write(data)
            if status is not None:
                os.setxattr(
                    stream.fileno(),
                    STATUS_ATTRIBUTE,
                    json.dumps(status, separators=(',', ':')).encode(),
                )
            stream.flush()
            os.fsync(stream.fileno())
        Path(temporary).replace(path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def command(
    arguments: Sequence[str | PathLike[str]], timeout: int = 15, *, data: bytes | None = None
) -> None:
    """Run the policy command with bounded execution and optional input."""
    result = subprocess.run(
        arguments,
        check=False,
        input=data,
        stdin=subprocess.DEVNULL if data is None else None,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=timeout,
    )
    if result.returncode:
        raise PolicyRuntimeError('Policy runtime command failed: ' + Path(arguments[0]).name + '.')


def binding_envelope(*, complete: bool) -> dict:
    """Construct the binding snapshot envelope and record its completeness."""
    observed = datetime.now(UTC).isoformat(timespec='microseconds').replace('+00:00', 'Z')
    return {
        'schema_version': 1,
        'generation': hashlib.sha256(observed.encode()).hexdigest(),
        'observed_at': observed,
        'complete': complete,
        'records': [],
    }


def empty_bindings() -> None:
    """Construct an empty binding snapshot for an unavailable collection."""
    atomic(BINDINGS / 'bindings.json', binding_envelope(complete=True))


def last_binding_success() -> str | None:
    """Read the most recent successful binding collection timestamp."""
    try:
        fd = os.open(BINDINGS / 'bindings.json', os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        try:
            value = os.getxattr(fd, STATUS_ATTRIBUTE)
        except OSError as error:
            if error.errno == errno.ENODATA:
                return None  # A bootstrap or an older collector wrote this generation.
            raise
        return decode(value, 512)['last_success']
    finally:
        os.close(fd)


class BindingError(ValueError):
    """A policy binding snapshot failed with a reportable reason."""

    def __init__(self, reason: str) -> None:
        """Retain the reason for inclusion in binding status."""
        self.reason = reason


def worker_snapshot(configuration: dict) -> dict:
    """Request and decode a binding snapshot from the evidence worker."""
    limit = BINDING_LIMIT + 1
    deadline = time.monotonic() + 32
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(32)
        stream.connect(EVIDENCE_SOCKET)
        _, uid, _ = struct.unpack(
            '3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if uid != 0:
            msg = 'collector'
            raise BindingError(msg)
        stream.sendall(json.dumps(configuration, separators=(',', ':')).encode())
        stream.shutdown(socket.SHUT_WR)
        data = bytearray()
        while len(data) < limit:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                msg = 'budget'
                raise BindingError(msg)
            stream.settimeout(remaining)
            part = stream.recv(min(65536, limit - len(data)))
            if not part:
                break
            data.extend(part)
    response = decode(bytes(data), BINDING_LIMIT)
    if set(response) == {'reason'} and response['reason'] in (
        'accounting',
        'lease',
        'placement',
        'changed',
        'budget',
        'collector',
    ):
        raise BindingError(response['reason'])
    return exact(response, {'snapshot'}, 'Evidence worker')['snapshot']


def validate_binding_snapshot(snapshot: dict, collector: dict, managed: Sequence[str]) -> None:
    """Validate the binding snapshot against the collector and managed devices."""
    exact(
        snapshot,
        {'schema_version', 'generation', 'observed_at', 'complete', 'records'},
        'Binding snapshot',
    )
    records = snapshot['records']
    now = datetime.now(UTC)

    def stamp(value: str) -> datetime:
        moment = datetime.fromisoformat(value)
        if moment.tzinfo is None:
            msg = 'collector'
            raise BindingError(msg)
        return moment

    def fresh(value: str) -> bool:
        return 0 <= (now - stamp(value)).total_seconds() < BINDING_LIFETIME_SECONDS

    if (
        type(snapshot['schema_version']) is not int
        or snapshot['schema_version'] != 1
        or snapshot['complete'] is not True
        or not isinstance(records, list)
        or len(records) > len(managed)
        or not HASH.fullmatch(snapshot['generation'])
        or not fresh(snapshot['observed_at'])
    ):
        msg = 'changed'
        raise BindingError(msg)
    addresses, macs = set(), set()
    prefix = ipaddress.ip_network(collector['ipv4_prefix'])
    clients = [ipaddress.ip_network(value) for value in collector['nas_prefixes']]
    for record in records:
        exact(
            record,
            {'mac', 'nas', 'interface', 'vlan', 'associated_at', 'association_id', 'addresses'},
            'Binding record',
        )
        if (
            record['mac'] not in managed
            or record['mac'] in macs
            or not any(ipaddress.ip_address(record['nas']) in client for client in clients)
            or record['interface'] != collector['interface']
            or record['vlan'] != collector['vlan']
            or not fresh(record['associated_at'])
            or not HASH.fullmatch(record['association_id'])
            or not isinstance(record['addresses'], list)
            or len(record['addresses']) != 1
        ):
            msg = 'changed'
            raise BindingError(msg)
        macs.add(record['mac'])
        address = exact(
            record['addresses'][0],
            {'ip', 'source', 'ownership_id', 'observed_at', 'valid_until'},
            'Binding address',
        )
        if (
            ipaddress.ip_address(address['ip']) not in prefix
            or address['ip'] in addresses
            or address['source'] != 'kea_dhcp4'
            or not HASH.fullmatch(address['ownership_id'])
            or not fresh(address['observed_at'])
            or not now < stamp(address['valid_until'])
            or (stamp(address['valid_until']) - stamp(record['associated_at'])).total_seconds()
            > BINDING_LIFETIME_SECONDS
        ):
            msg = 'changed'
            raise BindingError(msg)
        addresses.add(address['ip'])


def cohort(contract: dict) -> list[str]:
    """Read only the helper-owned durable cohort; never infer membership."""
    state = exact(
        decode(
            read(Path(contract['state_directory']) / 'state.json', 16 * 1024 * 1024, private=True),
            16 * 1024 * 1024,
        ),
        {
            'schema_version',
            'cohort_macs',
            'classified_ipv4',
            'classified_ipv6',
            'ledger',
            'last_directory_observed_at',
            'directory_hash',
        },
        'Policy durable state',
    )
    macs = state['cohort_macs']
    maximum = contract['binding_collector']['maximum_devices']
    if (
        state['schema_version'] != COHORT_SCHEMA_VERSION
        or not isinstance(macs, list)
        or not all(isinstance(item, str) and MAC.fullmatch(item) for item in macs)
        or macs != sorted(set(macs))
        or len(macs) > maximum
    ):
        msg = 'Policy durable cohort differs.'
        raise PolicyRuntimeError(msg)
    return macs


def collect_bindings(contract: dict, *, worker: bool) -> dict:
    """Collect the current bindings and check the resulting snapshot."""
    collector = contract['binding_collector']
    if collector is None:
        return binding_envelope(complete=True)
    try:
        managed = cohort(contract)
    except (OSError, KeyError, TypeError, ValueError) as error:
        msg = 'cohort'
        raise BindingError(msg) from error
    if not managed:
        return binding_envelope(complete=True)
    staging = COLLECTOR / 'staged'
    private_directory(staging)
    configuration = {
        'schema_version': 1,
        'mode': 'bindings',
        'radius_user': collector['radius_user'],
        'nas_prefixes': collector['nas_prefixes'],
        'kea_user': collector['kea_user'],
        'kea_socket': collector['kea_socket'],
        'subnet_id': collector['subnet_id'],
        'ipv4_prefix': collector['ipv4_prefix'],
        'vlan': collector['vlan'],
        'maximum_devices': collector['maximum_devices'],
        'output_directory': str(staging),
        'host_placement': {
            'interface': collector['interface'],
            'parent': collector['parent'],
            'binding_mode': 'dhcp_packet_guarded',
        },
        'managed_macs': managed,
    }
    if worker:
        snapshot = worker_snapshot(configuration)
    else:
        # The packaged v0.1.16 CLI writes its in-progress generation here.
        # Remove the previous output before each invocation so a successful
        # process must actually provide a new complete generation.
        (staging / 'bindings.json').unlink(missing_ok=True)
        atomic(COLLECTOR / 'collector.json', configuration)
        command(
            [
                contract['collector_executable'],
                '-publish-bindings',
                '-config-directory',
                str(COLLECTOR),
            ],
            timeout=32,
        )
        snapshot = decode(
            read(staging / 'bindings.json', BINDING_LIMIT, private=True), BINDING_LIMIT
        )
    if cohort(contract) != managed:
        msg = 'cohort'
        raise BindingError(msg)
    validate_binding_snapshot(snapshot, collector, managed)
    return snapshot


def refresh_bindings(contract: dict, *, worker: bool = False) -> None:
    """Serialize publication while refreshing the directory bindings."""
    # Serialize all callers through commit, including negative publications.
    fd = os.open(COLLECTOR / 'publication.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        started = time.monotonic()
        last_success = None
        reason = 'complete'
        try:
            last_success = last_binding_success()
            snapshot = collect_bindings(contract, worker=worker)
        except BindingError as error:
            reason = error.reason
        except (TimeoutError, subprocess.TimeoutExpired):
            reason = 'budget'
        except (
            OSError,
            KeyError,
            TypeError,
            ValueError,
            subprocess.SubprocessError,
            AttributeError,
        ):
            reason = 'collector'
        if reason == 'complete':
            last_success = datetime.now(UTC).isoformat(timespec='microseconds')
        else:
            snapshot = binding_envelope(complete=False)
        status = {
            'outcome': reason,
            'elapsed_ms': round((time.monotonic() - started) * 1000),
            'last_success': last_success,
        }
        # The xattr and snapshot reach the helper in the very same rename.
        atomic(BINDINGS / 'bindings.json', snapshot, status=status)
        sys.stdout.write(('policy-bindings ' + json.dumps(status, separators=(',', ':'))) + '\n')
        sys.stdout.flush()
    finally:
        os.close(fd)


def reset_bindings() -> None:
    """Withdraw previous binding evidence before the native guard recovery runs."""
    for path in (ROOT, CONFIG, GENERATION, BINDINGS, COLLECTOR):
        private_directory(path, parents=path == ROOT)
    empty_bindings()


def bindings_loop(
    contract_path: Path = CONTRACT, interval: int = BINDING_REFRESH_SECONDS, *, worker: bool = False
) -> None:
    """Schedule from the start of each pass without queuing missed collections."""
    if os.geteuid() != 0:
        msg = 'Policy binding refresh requires root.'
        raise PolicyRuntimeError(msg)
    contract = load_contract(contract_path)
    private_directory(BINDINGS)
    private_directory(COLLECTOR)
    while True:
        started = time.monotonic()
        refresh_bindings(contract, worker=worker)
        remaining = interval - (time.monotonic() - started)
        time.sleep(max(1, remaining))


def main(arguments: Sequence[str] | None = None) -> int:
    """Dispatch a policy helper operation using the contract installed in the image."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        'operation',
        choices=('reset-bindings', 'bindings-loop', 'bindings-worker-loop'),
    )
    args = parser.parse_args(arguments)
    try:
        if args.operation == 'reset-bindings':
            reset_bindings()
        else:
            bindings_loop(worker=args.operation == 'bindings-worker-loop')
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        sys.stderr.write(
            ('policy-runtime: ' + type(error).__name__ + '; enforcement remains closed') + '\n'
        )
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
