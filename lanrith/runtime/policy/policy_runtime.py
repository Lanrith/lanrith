"""Own the deployed policy helper from compiled JSON and immutable image pins.

The source YAML and its compiler are build inputs only.  This module accepts one
fixed, narrow runtime document and never searches for or reconstructs intent.
"""

import argparse
import ctypes
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Collection, Iterable, Sequence
from datetime import UTC, datetime
from os import PathLike
from pathlib import Path
from socket import SocketType
from typing import NamedTuple

MIN_OBSERVER_ID = 100
MAX_OBSERVER_ID = 59_999
PRIVATE_FILE_MODE = 0o600
MAX_CREDENTIAL_BYTES = 4096
IPV4 = 4
MAX_INTERFACES = 64
MAX_LINK_GUARDS = 128
MAX_DIRECTORY_FIELD_LENGTH = 2048
MAX_TRANSLATION_MANIFESTS = 3
MAX_RADIUS_CLIENTS = 64
MAX_VLAN_ID = 4094
MAX_BINDING_DEVICES = 256
BINDING_LIFETIME_SECONDS = 90
COHORT_SCHEMA_VERSION = 2
OBSERVATION_DIRECTORY_MODE = 0o755
OBSERVATION_SOCKET_MODE = 0o660
OBSERVATION_LISTENER_FD = 5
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
# The native owner reserves ten rule bits and the all-ones epoch. An
# exhausted counter cannot supply a new generation on helper startup.
MAX_OWNERSHIP_EPOCH = ((2**32 - 1) >> 10) - 1
INSTALL_ID = 'user.lanrith.policy-install'
ENROLLED = b'image-owner-first-install-v1\n'
ENROLLMENT = Path('/var/lib/lanrith/policy-enrollment/enrolled')
OBSERVATIONS = Path('/run/lanrith-policy-observations/observations.sock')
HASH = re.compile(r'[0-9a-f]{64}\Z')
NAME = re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')
IFNAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z')
MAC = re.compile(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\Z')


class EnrollmentError(ValueError):
    """Only fixed, non-secret record diagnoses may reach the boot journal."""


class PolicyRuntimeError(ValueError):
    """A fixed runtime prerequisite is absent or differs from the image policy."""


class GuardReadinessError(PolicyRuntimeError):
    """Contains only fixed messages and validated guard interface names."""


def unique(pairs: Iterable[tuple[str, object]]) -> dict:
    """Build a JSON object while rejecting duplicate field names."""
    value = {}
    for key, item in pairs:
        if key in value:
            msg = 'Duplicate JSON field.'
            raise PolicyRuntimeError(msg)
        value[key] = item
    return value


def decode(data: bytes, maximum: int) -> object:
    """Decode a bounded JSON document supplied to the policy runtime."""
    if not isinstance(data, bytes) or not 0 < len(data) <= maximum:
        msg = 'Runtime document exceeds its boundary.'
        raise PolicyRuntimeError(msg)
    try:
        return json.loads(data, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError) as error:
        msg = 'Runtime document is invalid.'
        raise PolicyRuntimeError(msg) from error


def read(path: Path, maximum: int, *, owner: int = 0, private: bool = False) -> bytes:
    """Read a bounded policy file after validating its owner and required permissions."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        allowed = (0o400, 0o600) if private else tuple(range(0o400, 0o645))
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != owner
            or before.st_nlink != 1
            or before.st_size <= 0
            or before.st_size > maximum
            or (private and stat.S_IMODE(before.st_mode) not in allowed)
            or (not private and stat.S_IMODE(before.st_mode) & 0o022)
        ):
            msg = 'Runtime input metadata differs.'
            raise PolicyRuntimeError(msg)
        value = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        if len(value) != before.st_size or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            msg = 'Runtime input changed while being read.'
            raise PolicyRuntimeError(msg)
        return value


def exact(value: object, keys: Collection[str], label: str) -> dict:
    """Require the runtime record to have exactly the specified fields."""
    if not isinstance(value, dict) or set(value) != set(keys):
        raise PolicyRuntimeError(label + ' structure differs.')
    return value


def _validate_directory(value: dict) -> None:
    directory = value['directory']
    fields = {'url', 'base_dn', 'bind_dn', 'credential_name', 'ca_file'}
    if not isinstance(directory, dict) or set(directory) - {'search_mode', 'mapping'} != fields:
        msg = 'Directory runtime structure differs.'
        raise PolicyRuntimeError(msg)
    if (
        not all(
            isinstance(directory[key], str)
            and 0 < len(directory[key]) <= MAX_DIRECTORY_FIELD_LENGTH
            for key in fields
        )
        or not NAME.fullmatch(directory['credential_name'])
        or not directory['url'].startswith(('ldaps://', 'ldap+starttls://'))
        or not directory['ca_file'].startswith('/usr/share/lanrith/trust/')
        or not directory['ca_file'].endswith('.pem')
    ):
        msg = 'Directory runtime value differs.'
        raise PolicyRuntimeError(msg)
    if 'search_mode' in directory or 'mapping' in directory:
        from lanrith.contracts.directory.directory_settings import reader_options

        try:
            reader_options(directory)
        except ValueError as error:
            raise PolicyRuntimeError(str(error)) from error


def _validate_translations(value: dict) -> None:
    translations = value['translation_manifests']
    if not isinstance(translations, list) or len(translations) > MAX_TRANSLATION_MANIFESTS:
        msg = 'Translation runtime inventory differs.'
        raise PolicyRuntimeError(msg)
    expected_paths = {
        'nat46': {'/usr/share/lanrith/nat46.json'},
        'nat64': {'/usr/share/lanrith/nat64.json', '/usr/share/lanrith/nat64-internal.json'},
    }
    seen = set()
    for entry in translations:
        exact(entry, {'kind', 'manifest'}, 'Translation runtime')
        pair = (entry['kind'], entry['manifest'])
        if (
            entry['kind'] not in expected_paths
            or entry['manifest'] not in expected_paths[entry['kind']]
            or pair in seen
        ):
            msg = 'Translation runtime reference differs.'
            raise PolicyRuntimeError(msg)
        seen.add(pair)
    if translations != sorted(translations, key=lambda item: (item['kind'], item['manifest'])):
        msg = 'Translation runtime inventory is not canonical.'
        raise PolicyRuntimeError(msg)


def _validate_collector(collector: dict) -> None:
    exact(
        collector,
        {
            'radius_user',
            'nas_prefixes',
            'kea_user',
            'kea_socket',
            'subnet_id',
            'ipv4_prefix',
            'vlan',
            'maximum_devices',
            'interface',
            'parent',
        },
        'Policy binding collector',
    )

    try:
        prefix = ipaddress.ip_network(collector['ipv4_prefix'])
        nas = [ipaddress.ip_network(item) for item in collector['nas_prefixes']]
    except (TypeError, ValueError) as error:
        msg = 'Policy binding collector address differs.'
        raise PolicyRuntimeError(msg) from error
    if (
        collector['radius_user'] != 'freerad'
        or collector['kea_user'] != '_kea'
        or collector['kea_socket'] != '/run/lanrith-kea-leases/leases.sock'
        or prefix.version != IPV4
        or str(prefix) != collector['ipv4_prefix']
        or not isinstance(collector['nas_prefixes'], list)
        or not 1 <= len(nas) <= MAX_RADIUS_CLIENTS
        or collector['nas_prefixes'] != sorted(set(map(str, nas)))
        or type(collector['subnet_id']) is not int
        or not 1 <= collector['subnet_id'] <= 2**32 - 2
        or type(collector['vlan']) is not int
        or not 1 <= collector['vlan'] <= MAX_VLAN_ID
        or type(collector['maximum_devices']) is not int
        or not 1 <= collector['maximum_devices'] <= MAX_BINDING_DEVICES
        or any(
            not isinstance(collector[key], str) or not IFNAME.fullmatch(collector[key])
            for key in ('interface', 'parent')
        )
        or collector['interface'] == collector['parent']
    ):
        msg = 'Policy binding collector value differs.'
        raise PolicyRuntimeError(msg)


def load_contract(path: Path = CONTRACT, *, owner: int = 0) -> dict:
    """Validate the installed runtime contract and its selected execution paths."""
    value = decode(read(path, 64 * 1024, owner=owner, private=True), 64 * 1024)
    observer = value.get('observer') if isinstance(value, dict) else None
    backend = value.get('backend') if isinstance(value, dict) else None
    if backend != 'tun':
        msg = 'Policy runtime requires the supported TUN backend.'
        raise PolicyRuntimeError(msg)
    value = exact(
        value,
        {
            'schema_version',
            'profile_directory',
            'profile_metadata',
            'generation_directory',
            'state_directory',
            'binding_directory',
            'nft_executable',
            'helper_executable',
            'recover_executable',
            'collector_executable',
            'managed_interfaces',
            'directory',
            'binding_collector',
            'translation_manifests',
        }
        | ({'observer'} if observer is not None else set())
        | ({'backend', 'guard_interfaces'} if backend is not None else set()),
        'Policy runtime',
    )
    if observer is not None:
        exact(observer, {'user', 'uid', 'gid'}, 'Policy observer')
        if (
            not isinstance(observer['user'], str)
            or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', observer['user'])
            or any(
                type(observer[key]) is not int
                or not MIN_OBSERVER_ID <= observer[key] <= MAX_OBSERVER_ID
                for key in ('uid', 'gid')
            )
        ):
            msg = 'Policy observer identity differs.'
            raise PolicyRuntimeError(msg)
    fixed = {
        'schema_version': 1,
        'profile_directory': '/etc/router-policy-agent/profile',
        'profile_metadata': '/usr/share/lanrith/policy-profile-metadata.json',
        'generation_directory': '/run/lanrith-policy/generation',
        'state_directory': '/var/lib/lanrith/policy-agent',
        'binding_directory': '/run/lanrith-policy/bindings',
        'nft_executable': '/usr/sbin/nft',
        'helper_executable': '/usr/bin/router-policy-helper',
        'recover_executable': '/usr/bin/router-policy-recover',
        'collector_executable': '/usr/bin/router-policy-collector',
    }
    if any(value[key] != expected for key, expected in fixed.items()):
        msg = 'Policy runtime fixed resources differ.'
        raise PolicyRuntimeError(msg)
    interfaces = value['managed_interfaces']
    if (
        not isinstance(interfaces, list)
        or not interfaces
        or interfaces != sorted(set(interfaces))
        or len(interfaces) > MAX_INTERFACES
        or any(not isinstance(name, str) or not IFNAME.fullmatch(name) for name in interfaces)
    ):
        msg = 'Policy managed-interface inventory differs.'
        raise PolicyRuntimeError(msg)
    if backend == 'tun':
        guards = value['guard_interfaces']
        if (
            not isinstance(guards, list)
            or not guards
            or guards != sorted(set(guards))
            or len(guards) > MAX_LINK_GUARDS
            or any(not isinstance(name, str) or not IFNAME.fullmatch(name) for name in guards)
        ):
            msg = 'TUN guard interface inventory differs.'
            raise PolicyRuntimeError(msg)
    _validate_directory(value)
    _validate_translations(value)
    collector = value['binding_collector']
    if collector is not None:
        _validate_collector(collector)
    return value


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


def metadata(contract: dict) -> dict:
    """Read and validate the compiled profile metadata for the installed contract."""
    value = exact(
        decode(read(Path(contract['profile_metadata']), 4096), 4096),
        {'schema_version', 'profile_sha256', 'floor_sha256', 'guards_sha256'},
        'Policy profile metadata',
    )
    if value['schema_version'] != 1 or any(
        not isinstance(value[key], str) or not HASH.fullmatch(value[key])
        for key in ('profile_sha256', 'floor_sha256', 'guards_sha256')
    ):
        msg = 'Policy profile metadata value differs.'
        raise PolicyRuntimeError(msg)
    profile = read(
        Path(contract['profile_directory']) / 'profile.json', 8 * 1024 * 1024, private=True
    )
    guards = read(Path(contract['profile_directory']) / 'guards.nft', 8 * 1024 * 1024, private=True)
    if (
        hashlib.sha256(profile).hexdigest() != value['profile_sha256']
        or hashlib.sha256(guards).hexdigest() != value['guards_sha256']
    ):
        msg = 'Policy profile artifact differs from its image pin.'
        raise PolicyRuntimeError(msg)
    return value


def translation_hash(contract: dict) -> str:
    """Compute the digest that identifies the selected translation policy."""
    evidence = []
    for entry in contract['translation_manifests']:
        path = Path(entry['manifest'])
        data = read(path, 1024 * 1024)
        manifest = decode(data, 1024 * 1024)
        from lanrith.runtime.translation.translation_runtime import status

        status(manifest)
        evidence.append(
            {
                'kind': entry['kind'],
                'manifest': entry['manifest'],
                'sha256': hashlib.sha256(data).hexdigest(),
            }
        )
    encoded = json.dumps(
        {'schema_version': 1, 'translations': evidence}, sort_keys=True, separators=(',', ':')
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def wait_interfaces(contract: dict) -> None:
    """Wait for the network interfaces required by the compiled policy."""
    deadline = time.monotonic() + 45
    while missing := [
        name
        for name in contract['guard_interfaces']
        if not (Path('/sys/class/net') / name).exists()
    ]:
        if time.monotonic() >= deadline:
            raise GuardReadinessError('Missing policy guard interfaces: ' + ', '.join(missing))
        time.sleep(0.2)


def credential(contract: dict) -> str | None:
    """Read the selected service credential within its declared size limit."""
    directory = os.environ.get('CREDENTIALS_DIRECTORY')
    if not directory:
        msg = 'Directory credential transport is unavailable.'
        raise PolicyRuntimeError(msg)
    root = Path(directory)
    value = read(root / contract['directory']['credential_name'], 4097, private=True)
    if value.endswith(b'\n'):
        value = value[:-1]
    if not value or len(value) > MAX_CREDENTIAL_BYTES or b'\x00' in value:
        msg = 'Directory credential value differs.'
        raise PolicyRuntimeError(msg)
    try:
        return value.decode('utf-8')
    except UnicodeError as error:
        msg = 'Directory credential encoding differs.'
        raise PolicyRuntimeError(msg) from error


def reader_configuration(directory: dict) -> dict:
    """Derive the directory reader configuration for the installed policy."""
    return {
        'schema_version': 1,
        'directory_url': directory['url'],
        'base_dn': directory['base_dn'],
        'helper_socket': '/run/router-policy-ipc/requests.sock',
        'custom_ca': True,
        **{key: directory[key] for key in ('search_mode', 'mapping') if key in directory},
    }


def check_reader_configuration(directory: dict) -> None:
    """Check custom LDAP settings with the image's reader before the image is signed."""
    if 'mapping' in directory or 'search_mode' in directory:
        subprocess.run(
            [
                '/usr/bin/router-policy-reader',
                '-check-config',
                '-check-bind-dn',
                directory['bind_dn'],
            ],
            input=json.dumps(reader_configuration(directory)).encode(),
            check=True,
            timeout=10,
        )


def prepare_reader(contract: dict, password: str) -> None:
    """Prepare the unprivileged policy reader and its configuration files."""
    account = pwd.getpwnam('router-policy-reader')
    if account.pw_uid == 0:
        msg = 'Directory reader identity is not isolated.'
        raise PolicyRuntimeError(msg)
    try:
        READER.lstat()
    except FileNotFoundError:
        # Only publish the final name once the directory has its intended identity.
        # A killed process may leave an empty private staging directory in /run.
        with tempfile.TemporaryDirectory(prefix='.policy-reader-', dir=READER.parent) as work:
            staged = Path(work) / 'private'
            staged.mkdir(mode=0o700)
            os.chown(staged, account.pw_uid, account.pw_gid)
            staged.rename(READER)
    private_directory(READER, owner=account.pw_uid, group=account.pw_gid)
    source = Path(contract['directory']['ca_file'])
    ca = read(source, 64 * 1024)
    reader = reader_configuration(contract['directory'])
    permissions = FilePermissions(owner=account.pw_uid, group=account.pw_gid)
    atomic(READER / 'reader.json', reader, permissions=permissions)
    atomic(
        READER / 'credentials.json',
        {'bind_dn': contract['directory']['bind_dn'], 'password': password},
        permissions=permissions,
    )
    atomic(READER / 'ca.pem', ca, permissions=permissions)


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


def publish_runtime(contract: dict, profile: dict, mapping: str) -> None:
    """Publish the generated policy runtime configuration for the reader."""
    reader = pwd.getpwnam('router-policy-reader').pw_uid
    operator = pwd.getpwnam('router-policy-operator').pw_uid
    if not reader or not operator or reader == operator:
        msg = 'Policy runtime identities are not isolated.'
        raise PolicyRuntimeError(msg)
    generation = {
        'schema_version': 1,
        'sequence': 1,
        'floor_hash': profile['floor_sha256'],
        'mapping_hash': mapping,
        'ready': True,
    }
    helper = {
        'schema_version': 1,
        'mode': 'enforce',
        'profile': {
            'directory': contract['profile_directory'],
            'sha256': profile['profile_sha256'],
        },
        'generation_directory': contract['generation_directory'],
        'state_directory': contract['state_directory'],
        'nft_executable': contract['nft_executable'],
        'reader_uid': reader,
        'operator_uid': operator,
        # Translation adds independently checked native and wire paths.
        # Select the helper's existing supported cap from this narrow
        # image contract; evidence and grant expiry anchors are unchanged.
        'request_timeout_ms': 10000 if contract['translation_manifests'] else 5000,
        'request_socket': '/run/router-policy-ipc/requests.sock',
        'status_socket': '/run/router-policy-ipc/status.sock',
        'expected_generation': generation,
    }
    observer = contract.get('observer')
    if observer is not None and observer['uid'] not in (0, reader, operator):
        try:
            account = pwd.getpwnam(observer['user'])
        except KeyError:
            account = None
        if account is not None and (account.pw_uid, account.pw_gid) == (
            observer['uid'],
            observer['gid'],
        ):
            try:
                prepare_observation_directory()
            except (OSError, ValueError):
                pass  # Optional observations never prevent the core bootstrap.
            else:
                helper.update(observer_uid=observer['uid'], observations_socket=str(OBSERVATIONS))
    helper.update(backend='tun', conntrack_executable='/usr/sbin/conntrack')
    atomic(CONFIG / 'helper.json', helper)
    atomic(GENERATION / 'generation.json', generation)


def prepare_observation_directory(path: Path = OBSERVATIONS.parent) -> None:
    """Best-effort bootstrap preparation before the helper's /run sandbox."""
    if os.geteuid() != 0:
        msg = 'Policy observation preparation requires root.'
        raise PolicyRuntimeError(msg)
    path.mkdir(mode=0o755, exist_ok=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
            msg = 'Policy observation directory is unsafe.'
            raise PolicyRuntimeError(msg)
        os.fchmod(descriptor, 0o755)
    finally:
        os.close(descriptor)


def _clear_observation_socket(directory: int, name: str, gid: int) -> None:
    info = os.fstat(directory)
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != OBSERVATION_DIRECTORY_MODE:
        msg = 'Policy observation directory is unsafe.'
        raise PolicyRuntimeError(msg)
    try:
        previous = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        previous = None
    if previous is not None:
        if (
            not stat.S_ISSOCK(previous.st_mode)
            or previous.st_uid != 0
            or previous.st_gid != gid
            or stat.S_IMODE(previous.st_mode) != OBSERVATION_SOCKET_MODE
        ):
            msg = 'Policy observation path is unsafe.'
            raise PolicyRuntimeError(msg)
        os.unlink(name, dir_fd=directory)


def observation_listener(observer: dict, path: Path = OBSERVATIONS) -> SocketType:
    """Create only the core-owned optional socket; caller handles unavailability."""
    if os.geteuid() != 0 or observer['gid'] not in {os.getegid(), *os.getgroups()}:
        msg = 'Policy observer group is unavailable.'
        raise PolicyRuntimeError(msg)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    listener = None
    try:
        _clear_observation_socket(directory, path.name, observer['gid'])
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(str(path))
        # The owner can select one of its supplementary groups without
        # CAP_CHOWN. The enforcing helper keeps only its existing CAP_NET_ADMIN.
        os.chown(path.name, -1, observer['gid'], dir_fd=directory, follow_symlinks=False)
        os.chmod(path.name, 0o660, dir_fd=directory, follow_symlinks=False)
        listener.listen(16)
    except BaseException:
        if listener is not None:
            listener.close()
        raise
    else:
        return listener
    finally:
        os.close(directory)


def _observation_descriptor(observer: dict) -> int | None:
    descriptor = None
    listener = None
    try:
        helper = decode(read(CONFIG / 'helper.json', 64 * 1024, private=True), 64 * 1024)
        if helper.get('observer_uid') != observer['uid'] or helper.get(
            'observations_socket'
        ) != str(OBSERVATIONS):
            msg = 'Policy observation identity is unavailable.'
            raise PolicyRuntimeError(msg)
        listener = observation_listener(observer)
        if listener.fileno() != OBSERVATION_LISTENER_FD:
            try:
                os.fstat(5)
            except OSError as error:
                if error.errno != errno.EBADF:  # Never overwrite another live descriptor.
                    raise
            else:
                msg = 'Optional observation descriptor is occupied.'
                raise PolicyRuntimeError(msg)
            os.dup2(listener.fileno(), 5, inheritable=True)
            descriptor = 5
            listener.close()
        else:
            listener.set_inheritable(inheritable=True)
            descriptor = listener.detach()
        listener = None
    except (OSError, KeyError, TypeError, ValueError):
        if listener is not None:
            listener.close()
        if descriptor is not None:
            os.close(descriptor)
            descriptor = None
        sys.stderr.write(
            'policy-runtime: optional observations unavailable; starting enforcement\n'
        )
    return descriptor


def serve(contract_path: Path = CONTRACT) -> None:
    """Become the fixed helper, with two mandatory and at most one optional FD."""
    if os.geteuid() != 0:
        msg = 'Policy helper launch requires root.'
        raise PolicyRuntimeError(msg)
    environment = dict(os.environ)
    if (
        environment.get('LISTEN_PID') != str(os.getpid())
        or environment.get('LISTEN_FDS') != '2'
        or environment.get('LISTEN_FDNAMES') not in ('requests:status', 'status:requests')
    ):
        msg = 'Policy helper requires its two supervisor sockets.'
        raise PolicyRuntimeError(msg)
    contract = load_contract(contract_path)
    observer = contract.get('observer')
    descriptor = _observation_descriptor(observer) if observer is not None else None
    if descriptor is not None:
        environment['LISTEN_FDS'] = '3'
        environment['LISTEN_FDNAMES'] += ':observations'
    try:
        os.execve(
            contract['helper_executable'],
            [
                contract['helper_executable'],
                '-config-directory',
                str(CONFIG),
                '-binding-directory',
                str(BINDINGS),
            ],
            environment,
        )
    finally:
        if descriptor is not None:
            os.close(descriptor)


def guard_device_matches(nft: str, hook: dict, name: str, interface: str) -> bool:
    """Verify that the nftables guard hook applies to the selected interface."""
    if 'dev' in hook or 'devs' in hook:
        return hook.get('dev') == interface and 'devs' not in hook
    # nft 1.0.9 can omit the device in JSON even for a single-device hook.
    # Its numeric text listing identifies the interface. Match the entire chain
    # so multiple devices, extra rules or a different policy cannot qualify.
    listing = subprocess.run(
        [nft, '-n', 'list', 'chain', 'netdev', 'lanrith_identity', name],
        capture_output=True,
        check=True,
        timeout=5,
    )
    expected = (
        f'table netdev lanrith_identity {{ chain {name} {{ type filter hook egress '
        f'device "{interface}" priority 0; policy accept; jump tp_identity }} }}'
    )
    return (
        len(listing.stdout) <= MAX_NFT_LISTING_BYTES
        and listing.stdout.split() == expected.encode().split()
    )


def verify_guard_hooks(contract: dict) -> None:
    """Verify the installed guard chains and their hook identities."""
    listing = subprocess.run(
        [
            contract['nft_executable'],
            '-j',
            '-n',
            '-t',
            'list',
            'table',
            'netdev',
            'lanrith_identity',
        ],
        capture_output=True,
        check=True,
        timeout=5,
    )
    # Match the pinned helper's complete nft program listing limit.
    rows = decode(listing.stdout, 16 * 1024 * 1024)['nftables']
    tables = [row['table'] for row in rows if 'table' in row]
    hooks = {row['chain']['name']: row['chain'] for row in rows if 'hook' in row.get('chain', {})}
    expected = {
        f'tp_egress_{index}': name for index, name in enumerate(contract['guard_interfaces'])
    }
    if len(tables) != 1 or tables[0].get('flags') or hooks.keys() != expected.keys():
        msg = 'Live policy guard table or hook inventory differs.'
        raise GuardReadinessError(msg)
    rules = {name: [] for name in expected}
    for row in rows:
        rule = row.get('rule', {})
        if rule.get('chain') in rules:
            rules[rule['chain']].append(rule['expr'])
    for name, interface in expected.items():
        hook = hooks[name]
        if (
            (hook.get('type'), hook.get('hook'), hook.get('prio'), hook.get('policy'))
            != ('filter', 'egress', 0, 'accept')
            or rules[name] != [[{'jump': {'target': 'tp_identity'}}]]
            or not guard_device_matches(contract['nft_executable'], hook, name, interface)
        ):
            raise GuardReadinessError('Live policy guard differs for interface ' + interface + '.')


def install_guards(contract_path: Path = CONTRACT) -> None:
    """Install the guards selected by the compiled policy contract."""
    if os.geteuid() != 0:
        msg = 'Policy guard installation requires root.'
        raise PolicyRuntimeError(msg)
    contract = load_contract(contract_path)
    pins = metadata(contract)
    wait_interfaces(contract)
    guards = read(Path(contract['profile_directory']) / 'guards.nft', 8 * 1024 * 1024, private=True)
    if hashlib.sha256(guards).hexdigest() != pins['guards_sha256']:
        msg = 'Policy guards changed after image verification.'
        raise PolicyRuntimeError(msg)
    # Re-declaring a table appends its rules. Replace this fixed guard table's
    # rules in one atomic batch, retaining set elements and their expiry times.
    # The main access table and its startup barrier remain untouched.
    batch = b'add table netdev lanrith_identity\nflush table netdev lanrith_identity\n' + guards
    command([contract['nft_executable'], '-f', '-'], data=batch)
    verify_guard_hooks(contract)


def initial_records(contract: dict) -> dict:
    """Ask the installed helper for its exact initial state in volatile storage."""
    with tempfile.TemporaryDirectory(prefix='initialize-', dir=ROOT) as temporary:
        root = Path(temporary)
        config, state = root / 'config', root / 'state'
        private_directory(config)
        private_directory(state)
        helper = decode(read(CONFIG / 'helper.json', 64 * 1024, private=True), 64 * 1024)
        helper['state_directory'] = str(state)
        atomic(config / 'helper.json', helper)
        command(
            [contract['helper_executable'], '-config-directory', str(config), '-initialize-state']
        )
        return {
            name: read(state / name, 4096, private=True)
            for name in ('state.json', 'ownership-epoch.json')
        }


def install_record(directory: int, name: str, value: bytes) -> None:
    """Publish a first-install state record from an unnamed temporary file."""
    # An unnamed inode cannot leave an ambiguous, half-written record after a
    # power loss. linkat publishes it once, and refuses to replace any survivor.
    fd = os.open('.', os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=directory)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(value)
        stream.flush()
        os.fsync(fd)
        os.link('/proc/self/fd/' + str(fd), name, dst_dir_fd=directory)
        os.fsync(directory)


def _store_names(directory_fd: int) -> set[str]:
    with os.scandir(directory_fd) as entries:
        return {entry.name for entry in entries}


def _verify_initial_record(state: Path, name: str, expected: bytes) -> None:
    try:
        info = (state / name).lstat()
        matches = (
            info.st_gid == 0
            and stat.S_IMODE(info.st_mode) == PRIVATE_FILE_MODE
            and read(state / name, 4096, private=True) == expected
        )
    except (OSError, ValueError):
        matches = False
    if not matches:
        raise EnrollmentError('First-install ' + name + ' differs from its initial record.')


def finish_install(contract: dict, state: Path, directory: int) -> None:
    """Complete first-install records after checking the directory and ownership lock."""
    expected = initial_records(contract)
    entries = _store_names(directory)
    if entries - {'.lock', *expected} or (entries and '.lock' not in entries):
        msg = 'First-install store contains unrecognized records.'
        raise EnrollmentError(msg)
    if 'ownership-epoch.json' in entries and 'state.json' not in entries:
        msg = 'First-install state.json is missing before the ownership counter.'
        raise EnrollmentError(msg)
    lock = os.open(
        '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory
    )
    try:
        info = os.fstat(lock)
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != PRIVATE_FILE_MODE
            or (info.st_uid, info.st_gid, info.st_nlink, info.st_size) != (0, 0, 1, 0)
        ):
            msg = 'First-install .lock metadata differs.'
            raise EnrollmentError(msg)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if _store_names(directory) != entries | {'.lock'}:
            msg = 'First-install store changed during lock acquisition.'
            raise EnrollmentError(msg)
        # Validate every survivor before touching a missing record.
        for name in expected:
            if name in entries:
                _verify_initial_record(state, name, expected[name])
        for name, value in expected.items():
            if name not in entries:
                install_record(directory, name, value)
        os.fsync(directory)
        atomic(ENROLLMENT, ENROLLED)
    finally:
        os.close(lock)


def _enrollment_marker() -> bytes | None:
    try:
        marker = read(ENROLLMENT, 128, private=True)
        group = ENROLLMENT.lstat().st_gid
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        msg = 'Policy enrollment marker is unreadable.'
        raise EnrollmentError(msg) from None
    if group != 0:
        msg = 'Policy enrollment marker is unreadable.'
        raise EnrollmentError(msg)
    return marker


def _store_token(directory: int, marker: bytes | None) -> bytes | None:
    try:
        return os.getxattr(directory, INSTALL_ID)
    except OSError as error:
        if error.errno != errno.ENODATA and not (
            marker == ENROLLED and error.errno == errno.ENOTSUP
        ):
            raise
        return None


def _begin_enrollment(state: Path, directory: int, token: bytes | None) -> tuple[bytes, bytes]:
    if _store_names(directory) or token == b'enrolled':
        msg = 'Unacknowledged policy store requires explicit recovery.'
        raise EnrollmentError(msg)
    if token is None:
        token = os.urandom(16).hex().encode()
        os.setxattr(directory, INSTALL_ID, token, os.XATTR_CREATE)
    if not re.fullmatch(b'[0-9a-f]{32}', token):
        msg = 'First-install store identity differs.'
        raise EnrollmentError(msg)
    os.fsync(directory)
    # StateDirectory and tmpfiles may have created these directories
    # on this boot. Persist their names before recording enrollment.
    for parent in (state.parent, state.parent.parent):
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    marker = b'installing-v2 ' + token + b'\n'
    atomic(ENROLLMENT, marker)
    return marker, token


def _validate_ownership_epoch(state: Path) -> None:
    epoch = exact(
        decode(read(state / 'ownership-epoch.json', 128, private=True), 128),
        {'schema_version', 'last'},
        'Ownership counter',
    )
    if (
        type(epoch['schema_version']) is not int
        or epoch['schema_version'] != 1
        or type(epoch['last']) is not int
        or not 0 <= epoch['last'] < MAX_OWNERSHIP_EPOCH
    ):
        raise ValueError


def enroll_or_recover(contract: dict) -> None:
    """Enroll a fresh policy store or recover an interrupted enrollment."""
    state = Path(contract['state_directory'])
    control = os.open(ENROLLMENT.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(control, fcntl.LOCK_EX)
        marker = _enrollment_marker()
        directory = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            token = _store_token(directory, marker)
            if marker is None:
                marker, token = _begin_enrollment(state, directory, token)
            # A previous process may have returned an fsync error after rename.
            # Make the visible marker durable before relying on its phase.
            os.fsync(control)
            if marker != ENROLLED:
                if (
                    token is None
                    or not re.fullmatch(b'[0-9a-f]{32}', token)
                    or marker != b'installing-v2 ' + token + b'\n'
                ):
                    msg = 'Pending enrollment does not match this store.'
                    raise EnrollmentError(msg)
                finish_install(contract, state, directory)
            if token is not None and token != b'enrolled':
                os.setxattr(directory, INSTALL_ID, b'enrolled', os.XATTR_REPLACE)
                os.fsync(directory)
        finally:
            os.close(directory)
        # Native recovery first closes the barrier, validates history and
        # restores only its deny classifiers, even if the counter is damaged.
        try:
            command(
                [contract['recover_executable'], '-config-directory', str(CONFIG), '-timeout', '5s']
            )
        except PolicyRuntimeError:
            msg = 'Native guard recovery from state.json failed.'
            raise EnrollmentError(msg) from None
        try:
            _validate_ownership_epoch(state)
        except (OSError, ValueError):
            msg = 'ownership-epoch.json requires explicit recovery.'
            raise EnrollmentError(msg) from None
    finally:
        os.close(control)


def bootstrap(contract_path: Path = CONTRACT) -> None:
    """Prepare and publish the installed policy runtime state."""
    if os.geteuid() != 0:
        msg = 'Policy runtime requires root.'
        raise PolicyRuntimeError(msg)
    contract = load_contract(contract_path)
    for path in (ROOT, CONFIG, GENERATION, BINDINGS, COLLECTOR):
        private_directory(path, parents=path == ROOT)
    private_directory(Path(contract['state_directory']), parents=True)
    private_directory(ENROLLMENT.parent, parents=True)
    profile = metadata(contract)
    mapping = translation_hash(contract)
    publish_runtime(contract, profile, mapping)
    empty_bindings()
    enroll_or_recover(contract)


def bindings_loop(
    contract_path: Path = CONTRACT, interval: int = 30, *, worker: bool = False
) -> None:
    """Refresh directory bindings at the configured interval."""
    if os.geteuid() != 0:
        msg = 'Policy binding refresh requires root.'
        raise PolicyRuntimeError(msg)
    contract = load_contract(contract_path)
    private_directory(BINDINGS)
    private_directory(COLLECTOR)
    while True:
        refresh_bindings(contract, worker=worker)
        time.sleep(interval)


def kernel_clock_state() -> int:
    """Query Linux clock discipline without granting permission to change it."""
    libc = ctypes.CDLL(None, use_errno=True)
    query = libc.adjtimex
    query.argtypes = [ctypes.c_void_p]
    query.restype = ctypes.c_int
    # An aligned, zeroed buffer is larger than Linux struct timex on supported
    # machines. Its modes field stays zero: this syscall only reads state.
    observation = (ctypes.c_long * 64)()
    state = query(ctypes.byref(observation))
    if state < 0:
        raise OSError(ctypes.get_errno(), 'Kernel clock observation failed.')
    return state


def wait_clock() -> None:
    """Keep startup guards closed during bounded initial time synchronization."""
    deadline = time.monotonic() + 90
    sys.stdout.write('policy-runtime: waiting up to 90 seconds for synchronized kernel time\n')
    sys.stdout.flush()
    while kernel_clock_state() != 0:  # TIME_OK; leap/error/unsynchronized states wait.
        if time.monotonic() >= deadline:
            msg = 'Synchronized kernel time is unavailable.'
            raise PolicyRuntimeError(msg)
        time.sleep(0.5)
    # This does not authorize a flow. The helper independently checks the full
    # kernel clock reading, policy generation and fresh grants before admission.


def main(arguments: Sequence[str] | None = None) -> int:
    """Dispatch a policy helper operation using the contract installed in the image."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        'operation',
        choices=(
            'install-guards',
            'bootstrap',
            'prepare-reader',
            'bindings-loop',
            'bindings-worker-loop',
            'serve',
            'wait-clock',
        ),
    )
    args = parser.parse_args(arguments)
    try:
        if args.operation == 'install-guards':
            install_guards()
        elif args.operation == 'bootstrap':
            bootstrap()
        elif args.operation == 'prepare-reader':
            contract = load_contract()
            prepare_reader(contract, credential(contract))
        elif args.operation == 'wait-clock':
            wait_clock()
        elif args.operation == 'serve':
            serve()
        else:
            bindings_loop(worker=args.operation == 'bindings-worker-loop')
    except (EnrollmentError, GuardReadinessError) as error:
        sys.stderr.write(('policy-runtime: ' + str(error)) + '\n')
        return 1
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        sys.stderr.write(
            ('policy-runtime: ' + type(error).__name__ + '; enforcement remains closed') + '\n'
        )
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
