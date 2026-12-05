"""Validate signed Lanrith payloads without executing or extracting their contents."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, Never

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

MAX_MANIFEST_BYTES = 64 * 1024
MAX_CERTIFICATE_BYTES = 64 * 1024
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_VERSION_LENGTH = 64
MAX_DEPLOYMENT_SEQUENCE = 999_999_999

SCHEMA = 'lanrith-release-v1'
IMAGE_SCHEMA = 'lanrith-release-v3'
FIELDS = {
    'schema',
    'purpose',
    'image_id',
    'platform_version',
    'deployment_sequence',
    'configuration_sha256',
    'architecture',
    'artifacts',
}
ARTIFACT_FIELDS = {'role', 'name', 'size', 'sha256'}
ROLES = {
    'update': {'uki', 'root', 'verity', 'verity-sig'},
    'factory': {'uki', 'root', 'verity', 'verity-sig', 'disk', 'initrd', 'provisioner'},
    'recovery': {'uki', 'root', 'verity', 'verity-sig', 'disk', 'initrd'},
    'base': {'filesystem', 'initrd-filesystem', 'inventory', 'sbom', 'security', 'inputs', 'tools'},
}
CERTIFICATE = re.compile(
    r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----\n'
)
HEX = re.compile(r'[0-9a-f]{64}\Z')
VERSION = re.compile(
    r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
    r'(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?\Z'
)
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,191}\Z')


class ReleaseError(ValueError):
    """An artifact failed the release contract or signature policy."""


def require(condition: object, message: str) -> None:
    """Raise a release validation error when the supplied condition is false."""
    if not condition:
        raise ReleaseError(message)


def unique(pairs: Iterable[tuple[str, object]]) -> dict[str, object]:
    """Build a JSON object and reject duplicate field names before information is lost."""
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON field.')
        result[key] = value
    return result


def _invalid_number(_token: str) -> Never:
    message = 'Invalid JSON number.'
    raise ReleaseError(message)


def document(data: bytes) -> dict:
    """Parse a bounded release manifest and validate its target, sequence and artifact roles."""
    require(len(data) <= MAX_MANIFEST_BYTES, 'Release manifest exceeds its size limit.')
    try:
        value = json.loads(
            data,
            object_pairs_hook=unique,
            parse_constant=_invalid_number,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        msg = 'Invalid release manifest.'
        raise ReleaseError(msg) from error
    require(
        isinstance(value, dict)
        and value.get('schema') == (SCHEMA if value.get('purpose') == 'base' else IMAGE_SCHEMA),
        'Unsupported release schema.',
    )
    require(
        set(value) in (FIELDS, FIELDS | {'image_contract'}),
        'Release manifest fields differ.',
    )
    if 'image_contract' in value:
        require(value['purpose'] in ('update', 'factory'), 'Unexpected image contract.')
        from lanrith.contracts.release.image_contract import validate

        validate(value['image_contract'])

    purpose = value['purpose']
    require(isinstance(purpose, str) and purpose in ROLES, 'Unsupported release purpose.')
    require(
        isinstance(value['image_id'], str)
        and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', value['image_id']),
        'Invalid image identity.',
    )
    require(
        isinstance(value['platform_version'], str)
        and len(value['platform_version']) <= MAX_VERSION_LENGTH
        and VERSION.fullmatch(value['platform_version']),
        'Invalid semantic platform version.',
    )
    sequence = value['deployment_sequence']
    require(
        type(sequence) is int
        and 0 <= sequence <= MAX_DEPLOYMENT_SEQUENCE
        and (sequence > 0 or purpose == 'base'),
        'Invalid deployment sequence.',
    )
    require(
        isinstance(value['configuration_sha256'], str)
        and HEX.fullmatch(value['configuration_sha256']),
        'Invalid configuration digest.',
    )
    require(value['architecture'] in ('x86-64', 'arm64'), 'Unsupported architecture identity.')

    artifacts = value['artifacts']
    require(
        isinstance(artifacts, list) and len(artifacts) == len(ROLES[purpose]),
        'Incomplete artifact set.',
    )

    roles, names = set(), set()
    for artifact in artifacts:
        require(
            isinstance(artifact, dict) and set(artifact) == ARTIFACT_FIELDS,
            'Artifact fields differ.',
        )
        role, name = artifact['role'], artifact['name']
        require(
            isinstance(role, str) and role in ROLES[purpose] and role not in roles,
            'Unknown or duplicate artifact role.',
        )
        require(
            isinstance(name, str)
            and NAME.fullmatch(name)
            and name not in names
            and name not in {'release.json', 'release.json.sig'},
            'Unsafe or duplicate artifact name.',
        )
        require(
            type(artifact['size']) is int and 0 < artifact['size'] <= 2**40,
            'Invalid artifact size.',
        )
        require(
            isinstance(artifact['sha256'], str) and HEX.fullmatch(artifact['sha256']),
            'Invalid artifact digest.',
        )
        roles.add(role)
        names.add(name)

    require(roles == ROLES[purpose], 'Incomplete artifact set.')
    return value


def read(path: str | Path, maximum: int, *, dir_fd: int | None = None) -> bytes:
    """Read one bounded regular file and verify that its metadata stayed stable."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum,
            'Unsafe release file metadata.',
        )
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        require(
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            and len(data) == before.st_size,
            'Release file changed during inspection.',
        )
        return data


def file_record(path: Path, *, progress: Callable[[int], None] | None = None) -> dict:
    """Hash an artifact and record its name and size after checking for concurrent writes."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size > 0,
            'Artifact is not an exclusive regular file.',
        )
        digest, size = hashlib.sha256(), 0
        while block := stream.read(1024 * 1024):
            digest.update(block)
            size += len(block)
            if progress is not None:
                progress(size)
        after = os.fstat(stream.fileno())
        require(
            (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            and size == before.st_size,
            'Artifact changed during inspection.',
        )
        return {'name': path.name, 'size': size, 'sha256': digest.hexdigest()}


def canonical(value: object) -> bytes:
    """Serialize a JSON value to the exact bytes used for release digests and signatures."""
    return (
        json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode() + b'\n'
    )


class ManifestIdentity(NamedTuple):
    """Image identity and build configuration recorded in the release manifest."""

    purpose: str
    version: str
    sequence: int
    configuration_sha256: str
    image_id: str = 'lanrith'
    architecture: str = 'x86-64'


def unsigned_manifest(
    root: Path,
    *,
    identity: ManifestIdentity,
    files: dict[str, str],
    image_contract: dict | None = None,
) -> dict:
    """Build and validate a manifest from the selected artifacts on disk."""
    require(set(files) == ROLES.get(identity.purpose), 'Incomplete artifact role selection.')
    artifacts = []
    for role, name in sorted(files.items()):
        require(isinstance(name, str) and NAME.fullmatch(name), 'Unsafe artifact name.')
        artifacts.append({'role': role, **file_record(root / name)})
    value = {
        'schema': SCHEMA if identity.purpose == 'base' else IMAGE_SCHEMA,
        'purpose': identity.purpose,
        'image_id': identity.image_id,
        'platform_version': identity.version,
        'deployment_sequence': identity.sequence,
        'configuration_sha256': identity.configuration_sha256,
        'architecture': identity.architecture,
        'artifacts': artifacts,
    }
    if image_contract is not None:
        require(
            identity.purpose in ('update', 'factory'),
            'Only installed images declare an image contract.',
        )
        value['image_contract'] = image_contract
    return document(canonical(value))


def public_key(certificate: str | Path) -> bytes:
    """Extract the signing public key from a bounded PEM or DER certificate."""
    encoded = read(certificate, MAX_CERTIFICATE_BYTES)
    encoding = 'PEM' if encoded.startswith(b'-----BEGIN CERTIFICATE-----') else 'DER'
    result = subprocess.run(
        ['/usr/bin/openssl', 'x509', '-inform', encoding, '-pubkey', '-noout'],
        check=False,
        input=encoded,
        capture_output=True,
        timeout=15,
    )
    require(
        result.returncode == 0 and result.stdout.startswith(b'-----BEGIN PUBLIC KEY-----'),
        'Trusted certificate is invalid.',
    )
    return result.stdout


class ReleasePolicy(NamedTuple):
    """Release identity and freshness requirements supplied by the verifier."""

    purpose: str
    image_id: str
    minimum_sequence: int = 0
    expected_configuration: str | None = None
    expected_version: str | None = None


def authenticated_manifest(
    data: bytes, signature: bytes, certificate: str | Path, *, policy: ReleasePolicy
) -> dict:
    """Authenticate bounded private metadata before using its payload declarations."""
    require(
        0 < len(data) <= MAX_MANIFEST_BYTES and 0 < len(signature) <= MAX_SIGNATURE_BYTES,
        'Invalid release metadata size.',
    )
    with tempfile.TemporaryDirectory(prefix='lanrith-release-verify.') as temporary:
        directory = Path(temporary)
        (directory / 'public.pem').write_bytes(public_key(certificate))
        (directory / 'manifest').write_bytes(data)
        (directory / 'signature').write_bytes(signature)
        result = subprocess.run(
            [
                '/usr/bin/openssl',
                'pkeyutl',
                '-verify',
                '-pubin',
                '-inkey',
                str(directory / 'public.pem'),
                '-sigfile',
                str(directory / 'signature'),
                '-rawin',
                '-digest',
                'sha256',
                '-in',
                str(directory / 'manifest'),
            ],
            check=False,
            capture_output=True,
            timeout=15,
        )
        require(result.returncode == 0, 'Release signature does not match trusted certificate.')

    value = document(data)
    require(
        value['purpose'] == policy.purpose and value['image_id'] == policy.image_id,
        'Release purpose or image identity differs.',
    )
    require(
        type(policy.minimum_sequence) is int
        and value['deployment_sequence'] > policy.minimum_sequence,
        'Release is not newer than the admitted deployment sequence.',
    )
    if policy.expected_configuration is not None:
        require(
            value['configuration_sha256'] == policy.expected_configuration,
            'Configuration digest differs.',
        )
    if policy.expected_version is not None:
        require(value['platform_version'] == policy.expected_version, 'Platform version differs.')
    return value


def verify(
    root: Path,
    certificate: str | Path,
    *,
    policy: ReleasePolicy,
    before_hashing: Callable[[int], object] | None = None,
) -> dict:
    """Verify with a caller-owned certificate; payload metadata never chooses trust."""
    require(
        root.is_dir() and not root.is_symlink() and root.resolve() == root.absolute(),
        'Release directory must be canonical.',
    )
    data = read(root / 'release.json', MAX_MANIFEST_BYTES)
    signature = read(root / 'release.json.sig', MAX_SIGNATURE_BYTES)
    value = authenticated_manifest(
        data,
        signature,
        certificate,
        policy=policy,
    )

    names = {item['name'] for item in value['artifacts']}
    require(
        {entry.name for entry in root.iterdir()} == names | {'release.json', 'release.json.sig'},
        'Release contains unmanifested files.',
    )
    if before_hashing is not None:
        before_hashing(sum(item['size'] for item in value['artifacts']))
    for artifact in value['artifacts']:
        actual = file_record(root / artifact['name'])
        require(
            all(actual[key] == artifact[key] for key in actual), 'Artifact size or digest differs.'
        )
    require(
        read(root / 'release.json', MAX_MANIFEST_BYTES) == data
        and read(root / 'release.json.sig', MAX_SIGNATURE_BYTES) == signature,
        'Release metadata changed during inspection.',
    )
    return value
