"""Seal and verify candidate-bound security campaign evidence."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from lanrith.contracts.release.release import (
    MAX_DEPLOYMENT_SEQUENCE,
    canonical,
    public_key,
    read,
    require,
    unique,
)

MAX_PLATFORM_VERSION_LENGTH = 64
MAX_CAMPAIGN_UPDATES = 64
MAX_CAMPAIGN_CLONES = 256
MAX_CAMPAIGN_DEVIATIONS = 256
MAX_DEVIATION_LENGTH = 1024
MIN_CAMPAIGN_PATHS = 3
MAX_CAMPAIGN_PATHS = 1024
PRIVATE_KEY_MODE = 0o600


HEX = re.compile(r'[0-9a-f]{64}\Z')
COMMIT = re.compile(r'[0-9a-f]{40}\Z')
IDENTIFIER = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z')
OUTPUTS = {'manifest.json', 'manifest.sig'}
MAXIMUM_FILES = 20000
MAXIMUM_FILE = 16 * 1024**3
MAXIMUM_TOTAL = 128 * 1024**3


def digest(value: str, name: str) -> str:
    """Validate and return the named SHA-256 digest."""
    require(isinstance(value, str) and HEX.fullmatch(value), 'Invalid ' + name + ' digest.')
    return value


def campaign(value: dict) -> dict:
    """Validate the independently prepared candidate/facility binding."""
    require(
        isinstance(value, dict)
        and set(value)
        == {
            'schema',
            'campaign_id',
            'candidate',
            'environment',
            'updates',
            'clones',
            'deviations',
            'required_paths',
        },
        'Invalid campaign binding.',
    )
    require(
        value['schema'] == 1
        and isinstance(value['campaign_id'], str)
        and IDENTIFIER.fullmatch(value['campaign_id']),
        'Invalid campaign identity.',
    )
    candidate = value['candidate']
    require(
        isinstance(candidate, dict)
        and set(candidate)
        == {
            'source_commit',
            'image_id',
            'platform_version',
            'deployment_sequence',
            'configuration_sha256',
            'factory_release_sha256',
            'owner_configuration_sha256',
            'local_patch_sha256',
            'lab_certificate_sha256',
        },
        'Invalid candidate binding.',
    )
    require(
        COMMIT.fullmatch(candidate['source_commit'])
        and isinstance(candidate['image_id'], str)
        and IDENTIFIER.fullmatch(candidate['image_id'])
        and isinstance(candidate['platform_version'], str)
        and 1 <= len(candidate['platform_version']) <= MAX_PLATFORM_VERSION_LENGTH
        and type(candidate['deployment_sequence']) is int
        and 1 <= candidate['deployment_sequence'] <= MAX_DEPLOYMENT_SEQUENCE,
        'Invalid candidate identity.',
    )
    for key in (
        'configuration_sha256',
        'factory_release_sha256',
        'owner_configuration_sha256',
        'local_patch_sha256',
        'lab_certificate_sha256',
    ):
        digest(candidate[key], key)
    environment = value['environment']
    require(
        isinstance(environment, dict)
        and set(environment)
        == {
            'hardware_profile',
            'firmware_sha256',
            'secure_boot_variables_sha256',
            'disk_baseline_sha256',
            'tpm_baseline_sha256',
        },
        'Invalid campaign environment.',
    )
    require(
        isinstance(environment['hardware_profile'], str)
        and IDENTIFIER.fullmatch(environment['hardware_profile']),
        'Invalid hardware profile.',
    )
    for key in set(environment) - {'hardware_profile'}:
        digest(environment[key], key)
    updates = value['updates']
    require(
        isinstance(updates, list)
        and len(updates) <= MAX_CAMPAIGN_UPDATES
        and all(
            isinstance(item, dict)
            and set(item) == {'deployment_sequence', 'release_sha256'}
            and type(item['deployment_sequence']) is int
            and candidate['deployment_sequence']
            < item['deployment_sequence']
            <= MAX_DEPLOYMENT_SEQUENCE
            and isinstance(item['release_sha256'], str)
            and HEX.fullmatch(item['release_sha256'])
            for item in updates
        )
        and len({item['deployment_sequence'] for item in updates}) == len(updates),
        'Invalid update-candidate binding.',
    )
    clones = value['clones']
    require(
        isinstance(clones, list)
        and 1 <= len(clones) <= MAX_CAMPAIGN_CLONES
        and all(
            isinstance(item, dict)
            and set(item) == {'id', 'disk_sha256', 'efi_variables_sha256', 'tpm_state_sha256'}
            and isinstance(item['id'], str)
            and IDENTIFIER.fullmatch(item['id'])
            and all(
                isinstance(item[key], str) and HEX.fullmatch(item[key])
                for key in ('disk_sha256', 'efi_variables_sha256', 'tpm_state_sha256')
            )
            for item in clones
        )
        and len({item['id'] for item in clones}) == len(clones),
        'Invalid test-clone binding.',
    )
    require(
        isinstance(value['deviations'], list)
        and len(value['deviations']) <= MAX_CAMPAIGN_DEVIATIONS
        and all(
            isinstance(item, str) and 1 <= len(item) <= MAX_DEVIATION_LENGTH and '\n' not in item
            for item in value['deviations']
        ),
        'Invalid campaign deviation.',
    )
    paths = value['required_paths']
    require(
        isinstance(paths, list)
        and len(paths) == len(set(paths))
        and MIN_CAMPAIGN_PATHS <= len(paths) <= MAX_CAMPAIGN_PATHS
        and 'report.md' in paths
        and 'campaign.json' in paths
        and any(path.startswith('harness/') for path in paths)
        and any(path.startswith('evidence/') for path in paths),
        'Campaign required paths are incomplete.',
    )
    for name in paths:
        path = Path(name)
        require(
            not path.is_absolute()
            and path.as_posix() == name
            and '..' not in path.parts
            and all(IDENTIFIER.fullmatch(part) for part in path.parts),
            'Unsafe required evidence path.',
        )
    return value


def record(path: Path, name: str) -> dict:
    """Record the size and digest of a stable regular file in the evidence bundle."""
    digest_value = hashlib.sha256()
    size = 0
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1
            and before.st_size <= MAXIMUM_FILE,
            'Evidence member is not an exclusive bounded regular file.',
        )
        while block := stream.read(1024 * 1024):
            size += len(block)
            require(size <= MAXIMUM_FILE, 'Evidence member grew beyond its bound.')
            digest_value.update(block)
        after = os.fstat(stream.fileno())
        require(
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            and size == before.st_size,
            'Evidence member changed during inspection.',
        )
    return {'name': name, 'size': size, 'sha256': digest_value.hexdigest()}


def inventory(root: Path) -> list[dict]:
    """Collect the evidence files under the selected absolute bundle directory."""
    require(
        root.is_absolute() and root.is_dir() and not root.is_symlink() and root.resolve() == root,
        'Evidence bundle directory must be canonical.',
    )
    files, total = [], 0
    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root).as_posix()
        require(
            not path.is_symlink() and (path.is_dir() or path.is_file()),
            'Evidence bundle contains a link or special file.',
        )
        if path.is_file() and relative not in OUTPUTS:
            item = record(path, relative)
            files.append(item)
            total += item['size']
            require(
                len(files) <= MAXIMUM_FILES and total <= MAXIMUM_TOTAL,
                'Evidence bundle exceeds its inventory bound.',
            )
    return files


def document(root: Path) -> dict:
    """Bind the evidence inventory to its campaign and required subjects."""
    binding = campaign(
        json.loads(read(root / 'campaign.json', 1024 * 1024), object_pairs_hook=unique)
    )
    files = inventory(root)
    names = {item['name'] for item in files}
    require(
        set(binding['required_paths']) <= names, 'Campaign evidence is missing a required path.'
    )
    return {
        'schema': 1,
        'campaign_id': binding['campaign_id'],
        'candidate': binding['candidate'],
        'campaign_sha256': next(
            item['sha256'] for item in files if item['name'] == 'campaign.json'
        ),
        'files': files,
    }


def seal(root: Path, private_key: Path) -> dict:
    """Sign and publish a new manifest for the complete evidence bundle."""
    require(
        not any((root / name).exists() or (root / name).is_symlink() for name in OUTPUTS),
        'Evidence seal already exists.',
    )
    data = canonical(document(root))
    key = private_key.stat(follow_symlinks=False)
    require(
        stat.S_ISREG(key.st_mode) and stat.S_IMODE(key.st_mode) == PRIVATE_KEY_MODE,
        'Evidence signing key must be a private regular file.',
    )
    result = subprocess.run(
        ['/usr/bin/openssl', 'dgst', '-sha256', '-sign', str(private_key)],
        check=False,
        input=data,
        capture_output=True,
        timeout=30,
    )
    require(result.returncode == 0 and result.stdout, 'Evidence signing failed.')
    for name, content in (('manifest.json', data), ('manifest.sig', result.stdout)):
        descriptor = os.open(
            root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644
        )
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    return json.loads(data)


def verify(root: Path, certificate: str | Path) -> dict:
    """Verify the bundle signature and check its manifest against the files on disk."""
    data = read(root / 'manifest.json', 16 * 1024 * 1024)
    signature = read(root / 'manifest.sig', 1024 * 1024)
    manifest = json.loads(data, object_pairs_hook=unique)
    require(
        isinstance(manifest, dict)
        and set(manifest) == {'schema', 'campaign_id', 'candidate', 'campaign_sha256', 'files'}
        and manifest['schema'] == 1
        and canonical(manifest) == data,
        'Evidence manifest is not canonical.',
    )
    expected = document(root)
    require(manifest == expected, 'Evidence manifest differs from the complete bundle.')
    with tempfile.TemporaryDirectory(prefix='lanrith-evidence-verify.') as temporary:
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
            timeout=30,
        )
        require(
            result.returncode == 0,
            'Evidence signature does not match the trusted evaluation authority.',
        )
    return manifest
