"""Read optional owner build inputs without installing their source files."""

import hashlib
import json
import os
import re
import shutil
import stat
from pathlib import Path, PurePosixPath
from typing import NamedTuple, Never

from lanrith.build import credential_image, extensions, owner_workflow
from lanrith.build.boot import boot_policy
from lanrith.build.release import trust
from lanrith.compiler import render as config
from lanrith.contracts.release import release

PERMISSION_BITS = 0o777

FILES = {
    'target_facts': 'hardware-facts.json',
    'retained_allocations': 'translation-allocations.json',
}


def _invalid_number(_token: str) -> Never:
    message = 'Invalid owner input number.'
    raise release.ReleaseError(message)


def snapshot(owner: Path, destination: Path, records: dict) -> Path:
    """Copy admitted bytes through pinned directory handles before key access."""
    release.require(
        owner.is_dir()
        and owner.resolve() == owner.absolute()
        and not owner.is_symlink()
        and destination.parent.resolve() == destination.parent.absolute()
        and not destination.exists()
        and not destination.is_symlink(),
        'Owner snapshot needs canonical source and a new private destination.',
    )
    release.require(
        isinstance(records, dict) and records and all(isinstance(name, str) for name in records),
        'Owner snapshot has no valid admitted inventory.',
    )
    destination.mkdir(mode=0o700)
    try:
        for name, record in sorted(records.items()):
            path = PurePosixPath(name)
            release.require(
                isinstance(name, str)
                and not path.is_absolute()
                and '..' not in path.parts
                and path.parts
                and path.as_posix() == name
                and isinstance(record, dict)
                and set(record) == {'name', 'size', 'sha256', 'mode'}
                and record['name'] == path.name
                and type(record['size']) is int
                and record['size'] > 0
                and type(record['mode']) is int
                and 0 <= record['mode'] <= PERMISSION_BITS
                and isinstance(record['sha256'], str)
                and release.HEX.fullmatch(record['sha256']),
                'Invalid admitted owner snapshot entry.',
            )
            directory = os.open(owner, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                for component in path.parts[:-1]:
                    child = os.open(
                        component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory
                    )
                    os.close(directory)
                    directory = child
                descriptor = os.open(
                    path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
                )
            finally:
                os.close(directory)
            with os.fdopen(descriptor, 'rb') as source:
                before = os.fstat(source.fileno())
                release.require(
                    stat.S_ISREG(before.st_mode)
                    and before.st_nlink == 1
                    and before.st_size == record['size']
                    and stat.S_IMODE(before.st_mode) == record['mode'],
                    'Owner snapshot source metadata changed.',
                )
                target = destination / name
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                opened = os.open(
                    target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
                )
                digest, remaining = hashlib.sha256(), record['size']
                with os.fdopen(opened, 'wb') as output:
                    while remaining:
                        data = source.read(min(1024 * 1024, remaining))
                        release.require(data, 'Owner snapshot source was truncated.')
                        output.write(data)
                        digest.update(data)
                        remaining -= len(data)
                    after = os.fstat(source.fileno())
                    release.require(
                        not source.read(1)
                        and digest.hexdigest() == record['sha256']
                        and (
                            before.st_dev,
                            before.st_ino,
                            before.st_size,
                            before.st_mtime_ns,
                            before.st_ctime_ns,
                        )
                        == (
                            after.st_dev,
                            after.st_ino,
                            after.st_size,
                            after.st_mtime_ns,
                            after.st_ctime_ns,
                        ),
                        'Owner input changed during snapshot.',
                    )
                    output.flush()
                    os.fchmod(output.fileno(), record['mode'])
                    os.fsync(output.fileno())
    except BaseException:
        shutil.rmtree(destination)
        raise
    return destination


def load(owner: Path, value: dict) -> tuple[dict, dict]:
    """Validate one immutable input set for admission, assembly and evidence."""
    release.require(
        isinstance(owner, Path)
        and owner.is_dir()
        and owner.resolve() == owner.absolute()
        and not owner.is_symlink(),
        'Owner build inputs require a canonical directory.',
    )
    options, records = config.inline_inputs(value), {}
    for argument, name in FILES.items():
        path = owner / name
        if not path.exists() and not path.is_symlink():
            continue
        release.require(
            argument not in options, f'{name} duplicates an inline configuration input.'
        )
        raw = release.read(path, 1024 * 1024)
        try:
            item = json.loads(
                raw,
                object_pairs_hook=release.unique,
                parse_constant=_invalid_number,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
            msg = 'Invalid owner build input JSON.'
            raise release.ReleaseError(msg) from error
        release.require(isinstance(item, dict), 'Owner build inputs must be JSON objects.')
        options[argument] = item
        records[name] = {'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    # Rendering validates ownership, allocations and their component references
    # before signing material is opened. No source file is emitted here.
    config.render(value, **options)
    return options, records


def integration_pins(owner: Path, value: dict) -> dict:
    """Verify each selected extension against its declared digest in the owner checkout."""
    if not value['extensions']:
        return {}
    selected = json.loads(
        release.read(owner / 'extensions.lock', 65536), object_pairs_hook=release.unique
    )
    release.require(
        set(selected) == set(value['extensions']), 'Integration lock differs from configuration.'
    )
    result = {}
    for name, digest in selected.items():
        directory = owner / 'extensions' / name
        admitted = extensions.admit(directory, digest)
        release.require(admitted['id'] == name, 'Integration identity differs from its lock.')
        result[name] = (directory, digest)
    return result


class OwnerAdmission(NamedTuple):
    """Public inputs shared by the owner check and build admission."""

    value: dict
    selection: dict
    integrations: dict
    records: dict
    sources: dict


def admit_owner(owner: Path) -> OwnerAdmission:
    """Check owner inputs, trust and workflow identity without secrets."""
    value = config.load(owner / 'config.yaml')
    selection = trust.lock(owner / 'platform.lock')
    keys = [release.public_key(owner / 'trust' / name) for name in ('boot.crt', 'evidence.crt')]
    release.require(keys[0] != keys[1], 'Boot and evidence signing authorities must be separate.')
    pins = integration_pins(owner, value)
    _, records = load(owner, value)
    if value['hardware']['boot'].get('tpm', 'required') == 'required':
        pcr_certificate = owner / 'trust/pcr.crt'
        boot_policy.certificate_key(
            pcr_certificate if pcr_certificate.exists() else owner / 'trust/boot.crt'
        )
    release.require(
        value['hostname'] != 'example-router'
        and not any(
            'RXhhbXBsZU9ubHlOb3RB' in key for key in value['administration']['authorized_keys']
        ),
        'Replace the example hostname and administrator key.',
    )
    release.require(
        value['hardware'].get('machine_id')
        not in (None, '0123456789abcdef0123456789abcdef', 'fedcba9876543210fedcba9876543210'),
        'Select a permanent device identity.',
    )

    workflow_pins = []
    for workflow in (owner / '.github/workflows').glob('*.yml'):
        workflow_pins.extend(
            re.findall(
                r'Lanrith/lanrith/\.github/workflows/consumer(?:-qualification)?\.yml@([^\s]+)',
                workflow.read_text(),
            )
        )
    release.require(
        workflow_pins == [selection['signer_commit']],
        'Owner workflow pin differs from the platform lock.',
    )

    expected = credential_image.inventory(value, pins)
    selected = credential_image.selected_sources(value, expected)
    uses_environment = any('env' in source for source in selected.values())
    workflow = owner / '.github/workflows/build.yml'
    if uses_environment or workflow.is_file():
        owner_workflow.validate(workflow, selection['signer_commit'], required=uses_environment)
    return OwnerAdmission(value, selection, pins, records, selected)


def validate_owner(owner: Path) -> dict:
    """List the verified configuration and active references without resolving secret values."""
    value, selection, _, _, selected = admit_owner(owner)
    return {
        'hostname': value['hostname'],
        'networks': sorted(value['networks']),
        'services': sorted(name for name, item in value['services'].items() if item.get('enabled')),
        'access_rules': len(value['access'].get('rules', [])),
        'credentials': {name: source.get('env') for name, source in selected.items()},
        'platform': selection['version'],
    }
