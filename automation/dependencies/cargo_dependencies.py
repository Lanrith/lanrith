"""Reconstruct graph-preserving security patches without running upstream build scripts."""

from __future__ import annotations

import re
import tomllib
from typing import TYPE_CHECKING

from automation.common import MAX_OSV_QUERIES, document, fetch, osv_queries, require
from lanrith.build.packages import advisories, policy_cargo

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

REPOSITORY = 'Lanrith/router-policy-agent'
ECOSYSTEM = 'crates.io'
PATCH = re.compile(r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)')
IDENTITY = re.compile(r'(?:RUSTSEC-\d{4}-\d+|GHSA-[a-z0-9-]+|CVE-\d{4}-\d+)')
DIGEST = re.compile(r'[a-f0-9]{64}')
PREFIX_LENGTH = 4
LOCK_FORMAT = 4


def _queries(raw: bytes) -> list:
    value = tomllib.loads(raw.decode())
    require(
        set(value) == {'version', 'package'} and value['version'] == LOCK_FORMAT,
        'Expected a reviewed version 4 Cargo lock.',
    )
    seen = set()
    for item in value['package']:
        key = item['name'], item['version']
        require(
            key not in seen and re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', key[0]),
            'Ambiguous or invalid crate name.',
        )
        seen.add(key)
        if 'source' in item:
            require(
                item['source'] == policy_cargo.REGISTRY and DIGEST.fullmatch(item['checksum']),
                'Expected a checksummed crates.io archive.',
            )
        else:
            require(
                key[0] in policy_cargo.WORKSPACE and 'checksum' not in item,
                'Unknown local Cargo package.',
            )
    return advisories.cargo_queries(value)


def _index(name: str) -> list[dict]:
    lower = name.lower()
    if len(lower) >= PREFIX_LENGTH:
        prefix = lower[:2] + '/' + lower[2:4]
    elif len(lower) == PREFIX_LENGTH - 1:
        prefix = '3/' + lower[0]
    else:
        prefix = str(len(lower))
    raw = fetch('https://index.crates.io/' + prefix + '/' + lower)
    entries = [document(row) for row in raw.splitlines()]
    require(
        entries and all(row['name'] == name and DIGEST.fullmatch(row['cksum']) for row in entries),
        'Cargo index returned a different package or invalid archive digest.',
    )
    return entries


def _patch(query: dict) -> tuple:
    installed = PATCH.fullmatch(query['version'])
    require(installed, 'Prerelease or build metadata needs manual Cargo review.')
    name = query['package']['name']
    candidates = {}
    for release in _index(name):
        target = PATCH.fullmatch(release['vers'])
        if (
            not target
            or release['yanked'] is not False
            or target.groups()[:2] != installed.groups()[:2]
        ):
            continue
        patch = int(target[3])
        if patch > int(installed[3]):
            require(patch not in candidates, 'Ambiguous crates.io release.')
            candidates[patch] = release

    require(
        0 < len(candidates) <= MAX_OSV_QUERIES,
        'No bounded patch-only upgrade for ' + name + '. Review this dependency manually.',
    )
    ordered = [candidates[key] for key in sorted(candidates)]
    checks = osv_queries([dict(query, version=release['vers']) for release in ordered])
    require(
        all(isinstance(status.get('vulns', []), list) for status in checks),
        'Incomplete Cargo patch coverage.',
    )
    selected = next(
        (row for row, status in zip(ordered, checks, strict=True) if not status.get('vulns')), None
    )
    require(selected, 'No advisory-free patch for ' + name + '. Review this dependency manually.')
    return selected['vers'], selected['cksum']


def _rewrite(raw: bytes, query: dict, fixed: str, checksum: str) -> bytes:
    name, old = query['package']['name'], query['version']
    text = raw.decode()
    header = (
        f'[[package]]\nname = "{name}"\nversion = "{old}"\nsource = "{policy_cargo.REGISTRY}"\n'
    )
    pattern = re.escape(header) + r'checksum = "[a-f0-9]{64}"'
    replacement = (
        header.replace(f'version = "{old}"', f'version = "{fixed}"') + f'checksum = "{checksum}"'
    )
    updated, count = re.subn(pattern, replacement, text)
    require(count == 1, 'Unexpected Cargo.lock package format.')
    # Explicit versions occur in edges when multiple versions share a name.
    return updated.replace(f' "{name} {old}",\n', f' "{name} {fixed}",\n').encode()


def resolve(raw: bytes, reason: Callable) -> tuple[bytes, list]:
    """Compute only exact registry patch updates with a confirmed advisory and no new edges."""
    queries = _queries(raw)
    statuses = osv_queries(queries)
    result = raw
    reasons = []
    for query, status in zip(queries, statuses, strict=True):
        affected = status.get('vulns', [])
        require(isinstance(affected, list), 'Incomplete crate advisory status.')
        if not affected:
            continue
        fixed, checksum = _patch(query)
        name = query['package']['name']
        for item in affected:
            identity = item['id']
            require(IDENTITY.fullmatch(identity), 'Unexpected crate advisory identity.')
            reasons.append(reason(identity, ECOSYSTEM, name, query['version'], fixed))
        result = _rewrite(result, query, fixed, checksum)
    if reasons:
        _queries(result)
    return result, reasons


def update(root: Path, reason: Callable) -> list:
    """Leave manifests, the pinned compiler and retained legacy sources untouched."""
    path = root / 'Cargo.lock'
    require(path.is_file() and not path.is_symlink(), 'Missing regular Cargo.lock.')
    updated, reasons = resolve(path.read_bytes(), reason)
    if reasons:
        path.write_bytes(updated)
    return reasons


def validate(before: bytes, after: bytes, reasons: list, reason: Callable) -> None:
    """Independently reconstruct every changed byte from public inputs."""
    expected, records = resolve(before, reason)

    def key(row: dict) -> tuple:
        return row['package'], row['installed'], row['fixed'], row['id']

    require(
        records and expected == after and sorted(records, key=key) == sorted(reasons, key=key),
        'Cargo proposal differs from independent advisory and registry evidence.',
    )
