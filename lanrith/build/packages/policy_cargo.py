"""Check the Rust policy packages against an independently authenticated release pin."""

from __future__ import annotations

import json
import re
import tomllib
from typing import TYPE_CHECKING

from lanrith.build.packages import advisories
from lanrith.contracts.release.release import HEX, file_record, require, unique

if TYPE_CHECKING:
    from pathlib import Path

COMMANDS = {
    'router-policy-reader': {'router-policy-reader'},
    'router-policy-collector': {'router-policy-collector'},
    'router-policy-helper': {
        'router-policy-helper',
        'router-policy-status',
        'router-policy-recover',
        'router-policy-profile',
        'router-policy-check',
    },
}
WORKSPACE = {'policy', 'reconcile', 'evidence', 'linux', 'cli'}
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
DISTRIBUTION = 'lanrith-policy-cargo-v1'
MAX_FILE = 8 * 1024 * 1024


def _digest(path: Path) -> str:
    require(
        path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= MAX_FILE,
        'Invalid Rust dependency metadata file.',
    )
    return file_record(path)['sha256']


def _lock(data: dict, path: Path) -> list:
    require(_digest(path) == data['cargo_lock_sha256'], 'Policy Cargo.lock digest mismatch.')
    lock = tomllib.loads(path.read_text())
    packages = lock['package']
    records = data['crates']
    local = {p['name'] for p in packages if 'source' not in p}
    require(
        local == WORKSPACE and len(packages) == len(records) + len(local),
        'Incorrect Rust workspace inventory.',
    )

    by_id = {(r['name'], r['version']): r for r in records}
    require(len(by_id) == len(records), 'Repeated Rust package.')
    for package in packages:
        if 'source' not in package:
            continue
        record = by_id.pop((package['name'], package['version']), None)
        require(
            record
            and record.get('license')
            and package['source'] == REGISTRY
            and HEX.fullmatch(package['checksum'])
            and package['checksum'] == record['sha256'],
            'Cargo package differs from the authenticated inventory.',
        )
    require(not by_id, 'Unaccounted packages in Cargo inventory.')
    return advisories.cargo_queries(lock)


def _audit(data: dict) -> None:
    audit = data['audit']
    report = audit['report']
    require(
        audit['scanner'] == 'cargo-audit'
        and audit['version'] == '0.23.0'
        and re.fullmatch(r'[0-9a-f]{40}', report['database']['last-commit'])
        and report['lockfile']['dependency-count'] == len(data['crates']) + len(WORKSPACE)
        and report['settings']['ignore'] == []
        and report['settings']['target_arch'] == []
        and report['settings']['target_os'] == []
        and report['settings']['severity'] is None
        and report['warnings'] == {}
        and report['vulnerabilities'] == {'found': False, 'count': 0, 'list': []},
        'The RustSec dependency assessment failed or is incomplete.',
    )


def check_metadata(root: Path, package: str, selection: dict) -> dict:
    """Verify embedded dependency metadata without executing the package."""
    directory = root / 'usr/share/doc' / package
    path = directory / 'cargo.json'
    files = selection['files']
    require(_digest(path) == files['security.txt'], 'Unpinned policy dependency inventory.')
    data = json.loads(path.read_bytes(), object_pairs_hook=unique)
    require(
        data['schema'] == DISTRIBUTION
        and data['toolchain'] == '1.101.0'
        and data['source_commit'] == selection['source_commit'] == selection['workflow_commit']
        and selection['tag'] == 'v' + data['version']
        and data['sbom_sha256'] == files['sbom.cdx.json']
        and data['notices_sha256']
        == files['THIRD-PARTY-NOTICES']
        == _digest(directory / 'THIRD-PARTY-NOTICES')
        and set(data['binary_sha256']) == set.union(*COMMANDS.values()),
        'Rust release identity or inventory mismatch.',
    )
    _audit(data)
    queries = _lock(data, directory / 'Cargo.lock')
    return {
        'distribution': DISTRIBUTION,
        'source_commit': data['source_commit'],
        'rustc': data['toolchain'],
        'cargo_lock_sha256': data['cargo_lock_sha256'],
        'rustsec': data['audit'],
        'queries': queries,
        'crates': data['crates'],
        'binary_sha256': {command: data['binary_sha256'][command] for command in COMMANDS[package]},
    }


def assess(root: Path, package: Path, name: str, selection: dict) -> dict:
    """Check all three sets of binary identities and re-query current advisories."""
    require(
        name in COMMANDS and file_record(package)['sha256'] == selection['files'][package.name],
        'Invalid policy package selection.',
    )
    report = check_metadata(root, name, selection)
    directory = root / 'usr/bin'
    expected = set(COMMANDS[name])
    if name == 'router-policy-helper':
        expected.add('router-policy-operator-status')
        alias = directory / 'router-policy-operator-status'
        require(
            alias.is_symlink() and alias.readlink().as_posix() == 'router-policy-status',
            'Unexpected policy operator alias.',
        )
        marker = root / 'usr/share/router-policy-agent/additive-v1'
        require(
            not marker.is_symlink() and marker.read_bytes() == b'additive-v1\n',
            'Policy agent capability mismatch.',
        )
    require({path.name for path in directory.iterdir()} == expected, 'Incomplete policy package.')
    for command, checksum in report['binary_sha256'].items():
        path = directory / command
        require(
            path.is_file() and not path.is_symlink() and file_record(path)['sha256'] == checksum,
            'Policy command differs from its authenticated Rust build.',
        )
    result = advisories.report(report['queries'])
    require(not result['findings'], 'Unresolved Rust dependency advisories.')
    report.update(
        package_sha256=selection['files'][package.name],
        advisory_feed_sha256=result['feed_sha256'],
        findings=[],
    )
    return report
