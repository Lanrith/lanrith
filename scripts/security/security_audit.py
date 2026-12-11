#!/usr/bin/env python3
"""Rescan a retained public package inventory without rebuilding or executing it."""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[2]))
from lanrith.build.packages import advisories, embedded, npm_advisories, published
from lanrith.build.release import archive as handoff
from lanrith.contracts.release.release import ReleaseError, canonical, file_record, require

if TYPE_CHECKING:
    from collections.abc import Sequence
    from os import PathLike
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


MAX_DIAGNOSTIC_FILES = 64

GOVULNCHECK_FINDINGS = 3


def retained_binary_names(components: dict) -> set:
    """Determine which component binaries must be present in the retained scan evidence."""
    names = {
        'alloy',
        'alloy-beyla',
        'prometheus-node-exporter',
        'discovery-bridge',
        'router-policy-helper',
        'router-policy-reader',
        'router-policy-collector',
        'router-policy-check',
        'router-policy-status',
        'router-policy-recover',
    }
    if 'chrony-exporter' in components:
        names.add('prometheus-chrony-exporter')
    # Published inventories predate the Phase B profile compiler. Require it
    # precisely when the authenticated component evidence includes that binary.
    if any(
        'router-policy-profile' in component.get('binary_sha256', {})
        for component in components.values()
    ):
        names.add('router-policy-profile')
    return names


def dependency_scan(
    queries: list,
    name: str,
    destination: Path,
    failures: list[str],
    scanner_errors: list[str],
) -> None:
    """Run the dependency advisory queries and retain diagnostics and scanner errors."""
    try:
        diagnostic = destination / (name + '-diagnostic.json')
        scanner = npm_advisories.report if name == 'alloy-ui-dependencies' else advisories.report
        value = scanner(queries, diagnostic=diagnostic)
        (destination / (name + '-advisories.json')).write_bytes(canonical(value))
        if value['findings']:
            sys.stdout.write(json.dumps(value['findings'], sort_keys=True) + '\n')
            sys.stdout.flush()
            failures.append(name)
    except (ReleaseError, ValueError, OSError, KeyError):
        failures.append(name)
        scanner_errors.append(name)


def archive_diagnostics(destination: Path) -> tuple:
    """Preserve raw bytes, including empty logs, in one digest-bound asset."""
    require(
        destination.is_dir()
        and not destination.is_symlink()
        and destination.resolve() == destination.absolute(),
        'Diagnostic directory is unsafe.',
    )
    paths = sorted(destination.iterdir())
    require(
        0 < len(paths) <= MAX_DIAGNOSTIC_FILES
        and all(
            re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+-]{0,99}', p.name)
            and p.name
            not in {
                'diagnostics.tar.gz',
                'security-assessment.json',
                'security-assessment.json.intoto.jsonl',
            }
            for p in paths
        ),
        'Diagnostic file inventory is unsafe or already packaged.',
    )
    records, payloads, total = {}, {}, 0
    for path in paths:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, 'rb') as stream:
            before = os.fstat(stream.fileno())
            require(
                stat.S_ISREG(before.st_mode)
                and before.st_nlink == 1
                and 0 <= before.st_size <= 16 * 1024 * 1024,
                'Diagnostic file metadata is unsafe.',
            )
            data = stream.read(16 * 1024 * 1024 + 1)
            after = os.fstat(stream.fileno())
            require(
                (
                    before.st_dev,
                    before.st_ino,
                    before.st_size,
                    before.st_mtime_ns,
                    before.st_ctime_ns,
                )
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                and len(data) == before.st_size,
                'Diagnostic file changed during inspection.',
            )
        total += len(data)
        require(total <= 64 * 1024 * 1024, 'Diagnostic inventory exceeds its size limit.')
        records[path.name] = hashlib.sha256(data).hexdigest()
        payloads[path.name] = data
    archive = destination / 'diagnostics.tar.gz'
    with (
        archive.open('xb') as target,
        gzip.GzipFile(fileobj=target, mode='wb', filename='', mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode='w', format=tarfile.USTAR_FORMAT) as bundle,
    ):
        for name, data in payloads.items():
            member = tarfile.TarInfo(name)
            member.size, member.mode, member.mtime = len(data), 0o644, 0
            member.uid = member.gid = 0
            member.uname = member.gname = ''
            bundle.addfile(member, io.BytesIO(data))
    return records, file_record(archive)


def support_decisions(completed: Sequence[tuple[Path, dict]]) -> None:
    """Record support decisions from the completed release assessments."""
    # Unknown scanner coverage cannot be retired as a known vulnerable release.
    # The newest stable release always remains supported and blocking if unsafe.
    if completed and completed[0][1]['result'] == 'pass' and not completed[0][1]['scanner_errors']:
        for destination, report in completed[1:]:
            if report['result'] != 'pass' and not report['scanner_errors']:
                report.update(
                    supported=False,
                    retirement_reason='superseded-vulnerable',
                    superseded_by=completed[0][1]['platform_version'],
                )
                (destination / 'security-assessment.json').write_bytes(canonical(report))


def _run(
    *argv: str | PathLike[str], check: bool = True, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    return subprocess.run(argv, check=check, stdin=subprocess.DEVNULL, **kwargs)


def _retained_releases() -> list[dict]:
    pages = json.loads(
        _run(
            'gh',
            'api',
            '--paginate',
            '--slurp',
            'repos/Lanrith/lanrith/releases?per_page=100',
            capture_output=True,
            text=True,
        ).stdout
    )
    require(
        isinstance(pages, list) and all(isinstance(page, list) for page in pages),
        'Retained release enumeration is malformed.',
    )
    releases = [item for page in pages for item in page]
    versions = [
        item
        for item in releases
        if not item['draft']
        and not item['prerelease']
        and __import__('re').fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', item['tag_name'])
    ]
    versions.sort(key=lambda item: tuple(map(int, item['tag_name'][1:].split('.'))), reverse=True)
    return versions


def _download_inputs(item: dict, work: Path) -> tuple[dict, dict]:
    _run(
        'gh',
        'release',
        'download',
        item['tag_name'],
        '--repo',
        'Lanrith/lanrith',
        '--dir',
        str(work),
        '--pattern',
        'selection.json',
        '--pattern',
        'selection.json.intoto.jsonl',
    )
    selection = json.loads((work / 'selection.json').read_text())
    _run(
        'gh',
        'attestation',
        'verify',
        str(work / 'selection.json'),
        '--bundle',
        str(work / 'selection.json.intoto.jsonl'),
        '--repo',
        'Lanrith/lanrith',
        '--signer-workflow',
        'Lanrith/lanrith/.github/workflows/build-base.yml',
        '--source-digest',
        selection['source_commit'],
        '--signer-digest',
        selection['signer_commit'],
        '--source-ref',
        'refs/heads/main',
        '--deny-self-hosted-runners',
    )
    names = [
        'inventory.json',
        'package-sources.json',
        'policy.json',
        'security.json',
        'go-binaries.tar.gz',
    ]
    for name in names:
        _run(
            'gh',
            'release',
            'download',
            item['tag_name'],
            '--repo',
            'Lanrith/lanrith',
            '--dir',
            str(work),
            '--pattern',
            name,
        )
        require(
            file_record(work / name)['sha256'] == selection['files'][name],
            'Retained security input differs.',
        )
    old = json.loads((work / 'security.json').read_text())
    return old, selection


def _scan_debian_packages(
    work: Path, destination: Path, item: dict
) -> tuple[bytes, list[str], list[str]]:
    with urllib.request.urlopen(
        'https://security-tracker.debian.org/tracker/data/json', timeout=90
    ) as response:
        data = response.read(256 * 1024 * 1024 + 1)
    require(0 < len(data) <= 256 * 1024 * 1024, 'Invalid Debian advisory feed size.')
    (work / 'tracker.json.gz').write_bytes(gzip.compress(data, mtime=0))
    failures = []
    scanner_errors = []
    gate = _run(
        sys.executable,
        str(ROOT / 'scripts/security/audit_debian_vulnerabilities.py'),
        '--manifest',
        str(work / 'inventory.json'),
        '--policy',
        str(work / 'policy.json'),
        '--release',
        item['tag_name'][1:],
        '--suite',
        'trixie',
        '--source-map',
        str(work / 'package-sources.json'),
        '--tracker',
        str(work / 'tracker.json.gz'),
        '--tracker-url',
        'https://security-tracker.debian.org/tracker/data/json',
        '--status',
        str(work / 'debian-security.txt'),
        capture_output=True,
        check=False,
    )
    (destination / 'debian.stdout.txt').write_bytes(gate.stdout)
    (destination / 'debian.stderr.txt').write_bytes(gate.stderr)
    if gate.returncode:
        sys.stdout.write(str(gate.stderr.decode(errors='replace')[-16000:]) + '\n')
        sys.stdout.flush()
    if gate.returncode:
        failures.append('debian-admission')
        if b'installed source-package vulnerabilities violate policy' not in gate.stderr:
            scanner_errors.append('debian-admission')
    return data, failures, scanner_errors


def _scan_go_binaries(
    work: Path, destination: Path, old: dict, failures: list[str], scanner_errors: list[str]
) -> Path:
    # A positive scan does not execute binaries. The archive is already digest-bound.
    binaries = work / 'binaries'
    binaries.mkdir()
    expected_binaries = retained_binary_names(old['custom']['components'])
    members = handoff.extract(
        work / 'go-binaries.tar.gz',
        binaries,
        limits=handoff.ArchiveLimits(
            entries=len(expected_binaries),
            maximum_file=1024 * 1024 * 1024,
            maximum_size=2 * 1024 * 1024 * 1024,
        ),
    )
    require(members == expected_binaries, 'Retained binary scan coverage is incomplete.')
    for binary in binaries.iterdir():
        scan = _run('govulncheck', '-mode=binary', str(binary), capture_output=True, check=False)
        (destination / (binary.name + '.govulncheck.txt')).write_bytes(scan.stdout + scan.stderr)
        if scan.returncode:
            failures.append('go-binary-' + binary.name)
            sys.stdout.write(
                (
                    str(
                        binary.name
                        + ': '
                        + (scan.stdout + scan.stderr).decode(errors='replace')[-24000:]
                    )
                )
                + '\n'
            )
            sys.stdout.flush()
            if scan.returncode != GOVULNCHECK_FINDINGS:
                scanner_errors.append('go-binary-' + binary.name)
    return binaries


def _native_advisories(components: dict, failures: list[str]) -> None:
    for repository, patched in (
        ('FDio/vpp', {'GHSA-rc9p-89wj-mx7h'}),
        ('apalrd/tayga', set()),
    ):
        feed = json.loads(
            _run(
                'gh',
                'api',
                'repos/' + repository + '/security-advisories',
                capture_output=True,
                text=True,
            ).stdout
        )
        if repository == 'FDio/vpp' and 'upstream_version' in components['vpp']:
            advisories.check_vpp(feed, components['vpp']['upstream_version'])
        elif not all(record.get('ghsa_id') in patched for record in feed):
            failures.append('native-upstream-advisory')


def _dependency_advisories(
    old: dict, destination: Path, failures: list[str], scanner_errors: list[str]
) -> None:
    dependency_scan(
        old['custom']['components']['pam-rssh']['queries'],
        'pam-dependencies',
        destination,
        failures,
        scanner_errors,
    )
    dependency_scan(
        old['custom']['components']['alloy']['java_agent']['queries'],
        'alloy-embedded-java',
        destination,
        failures,
        scanner_errors,
    )
    dependency_scan(
        old['custom']['components']['alloy']['npm_modules'],
        'alloy-ui-dependencies',
        destination,
        failures,
        scanner_errors,
    )


def _alloy_advisories(old: dict, failures: list[str], destination: Path) -> None:
    alloy = old['custom']['components']['alloy']
    for repository in (
        'grafana/alloy',
        'grafana/beyla',
        'grafana/opentelemetry-ebpf-instrumentation',
        'open-telemetry/opentelemetry-ebpf-instrumentation',
    ):
        feed = json.loads(
            _run(
                'gh',
                'api',
                'repos/' + repository + '/security-advisories',
                '--paginate',
                capture_output=True,
                text=True,
            ).stdout
        )
        require(
            isinstance(feed, list),
            'Retained embedded-source advisory coverage is malformed.',
        )
        if alloy.get('distribution') == 'upstream-release':
            (destination / (repository.replace('/', '-') + '-advisories.json')).write_bytes(
                canonical(feed)
            )
            if repository == 'grafana/alloy' and feed:
                failures.append('alloy-product-advisory')
            continue
        covered = alloy['source_fix_ancestry'] if repository.startswith('open-telemetry/') else {}
        try:
            advisories.source_coverage(feed, covered)
        except (ReleaseError, ValueError, KeyError):
            failures.append('alloy-embedded-source-advisory')


def main() -> None:
    """Recheck retained package inventory against current advisory data."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()

    versions = _retained_releases()
    if os.environ.get('GITHUB_OUTPUT'):
        with Path(os.environ['GITHUB_OUTPUT']).open('a') as stream:
            stream.write('retained=' + ('true' if versions else 'false') + '\n')
    if not versions:
        sys.stdout.write('No published platform exists yet; no retained assessment is required.\n')
        return
    args.output.mkdir(mode=0o755)
    completed = []
    for item in versions[:3]:
        with tempfile.TemporaryDirectory(prefix='lanrith-rescan.') as temporary:
            work = Path(temporary)
            old, selection = _download_inputs(item, work)
            inventory = selection['files']['inventory.json']
            destination = args.output / inventory[:12]
            destination.mkdir()
            data, failures, scanner_errors = _scan_debian_packages(work, destination, item)
            binaries = _scan_go_binaries(work, destination, old, failures, scanner_errors)
            _native_advisories(old['custom']['components'], failures)
            require(
                embedded.verify(
                    binaries / 'alloy',
                    binaries / 'alloy-beyla',
                    old['custom']['components']['alloy']['beyla']['binary_sha256'],
                )
                == old['embedded_beyla'],
                'Retained Beyla scan subject differs from the deployed embedded payload.',
            )
            _dependency_advisories(old, destination, failures, scanner_errors)
            _alloy_advisories(old, failures, destination)
            waiting = []
            for component, subjects in {
                'alloy': (
                    'go-binary-alloy',
                    'go-binary-alloy-beyla',
                    'alloy-embedded-java',
                    'alloy-ui-dependencies',
                ),
                'node-exporter': ('go-binary-prometheus-node-exporter',),
                'chrony-exporter': ('go-binary-prometheus-chrony-exporter',),
                'pam-rssh': ('pam-dependencies',),
            }.items():
                evidence = old['custom']['components'].get(component, {})
                observed = [
                    name for name in subjects if name in failures and name not in scanner_errors
                ]
                if (
                    evidence.get('distribution') == 'upstream-release'
                    and observed
                    and published.current_release(component, evidence['vendor_tag'], _run)
                    == 'awaiting-upstream'
                ):
                    waiting.extend(observed)
            failures = [name for name in failures if name not in waiting]
            diagnostics, diagnostic_archive = archive_diagnostics(destination)
            report = {
                'schema': 1,
                'result': 'fail' if failures else 'pass',
                'inventory_sha256': inventory,
                'platform_version': item['tag_name'],
                'source_commit': os.environ['GITHUB_SHA'],
                'assessed_at': dt.datetime.now(dt.UTC).isoformat(),
                'debian_feed_sha256': hashlib.sha256(data).hexdigest(),
                'failures': sorted(set(failures)),
                'awaiting_upstream': sorted(waiting),
                'scanner_errors': sorted(set(scanner_errors)),
                'supported': True,
                'diagnostics': diagnostics,
                'diagnostic_archive': diagnostic_archive,
                'revoked_sha256': json.loads((ROOT / 'security/revocations.json').read_text())[
                    'revoked_sha256'
                ],
            }
            (destination / 'security-assessment.json').write_bytes(canonical(report))
            completed.append((destination, report))
            sys.stdout.write(
                str(
                    'Retained inventory '
                    + inventory[:12]
                    + ' assessment: '
                    + report['result']
                    + '.'
                )
                + '\n'
            )
    support_decisions(completed)


if __name__ == '__main__':
    main()
