#!/usr/bin/env python3
"""Stage published packages and scan the exact binaries selected for the image."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import tomllib

from automation.dependencies.published_go import findings
from lanrith.build.packages import (
    advisories,
    embedded,
    go_security,
    npm_advisories,
    policy_cargo,
    published,
    remediation,
)
from lanrith.build.packages.sbom import go_modules
from lanrith.contracts.release.release import canonical, file_record, require

if TYPE_CHECKING:
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


ROOT = Path(__file__).resolve().parents[2]


def run(
    *arguments: str | bytes | Path, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a package build command and stop the build on failure."""
    return subprocess.run(arguments, check=True, stdin=subprocess.DEVNULL, **kwargs)


def _package_binary(binary: Path, output: Path, version: str, name: str, target: str) -> Path:
    with tempfile.TemporaryDirectory(prefix='lanrith-package.') as temporary:
        root = Path(temporary)
        (root / 'DEBIAN').mkdir()
        installed = root / target
        installed.parent.mkdir(parents=True)
        shutil.copyfile(binary, installed)
        installed.chmod(0o755)

        docs = root / 'usr/share/doc' / name
        docs.mkdir(parents=True)
        shutil.copyfile(binary.parent / 'LICENSE', docs / 'copyright')
        if (binary.parent / 'NOTICE').is_file():
            shutil.copyfile(binary.parent / 'NOTICE', docs / 'NOTICE')
        (root / 'DEBIAN/control').write_text(
            f'Package: {name}\nVersion: {version}\nArchitecture: amd64\n'
            'Maintainer: Lanrith <maintainers@lanrith.org>\nSection: net\nPriority: optional\n'
            'Description: Lanrith qualified router component\n'
        )
        package = output / (name + '_' + version + '_amd64.deb')
        run('dpkg-deb', '--build', '--root-owner-group', str(root), str(package))
        return package


def _vendor_go(binary: Path, scanner: str, revisions: dict[str, str] | None = None) -> tuple:
    metadata = json.loads(run('go', 'version', '-m', '-json', binary, capture_output=True).stdout)
    for dependency in metadata['Deps']:
        selected = dependency.get('Replace', dependency)
        if selected.get('Version') == '(devel)':
            require(revisions and dependency['Path'] in revisions, 'Unidentified local Go module.')
            selected.update(Path=dependency['Path'], Version=revisions[dependency['Path']])
    modules = go_modules(metadata)

    raw = run(scanner, '-json', '-mode=binary', binary, capture_output=True).stdout
    observed = findings(raw)
    return modules, {
        'disposition': 'awaiting-upstream' if observed else 'clear',
        'findings': observed,
        'response_sha256': hashlib.sha256(raw).hexdigest(),
    }


def _advisory_feed(repository: str) -> list:
    raw = run(
        'gh',
        'api',
        '--paginate',
        '--slurp',
        'repos/' + repository + '/security-advisories',
        capture_output=True,
    ).stdout
    pages = json.loads(raw)
    require(
        isinstance(pages, list) and all(isinstance(page, list) for page in pages),
        'Invalid vendor advisory feed.',
    )
    return [item for page in pages for item in page]


def _alloy_source_reviews() -> dict:
    feeds = {}
    for repository in (
        'grafana/alloy',
        'grafana/beyla',
        'grafana/opentelemetry-ebpf-instrumentation',
        'open-telemetry/opentelemetry-ebpf-instrumentation',
    ):
        records = _advisory_feed(repository)
        require(
            repository != 'grafana/alloy' or not records,
            'Review the Alloy product advisory against the selected release.',
        )
        feeds[repository] = [
            {'id': item['ghsa_id'], 'affected': item['vulnerabilities']} for item in records
        ]
    return feeds


def upstream_reviews(pins: dict, output: Path) -> dict:
    """Review native package advisories and retain the selected sources' fix evidence."""
    reports = {}
    for component, repository in (('vpp', 'FDio/vpp'), ('tayga-internal', 'apalrd/tayga')):
        records = _advisory_feed(repository)
        waiting = [item for item in records if remediation.source_unfixed(item)]
        reports[component] = {
            'advisory_feed_sha256': hashlib.sha256(canonical(records)).hexdigest(),
            'advisories': [item['ghsa_id'] for item in records],
            'awaiting_upstream_fixes': waiting,
        }
        if component == 'vpp':
            advisories.check_vpp(records, pins['vpp_version'])
            reports[component]['upstream_version'] = pins['vpp_version']
            continue

        pin = pins['tayga']
        fixes = {
            identity: [{'fixed_tag': pin['tag'], 'fixed_commit': pin['commit']}]
            for identity in ('GHSA-gpxq-j6rf-wcw5', 'GHSA-jw75-v248-rq8f')
        }
        advisories.source_coverage(records, fixes)
        reports[component]['source_fix_ancestry'] = fixes

    for pin in pins['vpp'].values():
        published.fetch(pin, output / pin['url'].rsplit('/', 1)[1])
    return reports


def stage_tayga(work: Path, output: Path, pin: dict) -> dict:
    """Package the verified upstream executable and license for every translator."""
    binary = published.fetch(pin['binary'], work / 'tayga-internal')
    published.fetch(pin['license'], work / 'LICENSE')
    package = _package_binary(
        binary,
        output,
        pin['package_version'],
        'lanrith-tayga-internal',
        'usr/lib/lanrith/tayga-internal',
    )
    return {
        'distribution': 'upstream-release',
        'source_commit': pin['commit'],
        'vendor_tag': pin['tag'],
        'package_sha256': file_record(package)['sha256'],
        'binary_sha256': {binary.name: file_record(binary)['sha256']},
    }


def _stage_exporter(work: Path, output: Path, scanner: str, component: str) -> dict:
    pin = json.loads((ROOT / 'builders' / component / 'source.json').read_bytes())
    binary = published.exporter(component, work)
    modules, scan = _vendor_go(binary, scanner)
    if scan['findings']:
        require(
            published.current_release(component, pin['tag'], run) == 'awaiting-upstream',
            'Review the newer exporter release for outstanding dependency findings.',
        )
    name = 'prometheus-' + component
    package = _package_binary(binary, output, pin['package_version'], name, 'usr/bin/' + name)
    return {
        'distribution': 'upstream-release',
        'source_commit': pin['commit'],
        'vendor_tag': pin['tag'],
        'package_sha256': file_record(package)['sha256'],
        'binary_sha256': {name: file_record(binary)['sha256']},
        'go_modules': {name: modules},
        'scans': {name: scan},
    }


def _stage_pam(work: Path, output: Path, pin: dict) -> dict:
    package = published.fetch(
        pin['package'], output / ('pam-rssh_' + pin['package_version'] + '_amd64.deb')
    )
    lock = published.fetch(pin['cargo_lock'], work / 'Cargo.lock')
    queries = advisories.cargo_queries(tomllib.loads(lock.read_text()))
    result = advisories.report(queries)
    if result['findings']:
        require(
            published.current_release('pam-rssh', pin['tag'], run) == 'awaiting-upstream',
            'Review the newer PAM-RSSH release for outstanding dependency findings.',
        )
    return {
        'distribution': 'upstream-release',
        'source_commit': pin['source_commit'],
        'vendor_tag': pin['tag'],
        'package_sha256': file_record(package)['sha256'],
        'cargo_lock_sha256': file_record(lock)['sha256'],
        'queries': queries,
        'advisory_feed_sha256': result['feed_sha256'],
        'findings': result['findings'],
    }


def _java_queries(work: Path, beyla: Path, pin: dict) -> list:
    deployed = work / 'embedded.jar'
    embedded.extract(beyla, pin['embedded_java'], deployed)
    reference = published.fetch(pin['java_agent'], work / 'release.jar')

    # Grafana's JARs have different application resources. Verify every shaded
    # dependency class against the JAR from the reviewed OBI source revision.
    def classes(path: Path) -> dict:
        with zipfile.ZipFile(path) as jar:
            return {
                name: hashlib.sha256(jar.read(name)).hexdigest()
                for name in jar.namelist()
                if '/net/bytebuddy/' in name and name.endswith('.class')
            }

    compiled = classes(deployed)
    require(compiled and compiled == classes(reference), 'Embedded Java dependency classes differ.')
    manifest = published.fetch(pin['java_manifest'], work / 'build.gradle.kts')
    dependencies = re.findall(r'implementation\("([^"]+)"\)', manifest.read_text())
    require(dependencies, 'Missing Java runtime dependencies.')
    return [
        {'package': {'ecosystem': 'Maven', 'name': name}, 'version': version}
        for dependency in dependencies
        for name, version in [dependency.rsplit(':', 1)]
    ]


def _stage_alloy(work: Path, output: Path, pin: dict, scanner: str) -> dict:
    package = published.fetch(
        pin['package'], output / ('alloy_' + pin['package_version'] + '_amd64.deb')
    )
    run('dpkg-deb', '--extract', package, work / 'alloy')
    binary = work / 'alloy/usr/bin/alloy'
    beyla = output / 'alloy-beyla.scan'
    embedded.extract(binary, pin['beyla'], beyla)
    modules, scan = _vendor_go(
        binary,
        scanner,
        dict.fromkeys(
            ('github.com/grafana/alloy', 'github.com/grafana/alloy/syntax'), pin['source_commit']
        ),
    )
    nested, nested_scan = _vendor_go(
        beyla,
        scanner,
        {
            'github.com/grafana/beyla/v3': pin['beyla_commit'],
            'go.opentelemetry.io/obi': pin['obi_commit'],
            'go.opentelemetry.io/obi/cmd/obi/configbridge': pin['beyla_commit'],
        },
    )
    java_queries = _java_queries(work, beyla, pin)
    java = advisories.report(java_queries)
    lock = published.fetch(pin['npm_lock'], work / 'package-lock.json')
    npm_modules = npm_advisories.lock_modules(json.loads(lock.read_bytes()))
    npm = npm_advisories.report(npm_modules)
    if scan['findings'] or nested_scan['findings'] or java['findings'] or npm['findings']:
        require(
            published.current_release('alloy', pin['tag'], run) == 'awaiting-upstream',
            'Review the newer Alloy release for outstanding dependency findings.',
        )
    return {
        'distribution': 'upstream-release',
        'source_commit': pin['source_commit'],
        'vendor_tag': pin['tag'],
        'package_sha256': pin['package']['sha256'],
        'binary_sha256': file_record(binary)['sha256'],
        'modules': modules,
        'beyla': {
            'binary_sha256': pin['beyla']['sha256'],
            'zstd': pin['beyla']['zstd'],
            'commit': pin['beyla_commit'],
            'obi_commit': pin['obi_commit'],
            'modules': nested,
        },
        'scans': {'alloy': scan, 'alloy-beyla': nested_scan},
        'java_agent': {
            'sha256': pin['embedded_java']['sha256'],
            'queries': java_queries,
            'advisory_feed_sha256': java['feed_sha256'],
            'findings': java['findings'],
        },
        'npm_modules': npm_modules,
        'npm_osv_feed_sha256': npm['feed_sha256'],
        'npm_findings': npm['findings'],
        'upstream_advisories': _alloy_source_reviews(),
    }


def component_binary_scan(binary: Path, diagnostics: Path, scanner: str) -> dict:
    """Admit an exact packaged binary and retain scanner output even on failure."""
    path = diagnostics / (binary.name + '.scan')
    with (
        path.open('wb') as stdout,
        (diagnostics / (binary.name + '.stderr.txt')).open('wb') as stderr,
    ):
        run(scanner, '-json', '-mode=binary', str(binary), stdout=stdout, stderr=stderr)
    assessment = go_security.assess(path.read_bytes())
    (diagnostics / (binary.name + '.admission.json')).write_bytes(canonical(assessment))
    require(not assessment['blocking_findings'], 'Component binary has fixable vulnerabilities.')
    return assessment


def _scan_component_packages(work: Path, output: Path, scanner: str) -> dict:
    reports = {}
    diagnostics = output / 'security-diagnostics'
    diagnostics.mkdir(exist_ok=True)
    for package in output.glob('*.deb'):
        name = run(
            'dpkg-deb', '--field', str(package), 'Package', capture_output=True, text=True
        ).stdout.strip()
        if not (name.startswith('router-policy-') or name == 'discovery-bridge'):
            continue
        tree = work / name
        run('dpkg-deb', '--extract', str(package), str(tree))
        if name.startswith('router-policy-'):
            selection = json.loads((ROOT / 'build-inputs.json').read_bytes())['component_releases'][
                'router-policy-agent'
            ]
            if (
                'sbom.cdx.json' in selection['files']
                or (tree / 'usr/share/doc' / name / 'cargo.json').exists()
            ):
                require(name not in reports, 'Repeated Rust policy package.')
                reports[name] = policy_cargo.assess(tree, package, name, selection)
                continue
        directory = tree / 'usr/bin'
        files = list(directory.iterdir())
        for path in files:
            if path.is_symlink():
                require(
                    name == 'router-policy-helper'
                    and path.name == 'router-policy-operator-status'
                    and path.readlink() == Path('router-policy-status')
                    and (directory / 'router-policy-status').is_file()
                    and not (directory / 'router-policy-status').is_symlink(),
                    'Component executable alias has an unapproved target.',
                )
        binaries = [path for path in files if not path.is_symlink() and path.is_file()]
        require(binaries, 'Component package contains no executable.')
        scanned, assessments = {}, {}
        for binary in binaries:
            assessments[binary.name] = component_binary_scan(binary, diagnostics, scanner)
            scanned[binary.name] = file_record(diagnostics / (binary.name + '.scan'))['sha256']
        reports[name] = {
            'package_sha256': file_record(package)['sha256'],
            'scans': scanned,
            'security_assessments': assessments,
        }
        reports[name]['binary_sha256'] = {
            binary.name: file_record(binary)['sha256'] for binary in binaries
        }
        reports[name]['go_modules'] = {
            binary.name: go_modules(
                json.loads(
                    run(
                        'go',
                        'version',
                        '-m',
                        '-json',
                        str(binary),
                        capture_output=True,
                        text=True,
                    ).stdout
                )
            )
            for binary in binaries
        }
    return reports


def main() -> None:
    """Stage the selected releases and record their verified evidence."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--evidence', required=True, type=Path)
    args = parser.parse_args()
    pins = json.loads(published.LOCK.read_bytes())
    scanner = shutil.which('govulncheck')
    require(
        scanner is not None
        and 'govulncheck@v1.9.0' in run(scanner, '-version', capture_output=True, text=True).stdout,
        'Custom binaries require the reviewed govulncheck version.',
    )
    with tempfile.TemporaryDirectory(prefix='lanrith-custom.', dir=args.output.parent) as temporary:
        work = Path(temporary)
        reports = _scan_component_packages(work, args.output, scanner)
        reports.update(upstream_reviews(pins, args.output))
        reports['tayga-internal'].update(stage_tayga(work, args.output, pins['tayga']))
        for component in ('node-exporter', 'chrony-exporter'):
            component_work = work / component
            component_work.mkdir()
            reports[component] = _stage_exporter(component_work, args.output, scanner, component)
        reports['alloy'] = _stage_alloy(work, args.output, pins['alloy'], scanner)
        reports['pam-rssh'] = _stage_pam(work, args.output, pins['pam-rssh'])
    args.evidence.write_bytes(
        canonical(
            {
                'schema': 1,
                'result': 'pass',
                'assessed_at': dt.datetime.now(dt.UTC).isoformat(),
                'components': reports,
            }
        )
    )


if __name__ == '__main__':
    main()
