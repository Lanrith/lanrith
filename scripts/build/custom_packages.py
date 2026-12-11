#!/usr/bin/env python3
"""Build and rescan non-Debian packages; no retained reports grant admission."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import tomllib

from lanrith.build.packages import advisories, apt_security, go_security, remediation
from lanrith.build.packages.sbom import go_modules
from lanrith.build.resources import build_cache, build_resources
from lanrith.contracts.release.release import canonical, file_record, require
from scripts.build.build_base import locks

if TYPE_CHECKING:
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


ROOT = Path(__file__).resolve().parents[2]


def run(
    *arguments: str | bytes | Path, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a package build command and stop the build on failure."""
    return subprocess.run(arguments, check=True, stdin=subprocess.DEVNULL, **kwargs)


def _package_exporter(work: Path, output: Path, version: str, component: str) -> Path:
    name = 'prometheus-' + component
    with tempfile.TemporaryDirectory(prefix='lanrith-package.') as temporary:
        root = Path(temporary)
        (root / 'DEBIAN').mkdir()
        (root / 'usr/bin').mkdir(parents=True)
        (root / ('usr/share/doc/' + name)).mkdir(parents=True)
        shutil.copyfile(work / component.replace('-', '_'), root / ('usr/bin/' + name))
        (root / ('usr/bin/' + name)).chmod(0o755)
        shutil.copyfile(
            work / component / 'LICENSE', root / ('usr/share/doc/' + name + '/copyright')
        )
        shutil.copyfile(
            work / 'exporter-notices.txt', root / ('usr/share/doc/' + name + '/THIRD-PARTY-NOTICES')
        )
        (root / 'DEBIAN/control').write_text(
            f'Package: {name}\nVersion: {version}\nArchitecture: amd64\n'
            'Maintainer: Lanrith <maintainers@lanrith.org>\nSection: net\nPriority: optional\n'
            'Description: Lanrith qualified router component\n'
        )
        package = output / (name + '_' + version + '_amd64.deb')
        run('dpkg-deb', '--build', '--root-owner-group', str(root), str(package))
        return package


def _upstream_reviews() -> dict:
    reports = {}
    for component, repository, patched in (
        ('vpp', 'FDio/vpp', {'GHSA-rc9p-89wj-mx7h'}),
        ('tayga-internal', 'apalrd/tayga', set()),
    ):
        feed = run(
            'gh',
            'api',
            'repos/' + repository + '/security-advisories',
            '--paginate',
            capture_output=True,
            text=True,
        ).stdout
        records = json.loads(feed)
        require(
            isinstance(records, list)
            and all(
                item.get('ghsa_id') in patched or remediation.source_unfixed(item)
                for item in records
            ),
            'An upstream native component has an unreviewed advisory.',
        )
        reports[component] = {
            'advisory_feed_sha256': hashlib.sha256(feed.encode()).hexdigest(),
            'reviewed_patches': sorted(patched),
            'awaiting_upstream_fixes': [
                item for item in records if remediation.source_unfixed(item)
            ],
        }
    require(
        file_record(ROOT / 'builders/patches/GHSA-rc9p-89wj-mx7h.patch')['sha256']
        == locks(ROOT / 'builders/vpp-source.lock')['VPP_SECURITY_PATCH_SHA256'],
        'Reviewed VPP security patch differs from its lock.',
    )
    return reports


def _build_exporter(work: Path, output: Path, scanner: str, component: str) -> dict:
    definition = ROOT / 'builders' / component
    binary = component.replace('-', '_')
    name = 'prometheus-' + component
    pin = json.loads((definition / 'source.json').read_text())
    source = work / component
    run('git', 'clone', '--depth', '1', '--branch', pin['tag'], pin['repository'], str(source))
    require(
        run(
            'git', '-C', str(source), 'rev-parse', 'HEAD', capture_output=True, text=True
        ).stdout.strip()
        == pin['commit'],
        'Exporter source tag changed.',
    )
    patch = definition / 'dependencies.patch'
    if component == 'node-exporter':
        run('git', '-C', str(source), 'apply', '--check', str(patch))
        run('git', '-C', str(source), 'apply', str(patch))
    shutil.copyfile(ROOT / 'scripts/build/alloy/collect_notices.py', work / 'collect_notices.py')
    shutil.copyfile(ROOT / 'lanrith/build/packages/go_download.py', work / 'go-download.py')
    shutil.copyfile(definition / 'build.sh', work / 'build-exporter.sh')
    diagnostics = output / 'security-diagnostics'
    diagnostics.mkdir(exist_ok=True)
    try:
        run(
            'docker',
            'run',
            '--rm',
            '--cap-drop',
            'ALL',
            '--security-opt',
            'no-new-privileges',
            '--user',
            str(os.getuid()) + ':' + str(os.getgid()),
            *build_resources.arguments(),
            *[
                item
                for key, value in build_resources.compiler_environment().items()
                for item in ('--env', key + '=' + value)
            ],
            '--env',
            'GOCACHE=/work/go-cache',
            '--env',
            'GOMODCACHE=/work/go-mod',
            '--env',
            'GOENV=off',
            '--env',
            'LANRITH_GO_VERSION=' + pin['go_version'],
            '--env',
            'LANRITH_PACKAGE_VERSION=' + pin['package_version'],
            '-v',
            str(work) + ':/work',
            '-v',
            str(scanner) + ':/scanner:ro',
            '-v',
            str(ROOT) + ':/lanrith:ro',
            '-w',
            '/work/' + component,
            pin['builder'],
            'sh',
            '-ec',
            f'python3 /lanrith/scripts/build/exporter_dependencies.py {component} .; '
            'sh /work/build-exporter.sh; /scanner -json ./... > /work/exporter-source.txt; '
            f'/scanner -json -mode=binary /work/{binary} > /work/exporter-binary.txt',
        )
    finally:
        for mode in ('source', 'binary'):
            path = work / ('exporter-' + mode + '.txt')
            if path.is_file():
                shutil.copyfile(path, diagnostics / (component + '-' + mode + '.txt'))
    assessments = {}
    for mode in ('source', 'binary'):
        path = work / ('exporter-' + mode + '.txt')
        shutil.copyfile(path, diagnostics / (component + '-' + mode + '.txt'))
        assessment = go_security.assess(path.read_bytes(), mode=mode, compiler=pin['go_version'])
        (diagnostics / (component + '-' + mode + '.json')).write_bytes(canonical(assessment))
        assessments[mode] = assessment
    require(
        all(value['admission_result'] == 'pass' for value in assessments.values()),
        'Exporter has a fixable reachable vulnerability; retained scanner evidence identifies it.',
    )
    package = _package_exporter(work, output, pin['package_version'], component)
    binary_sha = file_record(work / binary)['sha256']
    return {
        'source_commit': pin['commit'],
        **({'patch_sha256': file_record(patch)['sha256']} if patch.is_file() else {}),
        'package_sha256': file_record(package)['sha256'],
        'binary_sha256': {name: binary_sha},
        'go_modules': {
            name: go_modules(
                json.loads(
                    run(
                        'go',
                        'version',
                        '-m',
                        '-json',
                        str(work / binary),
                        capture_output=True,
                        text=True,
                    ).stdout
                )
            )
        },
        'security_assessments': assessments,
        'scans': {
            name: file_record(work / name)['sha256']
            for name in ('exporter-source.txt', 'exporter-binary.txt')
        },
    }


def _build_alloy(work: Path, output: Path) -> dict:
    run(
        sys.executable,
        str(ROOT / 'scripts/build/alloy/build_alloy.py'),
        '--work',
        str(work / 'alloy-build'),
        '--output',
        str(output),
        '--evidence',
        str(work / 'alloy-assessment.json'),
    )
    report = json.loads((work / 'alloy-assessment.json').read_text())
    # The assessed package contains its notices. Release the large source,
    # vendor and compiler caches before assembling the remaining filesystem.
    run(
        'go',
        'clean',
        '-modcache',
        cwd=work,
        env={
            **os.environ,
            'GOENV': 'off',
            'GOTOOLCHAIN': 'local',
            'GOMODCACHE': str(work / 'alloy-build/modules'),
        },
    )
    shutil.rmtree(work / 'alloy-build')
    return report


def _build_pam(work: Path, output: Path, inputs: dict) -> dict:
    pam = work / 'pam'
    commit = 'fb6e93908fa5c95fbad7682de081bcc70f341216'
    run('git', 'clone', '--recursive', 'https://github.com/z4yx/pam_rssh.git', str(pam))
    run('git', '-C', str(pam), 'checkout', '--detach', commit)
    run('git', '-C', str(pam), 'submodule', 'update', '--init', '--recursive')
    require(
        run(
            'git', '-C', str(pam), 'rev-parse', 'HEAD', capture_output=True, text=True
        ).stdout.strip()
        == commit,
        'PAM source revision differs.',
    )

    # Query every locked Cargo dependency, including build dependencies.
    locked = tomllib.loads((pam / 'Cargo.lock').read_text())
    queries = advisories.cargo_queries(locked)
    diagnostic = work / 'pam-rssh-osv.json'
    feed_digest = advisories.assess(queries, diagnostic=diagnostic)
    notices = pam / 'collect_notices.py'
    shutil.copyfile(ROOT / 'scripts/build/alloy/collect_notices.py', notices)
    shutil.copyfile(ROOT / 'builders/pam/.dockerignore', pam / '.dockerignore')
    apt_identity = apt_security.stage(ROOT, pam, 'bookworm')
    pam_inputs = {
        key: inputs[key]
        for key in (
            'PAM_RSSH_BUILDER_OCI',
            'PAM_RSSH_RUST_VERSION',
            'DEBIAN_BOOKWORM_SNAPSHOT',
            'DEBIAN_BOOKWORM_SECURITY_SNAPSHOT',
        )
    }
    identity = hashlib.sha256(
        canonical(
            {
                'arguments': pam_inputs,
                'commit': commit,
                'containerfile': file_record(ROOT / 'builders/pam/Containerfile')['sha256'],
                'context_filter': file_record(ROOT / 'builders/pam/.dockerignore')['sha256'],
                'apt_security': apt_identity,
                'notices': file_record(notices)['sha256'],
            }
        )
    ).hexdigest()
    pam_tag = 'lanrith-pam:' + identity
    argv = [
        'docker',
        'build',
        '--pull',
        '--platform',
        'linux/amd64',
        '--file',
        str(ROOT / 'builders/pam/Containerfile'),
        '--tag',
        pam_tag,
    ]
    argv += build_resources.arguments()
    argv += build_cache.image_arguments('pam')
    argv += [
        argument
        for key in (
            'PAM_RSSH_BUILDER_OCI',
            'PAM_RSSH_RUST_VERSION',
            'DEBIAN_BOOKWORM_SNAPSHOT',
            'DEBIAN_BOOKWORM_SECURITY_SNAPSHOT',
        )
        for argument in ('--build-arg', key + '=' + inputs[key])
    ]
    if not build_cache.reuse_image('pam', pam_tag):
        run(*argv, str(pam))
    build_cache.record_image('pam', pam_tag)
    container = run(
        'docker', 'create', pam_tag, '/none', capture_output=True, text=True
    ).stdout.strip()
    try:
        run('docker', 'cp', container + ':/libpam_rssh.so', str(output / 'pam_rssh.so'))
        run(
            'docker',
            'cp',
            container + ':/notices.txt',
            str(output / 'pam-rssh.notices.txt'),
        )
    finally:
        run('docker', 'rm', container, stdout=subprocess.DEVNULL)
    return {
        'source_commit': commit,
        'cargo_lock_sha256': file_record(pam / 'Cargo.lock')['sha256'],
        'advisory_feed_sha256': feed_digest,
        'queried_packages': len(queries),
        'queries': queries,
        'diagnostic': json.loads(diagnostic.read_text()),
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
    """Build the requested custom packages and verify their fresh evidence."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--evidence', required=True, type=Path)
    args = parser.parse_args()
    inputs = locks(ROOT / 'builders/build-inputs.lock')
    reports = _upstream_reviews()
    scanner = shutil.which('govulncheck')
    require(
        scanner is not None
        and 'govulncheck@v1.9.0' in run(scanner, '-version', capture_output=True, text=True).stdout,
        'Custom binaries require the reviewed govulncheck version.',
    )
    with tempfile.TemporaryDirectory(prefix='lanrith-custom.', dir=args.output.parent) as temporary:
        work = Path(temporary)
        # Check available component fixes before spending time rebuilding other packages.
        reports.update(_scan_component_packages(work, args.output, scanner))
        for component in ('node-exporter', 'chrony-exporter'):
            component_work = work / (component + '-build')
            component_work.mkdir()
            reports[component] = _build_exporter(component_work, args.output, scanner, component)
        reports['alloy'] = _build_alloy(work, args.output)
        reports['pam-rssh'] = _build_pam(work, args.output, inputs)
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
