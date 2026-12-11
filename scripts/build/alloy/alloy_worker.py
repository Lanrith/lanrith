#!/usr/bin/env python3
"""Build reviewed Alloy/Beyla sources without owner configuration or signing authority."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build.packages import go_download, go_pins, go_security, npm_advisories
from lanrith.contracts.release.release import canonical, file_record, require

if TYPE_CHECKING:
    from subprocess import CompletedProcess
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


MODULE_HEADER_FIELDS = 3
REPLACEMENT_HEADER_FIELDS = 6
UNVERSIONED_HEADER_FIELDS = 2


NPM_LOCKFILE_VERSION = 3


def run(*arguments: str | bytes | Path, **kwargs: Unpack[RunOptions]) -> CompletedProcess:
    """Run an Alloy build tool and direct module downloads through the pinned downloader."""
    if arguments[:3] == ('go', 'mod', 'download'):
        return go_download.download(*arguments[3:], **kwargs)
    if arguments[:2] == ('go', 'get'):
        return go_download.resolve(*arguments[2:], **kwargs)
    return subprocess.run(arguments, check=True, stdin=subprocess.DEVNULL, **kwargs)


def patch(root: Path, filename: Path, strip: int = 1) -> None:
    """Check that the patch applies cleanly before applying it in the source tree."""
    run('git', 'apply', '--check', '-p' + str(strip), str(filename), cwd=root)
    run('git', 'apply', '-p' + str(strip), str(filename), cwd=root)


def module_copy(
    work: Path, module: str, version: str, destination: Path, expected: str | None = None
) -> str:
    """Resolve the requested Go module and stage a writable copy for the build."""
    resolve = work / 'resolve'
    resolve.mkdir(exist_ok=True)
    (resolve / 'go.mod').write_text('module github.com/lanrith/build-resolution\n\ngo 1.27.3\n')
    value = json.loads(
        run(
            'go',
            'mod',
            'download',
            '-json',
            module + '@' + version,
            cwd=resolve,
            capture_output=True,
            text=True,
        ).stdout
    )
    require(
        value['Path'] == module
        and value['Version'] == version
        and (expected is None or value['Sum'] == expected),
        'Upstream module differs from its reviewed checksum.',
    )
    shutil.copytree(value['Dir'], destination)
    destination.chmod(0o755)
    for path in destination.rglob('*'):
        if path.is_dir():
            path.chmod(0o755)
        elif path.is_file():
            path.chmod(0o644)
    return value['Sum']


def _vendor_modules(vendor: Path) -> list[dict]:
    modules, current = [], None
    for line in (vendor / 'modules.txt').read_text().splitlines():
        if line.startswith('# '):
            parts = line.split()
            current = (
                {'module': parts[1], 'version': parts[2]}
                if len(parts) >= MODULE_HEADER_FIELDS and parts[2] != '=>'
                else None
            )
            if current is not None:
                current['vendor_path'] = parts[1]
                if len(parts) >= REPLACEMENT_HEADER_FIELDS and parts[3] == '=>':
                    current.update(module=parts[4], version=parts[5])
        elif (line and not line.startswith('#') and current is not None) and (
            not modules or modules[-1] != current
        ):
            modules.append(current)
    return modules


def notices(source: Path, destination: Path, definition: Path) -> list[dict]:
    """Preserve all vendored notices and identify every imported module/version."""
    legal = runpy.run_path(str(Path(__file__).with_name('collect_notices.py')))['licenses']
    vendor = source / 'vendor'
    supplemental = json.loads((definition / 'source.json').read_text()).get(
        'supplemental_notices', {}
    )
    modules = _vendor_modules(vendor)
    with destination.open('x') as output:
        for module in modules:
            directory = vendor / module['vendor_path']
            files = legal(directory)
            parent = directory.parent
            while not files and parent.is_relative_to(vendor):
                files = [(name, data) for name, data in legal(parent) if '/' not in name]
                parent = parent.parent
            if not files:
                downloaded = json.loads(
                    run(
                        'go',
                        'mod',
                        'download',
                        '-json',
                        module['module'] + '@' + module['version'],
                        cwd=source,
                        capture_output=True,
                        text=True,
                    ).stdout
                )
                files = legal(Path(downloaded['Dir']))
            if not files and (
                notice := supplemental.get(module['module'] + '@' + module['version'])
            ):
                compiled = {
                    p.relative_to(directory).as_posix(): file_record(p)['sha256']
                    for p in directory.rglob('*.go')
                    if not p.name.endswith('_test.go')
                }
                require(
                    compiled == notice['compiled_files']
                    and file_record(definition / notice['path'])['sha256'] == notice['sha256'],
                    'Supplemental upstream notice does not cover these exact compiled sources.',
                )
                files = [
                    (
                        'Upstream LICENSE at ' + notice['upstream_commit'],
                        (definition / notice['path']).read_text(),
                    )
                ]
            require(files, 'Vendored module lacks an attributable license: ' + module['module'])
            output.write('\n===== ' + module['module'] + '@' + module['version'] + ' =====\n')
            output.write('Vendor import path: ' + module['vendor_path'] + '\n')
            for name, data in files:
                output.write('\n--- ' + name + ' ---\n' + data + '\n')
        goroot = Path(run('go', 'env', 'GOROOT', capture_output=True, text=True).stdout.strip())
        output.write('\n===== Go standard library =====\n' + (goroot / 'LICENSE').read_text())
    return modules


def scan(binary: str | Path, output: Path) -> str:
    """Scan the compiled binary and return the digest of its saved diagnostics."""
    with output.open('x') as stream:
        run('/scanner', '-json', '-mode=binary', str(binary), stdout=stream)
    assessment = go_security.assess(output.read_bytes())
    output.with_suffix('.json').write_bytes(canonical(assessment))
    require(not assessment['blocking_findings'], 'Compiled Go binary has fixable vulnerabilities.')
    return file_record(output)['sha256']


def javascript_inventory(ui: Path, destination: Path) -> list:
    """Keep the exact locked graph and upstream notices for installed packages."""
    legal = runpy.run_path(str(Path(__file__).with_name('collect_notices.py')))['licenses']
    locked = json.loads((ui / 'package-lock.json').read_text())
    require(
        locked.get('lockfileVersion') == NPM_LOCKFILE_VERSION, 'Unsupported UI dependency lock.'
    )
    modules = []
    with destination.open('x') as output:
        for path, value in sorted(locked['packages'].items()):
            if not path:
                continue
            require(
                path.startswith('node_modules/')
                and '..' not in Path(path).parts
                and value.get('version'),
                'Invalid UI dependency identity.',
            )
            name = value.get('name', path.rsplit('node_modules/', 1)[1])
            modules.append(
                {
                    'name': name,
                    'version': value['version'],
                    'integrity': value.get('integrity'),
                    'license': value.get('license'),
                    'development': bool(value.get('dev')),
                }
            )
            directory = ui / path
            if not directory.is_dir():
                require(value.get('optional'), 'A required UI dependency is absent.')
                continue
            files = legal(directory)
            missing_license_file = not files
            # Some upstream packages put their license or copyright only in a
            # README/source header. Preserve those exact files and metadata too.
            for candidate in sorted(directory.iterdir()):
                if (
                    candidate.is_file()
                    and not candidate.is_symlink()
                    and candidate.stat().st_size < 4 * 1024 * 1024
                    and (
                        candidate.name == 'package.json'
                        or candidate.name.lower().startswith('readme')
                        or (missing_license_file and candidate.suffix in ('.js', '.ts'))
                    )
                ):
                    files.append((candidate.name, candidate.read_text(errors='replace')))
            require(
                files and value.get('license'), 'UI dependency attribution is incomplete: ' + name
            )
            output.write('\n===== ' + name + '@' + value['version'] + ' =====\n')
            for filename, text in files:
                output.write('\n--- ' + filename + ' ---\n' + text + '\n')
    return modules


def _checkout_commits(source: Path, beyla: Path, selected: dict) -> None:
    for directory, commit in (
        (source, selected['commit']),
        (beyla, selected['beyla']['commit']),
        (beyla / '.obi-src', selected['beyla']['obi_commit']),
    ):
        require(
            run(
                'git', 'rev-parse', 'HEAD', cwd=directory, capture_output=True, text=True
            ).stdout.strip()
            == commit,
            'Unexpected upstream source identity.',
        )


def _patch_modules(source: Path, beyla: Path, definition: Path, selected: dict, work: Path) -> Path:
    patch(source, definition / 'dependencies.patch')
    patch(source, definition / 'ui-dependencies.patch')
    patch(source, definition / 'queue-partition-defaults.patch')
    replacements = source / 'lanrith-patches'
    replacements.mkdir()
    for module in selected['modules']:
        destination = replacements / module['directory']
        module_copy(work, module['module'], module['version'], destination, module['sum'])
        patch(destination, definition / module['patch'])
    # Keep the embedded payload, collector and root-module tests on the same
    # checksum-verified fixes before vendoring or compiling any of them.
    for graph in (beyla, source / 'collector', source):
        go_pins.apply(graph, selected['security_modules'], run)
    run('go', 'mod', 'download', 'all', cwd=beyla)
    run('go', 'mod', 'verify', cwd=beyla)
    run('go', 'mod', 'vendor', cwd=beyla)
    return replacements


def build_ui(source: Path, evidence: Path) -> list:
    """Apply the shared npm gate before compiling the exact locked UI graph."""
    ui = source / 'internal/web/ui'
    run('npm', 'ci', '--no-audit', '--no-fund', cwd=ui)
    modules = npm_advisories.lock_modules(json.loads((ui / 'package-lock.json').read_text()))
    report = npm_advisories.admission_report(modules, diagnostic=evidence / 'npm-audit.json')
    if report['findings']:
        sys.stdout.write(json.dumps(report['findings'], sort_keys=True) + '\n')
        sys.stdout.flush()
    require(not report['blocking_findings'], 'Alloy UI has unresolved fixable security findings.')
    npm_modules = javascript_inventory(ui, evidence / 'npm-notices.txt')
    run('npm', 'run', 'build', cwd=ui)
    return npm_modules


def _vendor_collector(source: Path, selected: dict) -> Path:
    collector = source / 'collector'
    run('go', 'mod', 'download', 'all', cwd=collector)
    run('go', 'mod', 'verify', cwd=collector)
    run('go', 'mod', 'vendor', cwd=collector)
    # Local replacements prepare reviewed patches; the final vendor graph retains
    # upstream module identities so vulnerability scanners still cover those modules.
    identities = {module['module'] for module in selected['modules']}
    for identity in identities:
        run('go', 'mod', 'edit', '-dropreplace=' + identity, cwd=collector)
    lines = []
    for line in (collector / 'vendor/modules.txt').read_text().splitlines():
        if line.startswith('# ') and line.split()[1] in identities and ' => ' in line:
            prefix = line.split(' => ', 1)[0]
            if len(prefix.split()) == UNVERSIONED_HEADER_FIELDS:
                continue
            lines.append(prefix)
        else:
            lines.append(line)
    (collector / 'vendor/modules.txt').write_text('\n'.join(lines) + '\n')
    return collector


def main() -> None:
    """Build the reviewed Alloy sources inside the worker and collect its outputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--definition', type=Path, required=True)
    args = parser.parse_args()
    work, definition = args.work, args.definition
    selected = json.loads((definition / 'source.json').read_text())
    require(
        run('go', 'env', 'GOVERSION', capture_output=True, text=True).stdout.strip()
        == 'go' + selected['go_version'],
        'Unexpected Alloy Go compiler.',
    )
    require(
        run('node', '--version', capture_output=True, text=True).stdout.strip()
        == 'v' + selected['node_version'],
        'Unexpected Alloy Node compiler.',
    )
    source, beyla = work / 'alloy', work / 'beyla'
    _checkout_commits(source, beyla, selected)
    component_file = 'internal/component/all/all.go'
    original_components = run(
        'git', 'show', selected['commit'] + ':' + component_file, cwd=source, capture_output=True
    ).stdout
    replacements = _patch_modules(source, beyla, definition, selected, work)
    evidence = work / 'evidence'
    evidence.mkdir()
    run(
        'go',
        'test',
        '-count=1',
        '-mod=vendor',
        './pkg/config',
        './pkg/helpers/config',
        './pkg/beyla',
        cwd=beyla,
        env={**os.environ, 'CGO_ENABLED': '0'},
    )
    beyla_binary = work / 'beyla-security'
    flags = (
        '-X github.com/grafana/beyla/v3/pkg/buildinfo.Version=v'
        + selected['beyla']['version']
        + '+lanrith.1 -X github.com/grafana/beyla/v3/pkg/buildinfo.Revision='
        + selected['beyla']['commit']
    )
    run(
        'go',
        'build',
        '-mod=vendor',
        '-p=1',
        '-trimpath',
        '-ldflags',
        flags,
        '-o',
        str(beyla_binary),
        './cmd/beyla',
        cwd=beyla,
        env={**os.environ, 'CGO_ENABLED': '0'},
    )
    beyla_scan = scan(beyla_binary, evidence / 'beyla-scan.txt')
    beyla_modules = notices(beyla, evidence / 'beyla-notices.txt', definition)
    target = source / 'internal/component/beyla/ebpf/binaries/amd64/beyla'
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(beyla_binary, target)
    npm_modules = build_ui(source, evidence)
    collector = _vendor_collector(source, selected)

    # Build and test the same compatibility changes while retaining the upstream
    # module identities in the vendored release binary and its vulnerability scan.
    http_module = 'go.opentelemetry.io/collector/config/confighttp'
    http_pin = selected['security_modules'][http_module]
    for module, version, checksum, directory, filename in (
        ('github.com/grafana/loki/v3', 'v3.7.8', None, 'loki', 'loki-compatibility.patch'),
        (
            http_module,
            http_pin['version'],
            http_pin['sum'],
            'confighttp',
            'http-keepalive-compatibility.patch',
        ),
    ):
        compatibility = definition / filename
        patch(collector / 'vendor', compatibility)

        patched = replacements / directory
        module_copy(work, module, version, patched, checksum)
        patch(patched, compatibility, strip=5)
        run('go', 'mod', 'edit', f'-replace={module}=./lanrith-patches/{directory}', cwd=source)

    run(
        'go',
        'test',
        '-count=1',
        '-mod=mod',
        '-race',
        './internal/component/loki/write',
        './internal/component/otelcol',
        './internal/component/otelcol/exporter/faro',
        './internal/component/otelcol/exporter/loadbalancing',
        './internal/component/otelcol/exporter/otlp',
        './internal/component/otelcol/exporter/otlphttp',
        './internal/component/otelcol/exporter/splunkhec',
        './internal/component/otelcol/receiver/otlp',
        './internal/component/prometheus/exporter/snowflake',
        './internal/web/ui',
        cwd=source,
    )
    run(
        'go',
        'test',
        '-count=1',
        '-mod=mod',
        'github.com/burningalchemist/sql_exporter/config',
        cwd=source,
    )
    require(
        hashlib.sha256(original_components).hexdigest()
        == file_record(source / component_file)['sha256'],
        'Alloy component registration changed; removing features is not an accepted security fix.',
    )
    binary = work / 'alloy-security'
    flags = (
        '-X github.com/grafana/alloy/internal/build.Version='
        + selected['version']
        + '+lanrith.1 -X github.com/grafana/alloy/internal/build.Revision='
        + selected['commit']
        + ' -X github.com/grafana/alloy/internal/build.BuildUser=lanrith@builder'
    )
    # Full symbols preserve precise scanner coverage; stripping causes module-only
    # fallback and can both over-report unused APIs and miss symbol-scoped findings.
    run(
        'go',
        'build',
        '-mod=vendor',
        '-p=1',
        '-trimpath',
        '-tags',
        'gore2regex netgo embedalloyui promtail_journal_enabled',
        '-ldflags',
        flags,
        '-o',
        str(binary),
        '.',
        cwd=collector,
    )
    alloy_scan = scan(binary, evidence / 'alloy-scan.txt')
    modules = notices(collector, evidence / 'alloy-notices.txt', definition)
    with (evidence / 'beyla-notices.txt').open('a') as output:
        for path in (
            'LICENSE',
            '.obi-src/LICENSE',
            '.obi-src/NOTICE',
            '.obi-src/NOTICES/java/agent/THIRD_PARTY_LICENSES.txt',
        ):
            output.write(
                '\n===== Embedded source ' + path + ' =====\n' + (beyla / path).read_text()
            )
    (evidence / 'result.json').write_bytes(
        canonical(
            {
                'schema': 1,
                'result': 'pass',
                'worker_sha256': file_record(Path(__file__))['sha256'],
                'notice_collector_sha256': file_record(
                    Path(__file__).with_name('collect_notices.py')
                )['sha256'],
                'source_commit': selected['commit'],
                'source_definition_sha256': file_record(definition / 'source.json')['sha256'],
                'patches': {
                    p.relative_to(definition).as_posix(): file_record(p)['sha256']
                    for p in definition.rglob('*.patch')
                },
                'toolchains': {'go': selected['go_version'], 'node': selected['node_version']},
                'components_sha256': file_record(source / component_file)['sha256'],
                'binary_sha256': file_record(binary)['sha256'],
                'scan_sha256': alloy_scan,
                'security_assessments': {
                    name: json.loads((evidence / name).read_bytes())
                    for name in ('alloy-scan.json', 'beyla-scan.json', 'npm-audit.json')
                },
                'modules': modules,
                'beyla': {
                    **selected['beyla'],
                    'binary_sha256': file_record(beyla_binary)['sha256'],
                    'scan_sha256': beyla_scan,
                    'modules': beyla_modules,
                },
                'npm_assessment_sha256': file_record(evidence / 'npm-audit.json')['sha256'],
                'npm_modules': npm_modules,
                'native_tests': (
                    'config, Loki write, OpenTelemetry config, queue exporters and OTLP receiver, '
                    'Snowflake exporter, SQL configuration, UI module'
                ),
            }
        )
    )
    sys.stdout.write(
        'Complete Alloy/Beyla build, behavior checks, notices and fresh security checks passed.\n'
    )


if __name__ == '__main__':
    main()
