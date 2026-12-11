#!/usr/bin/env python3
"""Build a pinned, complete Alloy package and return fresh source/binary evidence."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
import uuid

from lanrith.build.packages import advisories, apt_security, embedded, go_security, remediation
from lanrith.build.resources import build_cache, build_resources
from lanrith.contracts.release.release import canonical, file_record, require

if TYPE_CHECKING:
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


PRIVATE_DIRECTORY_MODE = 0o700


def run(
    *arguments: str | bytes | Path, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a host tool for the Alloy build and propagate build failures."""
    return subprocess.run(arguments, check=True, stdin=subprocess.DEVNULL, **kwargs)


def assess_java(queries: list, output: Path) -> tuple:
    """Assess the Java dependency queries and retain the OSV diagnostics."""
    diagnostics = output / 'security-diagnostics'
    diagnostics.mkdir(exist_ok=True)
    diagnostic = diagnostics / 'java-osv.json'
    return advisories.assess(queries, diagnostic=diagnostic), diagnostic


def _checkout_sources(args: argparse.Namespace, pin: dict) -> Path:
    if not args.resume:
        args.work.mkdir(mode=0o700)
    source = args.work / 'alloy'
    beyla = args.work / 'beyla'
    for repository, version, commit, destination in (
        ('grafana/alloy', pin['version'], pin['commit'], source),
        ('grafana/beyla', pin['beyla']['version'], pin['beyla']['commit'], beyla),
    ):
        if not args.resume:
            run(
                'git',
                'clone',
                '--depth',
                '1',
                '--branch',
                'v' + version,
                'https://github.com/' + repository + '.git',
                str(destination),
            )
        require(
            run(
                'git', 'rev-parse', 'HEAD', cwd=destination, capture_output=True, text=True
            ).stdout.strip()
            == commit,
            'Upstream release source differs from its reviewed identity.',
        )
    if not args.resume:
        run('git', 'submodule', 'update', '--init', '--recursive', cwd=beyla)
    require(
        run(
            'git', 'rev-parse', 'HEAD', cwd=beyla / '.obi-src', capture_output=True, text=True
        ).stdout.strip()
        == pin['beyla']['obi_commit'],
        'Beyla OBI source differs from its reviewed identity.',
    )
    return beyla


def _java_agent_evidence(
    beyla: Path, pin: dict, args: argparse.Namespace
) -> tuple[dict, list, str, Path]:
    java = pin['beyla']['java_agent']
    require(
        file_record(beyla / java['path'])['sha256'] == java['sha256']
        and file_record(beyla / java['source_manifest'])['sha256']
        == java['source_manifest_sha256'],
        'Embedded Java agent or its runtime dependency declaration changed.',
    )
    declared = set(
        re.findall(r'implementation\("([^"]+)"\)', (beyla / java['source_manifest']).read_text())
    )
    require(
        declared == {item['name'] + ':' + item['version'] for item in java['dependencies']},
        'Java agent runtime dependency coverage is incomplete.',
    )
    java_queries = [
        {'package': {'ecosystem': 'Maven', 'name': item['name']}, 'version': item['version']}
        for item in java['dependencies']
    ]
    java_assessment, java_diagnostic = assess_java(java_queries, args.output)
    return java, java_queries, java_assessment, java_diagnostic


def _source_advisories(pin: dict, beyla: Path) -> tuple[dict, dict]:
    feeds = {}
    source_fixes = {}
    for repository in (
        'grafana/alloy',
        'grafana/beyla',
        'grafana/opentelemetry-ebpf-instrumentation',
        'open-telemetry/opentelemetry-ebpf-instrumentation',
    ):
        raw = run(
            'gh',
            'api',
            'repos/' + repository + '/security-advisories',
            '--paginate',
            capture_output=True,
            text=True,
        ).stdout
        value = json.loads(raw)
        require(isinstance(value, list), 'Upstream source advisory coverage is malformed.')
        waiting = [item for item in value if remediation.source_unfixed(item)]
        value = [item for item in value if not remediation.source_unfixed(item)]
        (beyla.parent / 'source-advisories').mkdir(exist_ok=True)
        (
            beyla.parent / 'source-advisories' / (repository.replace('/', '-') + '-unfixed.json')
        ).write_bytes(canonical({'awaiting_upstream_fixes': waiting}))
        if repository == 'open-telemetry/opentelemetry-ebpf-instrumentation':
            # The fork has no advisory feed. Bind upstream fixed releases to exact
            # reviewed commits and require their presence in the pinned fork's history.
            for advisory in value:
                affected = advisory.get('vulnerabilities')
                require(
                    isinstance(affected, list) and affected,
                    'Upstream advisory has unknown fix coverage.',
                )
                fixes = []
                for item in affected:
                    tag = item.get('patched_versions')
                    commit = pin['beyla']['fixed_releases'].get(tag)
                    require(
                        commit and re.fullmatch(r'[0-9a-f]{40}', commit),
                        'Embedded source has an unreviewed fixed-release requirement.',
                    )
                    run(
                        'git',
                        'merge-base',
                        '--is-ancestor',
                        commit,
                        pin['beyla']['obi_commit'],
                        cwd=beyla / '.obi-src',
                    )
                    fixes.append({'fixed_tag': tag, 'fixed_commit': commit})
                source_fixes[advisory['ghsa_id']] = fixes
        else:
            require(not value, 'Alloy or an embedded source has an unreviewed upstream advisory.')
        feeds[repository] = hashlib.sha256(raw.encode()).hexdigest()
    return feeds, source_fixes


def _verify_embedded_beyla(args: argparse.Namespace, evidence: dict) -> dict:
    beyla_subject = args.output / 'alloy-beyla.scan'
    require(
        file_record(args.work / 'beyla-security')['sha256'] == evidence['beyla']['binary_sha256'],
        'Embedded Beyla differs from its independently scanned bytes.',
    )
    shutil.copyfile(args.work / 'beyla-security', beyla_subject)
    beyla_subject.chmod(0o644)
    return embedded.verify(
        args.work / 'alloy-security', beyla_subject, evidence['beyla']['binary_sha256']
    )


def _package_metadata(tree: Path, pin: dict, args: argparse.Namespace) -> None:
    control = tree / 'DEBIAN/control'
    text = control.read_text()
    require(
        re.search(r'^Package: alloy$', text, re.MULTILINE)
        and re.search(r'^Architecture: amd64$', text, re.MULTILINE),
        'Unexpected upstream package identity.',
    )
    text = re.sub(r'^Version: .*$', 'Version: ' + pin['package_version'], text, flags=re.MULTILINE)
    notices = tree / 'usr/share/doc/alloy/THIRD-PARTY-NOTICES.lanrith'
    notices.parent.mkdir(parents=True, exist_ok=True)
    notices.write_text(
        'Lanrith source changes and build inputs:\n'
        + json.dumps(pin, sort_keys=True, indent=2)
        + '\n'
        + (args.work / 'evidence/alloy-notices.txt').read_text()
        + '\nEmbedded Beyla:\n'
        + (args.work / 'evidence/beyla-notices.txt').read_text()
        + '\nUI dependencies:\n'
        + (args.work / 'evidence/npm-notices.txt').read_text()
    )
    installed_size = sum(
        (path.stat().st_size + 1023) // 1024
        for path in tree.rglob('*')
        if path.is_file() and not path.is_symlink() and 'DEBIAN' not in path.relative_to(tree).parts
    )
    text, count = re.subn(
        r'^Installed-Size: .*$', 'Installed-Size: ' + str(installed_size), text, flags=re.MULTILINE
    )
    require(count == 1, 'Upstream package has no unique installed-size field.')
    control.write_text(text)
    md5 = tree / 'DEBIAN/md5sums'
    if md5.exists():
        records = []
        for path in sorted(tree.rglob('*')):
            if (
                path.is_file()
                and not path.is_symlink()
                and 'DEBIAN' not in path.relative_to(tree).parts
            ):
                with path.open('rb') as stream:
                    records.append(
                        hashlib.file_digest(
                            stream, lambda: hashlib.md5(usedforsecurity=False)
                        ).hexdigest()
                        + '  '
                        + path.relative_to(tree).as_posix()
                        + '\n'
                    )
        md5.write_text(''.join(records))


def _build_compiler_image(
    args: argparse.Namespace, definition: Path, pin: dict, selection: dict
) -> tuple[str, str]:
    image_inputs = {
        'GO_IMAGE': pin['go_image'],
        'NODE_IMAGE': pin['node_image'],
        'DEBIAN_IMAGE': selection['builder_base'],
        'DEBIAN_SNAPSHOT': selection['debian_snapshot'],
        'DEBIAN_SECURITY_SNAPSHOT': selection['security_snapshot'],
    }
    context = args.work / 'builder-context'
    if context.exists():
        shutil.rmtree(context)
    shutil.copytree(definition, context)
    apt_identity = apt_security.stage(ROOT, context, 'trixie')
    identity = hashlib.sha256(
        canonical(
            {
                'arguments': image_inputs,
                'apt_security': apt_identity,
                'containerfile': file_record(definition / 'Containerfile')['sha256'],
            }
        )
    ).hexdigest()
    tag = 'localhost/lanrith-alloy-builder:' + identity
    command = [
        args.engine,
        'build',
        '--pull',
        '--platform',
        'linux/amd64',
        '--file',
        str(definition / 'Containerfile'),
        '--tag',
        tag,
    ]
    command += build_resources.arguments(args.engine)
    if args.engine == 'docker':
        command += build_cache.image_arguments('alloy')
    for name, value in sorted(image_inputs.items()):
        command += ['--build-arg', name + '=' + value]
    if args.engine != 'docker' or not build_cache.reuse_image('alloy', tag):
        run(*command, str(context))
    if args.engine == 'docker':
        build_cache.record_image('alloy', tag)
    compiler_identity = identity
    if build_cache.state()[0] is not None:
        try:
            probe = run(
                args.engine,
                'run',
                '--rm',
                '--network',
                'none',
                '--cap-drop',
                'ALL',
                '--security-opt',
                'no-new-privileges',
                '--user',
                str(os.getuid()) + ':' + str(os.getgid()),
                *build_resources.arguments(args.engine),
                '-v',
                str(ROOT) + ':/implementation:ro',
                tag,
                'python3',
                '/implementation/scripts/build/compiler_identity.py',
                capture_output=True,
                text=True,
                timeout=180,
            ).stdout.strip()
            require(
                re.fullmatch(r'[0-9a-f]{64}', probe), 'Invalid compiler environment fingerprint.'
            )
            compiler_identity = build_cache.compiler_key(image_inputs, probe)
        except (OSError, subprocess.SubprocessError, ValueError):
            sys.stdout.write(
                'Compiler fingerprint unavailable; requiring the complete pinned builder '
                'identity.\n'
            )
    return tag, compiler_identity


def _worker_command(
    args: argparse.Namespace, compiler_identity: str, tag: str
) -> tuple[list[str], bool]:
    scanner = shutil.which('govulncheck')
    require(
        scanner
        and 'govulncheck@v1.9.0' in run(scanner, '-version', capture_output=True, text=True).stdout,
        'Unexpected Alloy scanner.',
    )
    command = [
        args.engine,
        'run',
        '--rm',
        '--cap-drop',
        'ALL',
        '--security-opt',
        'no-new-privileges',
        '--user',
        str(os.getuid()) + ':' + str(os.getgid()),
    ]
    command += build_resources.arguments(args.engine)
    if args.engine == 'podman':
        command += ['--userns=keep-id']
    environment = {
        'HOME': '/work/home',
        'GOCACHE': '/work/cache',
        'GOMODCACHE': '/work/modules',
        'GOPATH': '/work/gopath',
        'GOTMPDIR': '/work/tmp',
        'GOTOOLCHAIN': 'local',
        'GOENV': 'off',
        'GOMAXPROCS': '2',
        'GOMEMLIMIT': '4GiB',
    }
    environment.update(build_resources.compiler_environment())
    for name, value in environment.items():
        command += ['--env', name + '=' + value]
    for name in ('home', 'cache', 'modules', 'gopath', 'tmp'):
        if not args.resume:
            (args.work / name).mkdir(mode=0o700)
    ci_cache_reused = not args.resume and build_cache.restore_compiler(
        args.work / 'cache', compiler_identity
    )
    if args.cache_from:
        require(
            not os.environ.get('GITHUB_ACTIONS')
            and args.cache_from.resolve() == args.cache_from
            and args.cache_from.stat().st_uid == os.getuid()
            and not args.cache_from.stat().st_mode & 0o077,
            'Cache reuse is limited to an explicitly selected private local workspace.',
        )
        for name in ('cache', 'modules'):
            path = args.cache_from / name
            require(
                path.is_dir() and not path.is_symlink() and path.stat().st_uid == os.getuid(),
                'Local compiler cache has unsafe ownership.',
            )
            command += ['-v', str(path) + ':/work/' + name]
    command += [
        '-v',
        str(args.work) + ':/work',
        '-v',
        str(ROOT) + ':/implementation:ro',
        '-v',
        scanner + ':/scanner:ro',
        '-w',
        '/work',
        tag,
        'python3',
        '/implementation/scripts/build/alloy/alloy_worker.py',
        '--work',
        '/work',
        '--definition',
        '/implementation/builders/alloy',
    ]
    return command, ci_cache_reused


def _run_worker(args: argparse.Namespace, command: list[str], definition: Path, pin: dict) -> dict:
    if not args.resume:
        try:
            run(*command)
        except subprocess.CalledProcessError:
            # custom-packages owns a temporary source tree. Copy only diagnostic
            # data out before its context manager removes the failed worker tree.
            diagnostics = args.output / 'security-diagnostics'
            diagnostics.mkdir(exist_ok=True)
            for path in (args.work / 'evidence').glob('*'):
                if (
                    path.is_file()
                    and not path.is_symlink()
                    and path.suffix in ('.json', '.txt', '.stderr')
                    and path.stat().st_size <= 8 * 1024 * 1024
                ):
                    shutil.copyfile(path, diagnostics / path.name)
            raise
    evidence = json.loads((args.work / 'evidence/result.json').read_text())
    require(
        evidence['result'] == 'pass'
        and evidence['source_commit'] == pin['commit']
        and evidence['binary_sha256'] == file_record(args.work / 'alloy-security')['sha256']
        and evidence['worker_sha256']
        == file_record(ROOT / 'scripts/build/alloy/alloy_worker.py')['sha256']
        and evidence['notice_collector_sha256']
        == file_record(ROOT / 'scripts/build/alloy/collect_notices.py')['sha256'],
        'Alloy worker output differs from its fresh evidence.',
    )
    require(
        evidence['source_definition_sha256'] == file_record(definition / 'source.json')['sha256']
        and evidence['patches']
        == {
            p.relative_to(definition).as_posix(): file_record(p)['sha256']
            for p in definition.rglob('*.patch')
        },
        'Alloy worker input selection changed.',
    )
    if args.resume:
        for binary in ('alloy-security', 'beyla-security'):
            scan = run(
                *command[:-6],
                '/scanner',
                '-json',
                '-mode=binary',
                '/work/' + binary,
                capture_output=True,
            )
            assessment = go_security.assess(scan.stdout)
            (args.work / 'evidence' / (binary + '-rescan.json')).write_bytes(canonical(assessment))
            require(
                not assessment['blocking_findings'], 'Cached Go binary has fixable vulnerabilities.'
            )
    return evidence


def _package_alloy(args: argparse.Namespace, pin: dict, tag: str) -> Path:
    # Retain upstream units, users, dependencies and copyright; replace only the
    # binary, package version and additional notices in the verified upstream Deb.
    upstream = args.work / 'upstream.deb'
    if not args.resume or not upstream.exists():
        run(
            'gh',
            'release',
            'download',
            'v' + pin['version'],
            '--repo',
            'grafana/alloy',
            '--pattern',
            'alloy-' + pin['version'] + '-1.amd64.deb',
            '--output',
            str(upstream),
        )
    require(
        file_record(upstream)['sha256'] == pin['upstream_deb_sha256'],
        'Upstream Alloy packaging changed.',
    )
    # A resumed local package step uses a new extraction tree as well.

    tree = args.work / ('package-' + uuid.uuid4().hex)

    def package_tools(*arguments: str) -> None:
        container = [
            args.engine,
            'run',
            '--rm',
            '--network',
            'none',
            '--cap-drop',
            'ALL',
            '--security-opt',
            'no-new-privileges',
            '--user',
            str(os.getuid()) + ':' + str(os.getgid()),
        ]
        if args.engine == 'podman':
            container += ['--userns=keep-id']
        run(
            *container,
            '-v',
            str(args.work) + ':/work',
            '-v',
            str(args.output) + ':/packages',
            tag,
            *arguments,
        )

    package_tools('dpkg-deb', '--raw-extract', '/work/upstream.deb', '/work/' + tree.name)
    shutil.copyfile(args.work / 'alloy-security', tree / 'usr/bin/alloy')
    (tree / 'usr/bin/alloy').chmod(0o755)
    _package_metadata(tree, pin, args)
    output = args.output / ('alloy_' + pin['package_version'] + '_amd64.deb')
    package_tools(
        'dpkg-deb',
        '--build',
        '--root-owner-group',
        '/work/' + tree.name,
        '/packages/' + output.name,
    )
    return output


def main() -> None:
    """Run the pinned Alloy build and prepare the evidence for package admission."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--engine', choices=('docker', 'podman'), default='docker')
    parser.add_argument(
        '--resume',
        action='store_true',
        help='Reassess and package a completed, owned worker result; CI builds always start fresh',
    )
    parser.add_argument(
        '--cache-from',
        type=Path,
        help='Reuse an owned local Go cache; hosted release builds do not supply this option',
    )
    args = parser.parse_args()
    definition = ROOT / 'builders/alloy'
    pin = json.loads((definition / 'source.json').read_text())
    selection = json.loads((ROOT / 'build-inputs.json').read_text())
    require(
        args.work.is_absolute()
        and args.work.parent.resolve() == args.work.parent
        and (
            not args.work.exists()
            or (
                args.resume
                and args.work.is_dir()
                and not args.work.is_symlink()
                and args.work.stat().st_uid == os.getuid()
                and args.work.stat().st_mode & 0o777 == PRIVATE_DIRECTORY_MODE
            )
        ),
        'Alloy requires a new canonical workspace or an explicitly resumed owned worker result.',
    )
    beyla = _checkout_sources(args, pin)
    java, java_queries, java_assessment, java_diagnostic = _java_agent_evidence(beyla, pin, args)
    feeds, source_fixes = _source_advisories(pin, beyla)
    tag, compiler_identity = _build_compiler_image(args, definition, pin, selection)
    command, ci_cache_reused = _worker_command(args, compiler_identity, tag)
    evidence = _run_worker(args, command, definition, pin)
    npm_queries = advisories.npm_queries(evidence['npm_modules'])
    npm_diagnostic = args.work / 'evidence/npm-osv.json'
    npm_assessment = advisories.assess(npm_queries, diagnostic=npm_diagnostic)
    embedded_record = _verify_embedded_beyla(args, evidence)
    output = _package_alloy(args, pin, tag)
    args.evidence.write_bytes(
        canonical(
            {
                **evidence,
                'package_sha256': file_record(output)['sha256'],
                'embedded_beyla': embedded_record,
                'cache_reused': args.cache_from is not None or ci_cache_reused,
                'compiler_identity': compiler_identity,
                'upstream_deb_sha256': pin['upstream_deb_sha256'],
                'fresh_source_advisories': feeds,
                'awaiting_upstream_fixes': [
                    item
                    for path in sorted((args.work / 'source-advisories').glob('*-unfixed.json'))
                    for item in json.loads(path.read_bytes())['awaiting_upstream_fixes']
                ],
                'source_fix_ancestry': source_fixes,
                'npm_osv_feed_sha256': npm_assessment,
                'npm_osv_diagnostic': json.loads(npm_diagnostic.read_text()),
                'java_agent': {
                    'sha256': java['sha256'],
                    'queries': java_queries,
                    'advisory_feed_sha256': java_assessment,
                    'diagnostic': json.loads(java_diagnostic.read_text()),
                },
                'builder_definition_sha256': file_record(definition / 'Containerfile')['sha256'],
                'assessed_at': dt.datetime.now(dt.UTC).isoformat(),
            }
        )
    )
    if not args.resume:
        build_cache.retain_compiler(args.work / 'cache', compiler_identity)
    sys.stdout.write('Pinned Alloy package built and freshly assessed.\n')


if __name__ == '__main__':
    main()
