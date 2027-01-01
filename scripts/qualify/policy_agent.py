"""Run a local policy component against this Lanrith compiler in offline QEMU guests."""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from automation.common import document, run
from lanrith.build.executables import build_tool
from lanrith.build.packages import policy_cargo
from lanrith.contracts.release.release import canonical, file_record, read, require
from scripts.qualify import policy_providers, policy_traffic

ROOT = Path(__file__).resolve().parents[2]
SUITES = (
    'owner',
    'kernel',
    'differential',
    'retirement',
    'protocols',
    'service',
    'installed',
    'rollback',
    'directory',
    'radius',
    'radius_matrix',
    'access',
    'translation',
    'tunnel',
    'owner_tunnel',
    'session_reuse',
    'faults',
)
BOOTS = ['enforce', 'inert', 'restore']
MAX_CONSOLE = 16 * 1024 * 1024
MAX_JSON = 2 * 1024 * 1024
SUMMARY = 'policy-qualification.json'


def revision(root: Path) -> str:
    """Require immutable inputs and record both source identities."""

    def git(*args: str) -> str:
        return run(
            build_tool('git'), *args, cwd=root, capture_output=True, text=True
        ).stdout.strip()

    require(
        not git('status', '--porcelain', '--untracked-files=all'),
        'Qualification needs a clean checkout.',
    )
    return git('rev-parse', 'HEAD')


def selection(directory: Path, agent: str) -> dict:
    """Check a local build manifest without claiming hosted workflow authentication."""
    manifest = document(read(directory / 'component-release.json', MAX_JSON))
    version = manifest['version']
    require(
        manifest['architecture'] == 'amd64'
        and manifest['schema'] == 'lanrith-component-v1'
        and manifest['source_commit'] == agent
        and re.fullmatch(r'\d+\.\d+\.\d+', version),
        'Wrong candidate version, architecture or source.',
    )
    packages = {f'{name}_{version}_amd64.deb' for name in policy_cargo.COMMANDS}
    require(
        set(manifest['files'])
        == packages | {'THIRD-PARTY-NOTICES', 'security.txt', 'sbom.cdx.json'},
        'Incomplete local policy component.',
    )
    for name, record in manifest['files'].items():
        require(
            file_record(directory / name) == {**record, 'name': name}
            and set(record) == {'size', 'sha256'},
            'Mismatched component file.',
        )
    return {
        'source_commit': agent,
        'workflow_commit': agent,
        'tag': 'v' + version,
        'files': {key: record['sha256'] for key, record in manifest['files'].items()},
    }


def unpack(directory: Path, work: Path, pin: dict) -> dict:
    """Verify the crates, command inventory, alias and current advisories without installing."""
    commands = work / 'commands'
    commands.mkdir()
    reports = {}
    for name in sorted(policy_cargo.COMMANDS):
        package = directory / (name + '_' + pin['tag'][1:] + '_amd64.deb')
        root = work / name
        run(build_tool('dpkg-deb'), '--extract', package, root)
        evidence = policy_cargo.assess(root, package, name, pin)
        for command in evidence['binary_sha256']:
            destination = commands / command
            shutil.copyfile(root / 'usr/bin' / command, destination)
            destination.chmod(0o755)
        reports[name] = {
            key: evidence[key]
            for key in (
                'package_sha256',
                'cargo_lock_sha256',
                'advisory_feed_sha256',
                'binary_sha256',
                'rustc',
            )
        }
    return reports


def verify_boots(lines: list[bytes], guest: dict) -> None:
    """Compare state observations on both sides of an inert rollback."""
    require(guest.get('cold_boots') == BOOTS, 'Missing rollback sequence.')
    boots = [document(line) for line in lines if line.startswith(b'{') and b'"kernel_boot"' in line]
    require([item.get('phase') for item in boots] == BOOTS, 'Unexpected cold boot order.')
    require(
        all(
            item.get('test') == 'T08'
            and re.fullmatch('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', item['kernel_boot'])
            and re.fullmatch('[0-9a-f]{64}', item['history_sha256'])
            for item in boots
        )
        and len({item['kernel_boot'] for item in boots}) == len(BOOTS),
        'Rollback requires three distinct, successful kernel boots.',
    )
    require(
        boots[0]['history_sha256'] == boots[1]['history_sha256'] != boots[2]['history_sha256'],
        'Rollback lost history or recovery reused its predecessor.',
    )


def verify_console(path: Path, name: str, guest: dict) -> None:
    """Require the success markers independently of the result digest."""
    lines = read(path, MAX_CONSOLE).splitlines()
    expected = [name]
    if name in policy_traffic.GUARDS:
        policy_traffic.verify_timers(lines, name)
    if name == 'differential':
        policy_traffic.verify_union(lines)
    if name == 'session_reuse':
        policy_traffic.verify_reuse(lines)
    if name == 'radius_matrix':
        policy_traffic.verify_matrix(lines)
    if name == 'rollback':
        verify_boots(lines, guest)
        expected = [name + '/' + phase for phase in BOOTS]

    require(
        [line for line in lines if line.startswith(b'POLICY_VM_')]
        == [b'POLICY_VM_PASS ' + suite.encode() for suite in expected],
        'Missing, failed or repeated guest success receipt.',
    )


def reviewed_sources(agent: Path) -> dict:
    """Calculate the expected guest sources from the clean candidate checkout."""
    sources = [
        agent / 'Cargo.lock',
        agent / 'Cargo.toml',
        agent / 'rust-toolchain.toml',
        *sorted((agent / 'crates').rglob('*.rs')),
        *sorted((agent / 'crates').rglob('Cargo.toml')),
    ]
    return {
        'workspace': {
            str(path.relative_to(agent)): file_record(path)['sha256'] for path in sources
        },
        'guest': {
            str(path.relative_to(agent)): file_record(path)['sha256']
            for path in sorted((agent / 'qualification').rglob('*.py'))
        },
    }


def verify_inputs(guest: dict, name: str, inputs: dict) -> None:
    """Check the measured guest and source identities against the selection."""
    expected = inputs['reviewed_sources']
    harness = expected['guest']
    # Review every harness source, but only ship the guest scenarios and
    # diagnostics. The builder and PID 1 are measured independently below.
    modules = {
        path: digest for path, digest in harness.items() if path.startswith('qualification/suites/')
    }
    require(bool(modules), 'No guest scenarios to review.')
    modules['qualification/diagnostics.py'] = harness['qualification/diagnostics.py']

    files = guest['files']
    require(
        all(
            re.fullmatch('[0-9a-f]{64}', guest.get(key, ''))
            for key in ('vmlinuz', 'base.cpio.gz', 'initrd_sha256')
        )
        and guest['builder'] == harness['qualification/vm.py']
        and guest['sources'] == expected['workspace']
        and guest['sources']['Cargo.lock'] == inputs['lock_sha256']
        and files.get('init') == harness['qualification/guest.py']
        and files.get('suite') == hashlib.sha256(name.encode()).hexdigest()
        and {k: v for k, v in files.items() if k.startswith('qualification/')} == modules,
        'Guest image or reviewed sources differ.',
    )


def receipt(output: Path, name: str, inputs: dict) -> dict:
    """Reject skips and any console, guest input, base or binary substitution."""
    prefix = output / name
    console = prefix.with_suffix('.log')
    source = prefix.with_suffix('.inputs.json')
    result = document(read(prefix.with_suffix('.result.json'), MAX_JSON))
    expected = {
        'suite': name,
        'result': 'pass',
        'console_sha256': file_record(console)['sha256'],
        'inputs_sha256': file_record(source)['sha256'],
    }
    require(result == expected, 'VM proof does not match its console and inputs.')
    guest = document(read(source, MAX_JSON))
    require(
        guest['base_sha256'] == inputs['base_sha256']
        and guest['suite'] == name
        and guest['commit'] == inputs['agent'],
        'VM used another component, suite or Debian image.',
    )
    verify_inputs(guest, name, inputs)
    verify_console(console, name, guest)
    observed = {
        path.removeprefix('usr/bin/'): digest
        for path, digest in guest['files'].items()
        if path.startswith('usr/bin/router-policy-')
    }
    require(observed == inputs['commands'], 'Guest did not use exactly the verified binary set.')
    return result


def exercise(args: argparse.Namespace, work: Path, report: dict) -> None:
    """Use fresh synthetic inputs, never a host interface or production configuration."""
    fixtures = work / 'fixtures'
    run(
        sys.executable,
        'qualification/fixtures.py',
        '--lanrith',
        ROOT,
        '--output',
        fixtures,
        cwd=args.agent,
    )
    guest = work / 'vm'
    for name in args.suite or SUITES:
        try:
            run(
                sys.executable,
                'qualification/vm.py',
                '--base',
                args.base,
                '--base-sha256',
                args.base_sha256,
                '--work',
                guest,
                '--suite',
                name,
                '--fixtures',
                fixtures,
                '--binaries',
                work / 'commands',
                cwd=args.agent,
                timeout={'radius_matrix': 2_100, 'rollback': 1_520}.get(name, 600),
            )
            report['results'][name] = receipt(guest, name, report)
        finally:
            for suffix in ('.log', '.inputs.json', '.result.json'):
                evidence = guest / (name + suffix)
                if evidence.is_file():
                    shutil.copyfile(evidence, args.output / evidence.name)
            (args.output / SUMMARY).write_bytes(canonical(report))


def _copy_receipt(source: Path, output: Path, name: str, suffix: str) -> None:
    maximum = MAX_CONSOLE if suffix == '.log' else MAX_JSON
    data = read(source / (name + suffix), maximum)
    with (output / (name + suffix)).open('xb') as target:
        target.write(data)


def include(source: Path, output: Path, report: dict) -> None:
    """Recheck a complete selection against the freshly assessed package set."""
    require(source.is_dir() and not source.is_symlink(), 'Missing qualification directory.')
    previous = document(read(source / SUMMARY, MAX_JSON))
    selections = {'providers', 'results', 'status'}
    expected = {key: value for key, value in report.items() if key not in selections}
    observed = {key: value for key, value in previous.items() if key not in selections}
    require(
        canonical(observed) == canonical(expected),
        'Changed package, advisory evidence, base or source revision.',
    )
    suites = previous.get('results')
    providers = previous.get('providers')
    require(
        isinstance(suites, dict)
        and isinstance(providers, dict)
        and bool(suites or providers)
        and set(suites) <= set(SUITES)
        and set(providers) <= set(policy_providers.PROVIDERS)
        and not set(suites).intersection(report['results'])
        and not set(providers).intersection(report['providers']),
        'Invalid or repeated qualification selection.',
    )
    expected_status = 'pass' if set(suites) == set(SUITES) else 'partial'
    require(previous.get('status') == expected_status, 'Unfinished qualification selection.')

    for name, proof in suites.items():
        for suffix in ('.log', '.inputs.json', '.result.json'):
            _copy_receipt(source, output, name, suffix)
        result = receipt(output, name, report)
        require(result == proof, 'Changed VM receipt.')
        report['results'][name] = result
    for name, proof in providers.items():
        _copy_receipt(source, output, name, '.log')
        result = policy_providers.receipt(output / (name + '.log'), name, report)
        require(result == proof, 'Changed provider receipt.')
        report['providers'][name] = result
    (output / SUMMARY).write_bytes(canonical(report))


def qualify(args: argparse.Namespace) -> None:
    """Keep failed or partial runs distinguishable from a full functional run."""
    if args.combine:
        require(
            not args.suite and not args.provider,
            'Verify existing evidence separately from new experiments.',
        )
    if args.provider:
        require(len(set(args.provider)) == len(args.provider), 'Repeated provider suite.')
        require(
            'authentik' not in args.provider or args.authentik_cache,
            'Supply the preloaded offline Authentik cache.',
        )
    if args.suite:
        require(len(set(args.suite)) == len(args.suite), 'Repeated VM suite.')
    args.output.mkdir(parents=True, exist_ok=False, mode=0o700)
    agent = revision(args.agent)
    report = {
        'schema': 1,
        'kind': 'local-functional',
        'status': 'incomplete',
        'production_approved': False,
        'hosted_attestations_verified': False,
        'agent': agent,
        'lanrith': revision(ROOT),
        'base_sha256': args.base_sha256,
        'lock_sha256': file_record(args.agent / 'Cargo.lock')['sha256'],
        'reviewed_sources': reviewed_sources(args.agent),
        'release_sha256': file_record(args.packages / 'component-release.json')['sha256'],
        'results': {},
        'providers': {},
    }
    (args.output / SUMMARY).write_bytes(canonical(report))
    require(file_record(args.base)['sha256'] == args.base_sha256, 'Unrecognized base digest.')
    pin = selection(args.packages, agent)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        report['packages'] = unpack(args.packages, work, pin)
        require(
            all(
                p['cargo_lock_sha256'] == report['lock_sha256'] for p in report['packages'].values()
            ),
            'Package dependencies differ from the reviewed commit.',
        )
        report['commands'] = {
            name: digest
            for package in report['packages'].values()
            for name, digest in package['binary_sha256'].items()
        }
        if args.combine:
            for selection_path in args.combine:
                include(selection_path, args.output, report)
            require(set(report['results']) == set(SUITES), 'Missing mandatory VM suite.')
        elif args.suite or not args.provider:
            exercise(args, work, report)
        for name in args.provider:
            report['providers'][name] = policy_providers.exercise(args, work, report, name)
            (args.output / SUMMARY).write_bytes(canonical(report))

    require(
        revision(args.agent) == agent and revision(ROOT) == report['lanrith'], 'Changed checkout.'
    )
    for name, expected in report['results'].items():
        require(receipt(args.output, name, report) == expected, 'Changed VM evidence.')
    for name, expected in report['providers'].items():
        require(
            policy_providers.receipt(args.output / (name + '.log'), name, report) == expected,
            'Changed provider evidence.',
        )
    report['status'] = 'pass' if set(report['results']) == set(SUITES) else 'partial'
    (args.output / SUMMARY).write_bytes(canonical(report))


def main() -> None:
    """Run only on clean, reviewed candidate source and locally built Debian packages."""
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('base', 'packages', 'agent', 'output'):
        parser.add_argument('--' + key, required=True, type=Path)
    parser.add_argument('--base-sha256', required=True)
    parser.add_argument('--suite', action='append', choices=SUITES)
    parser.add_argument(
        '--provider',
        action='append',
        default=[],
        choices=policy_providers.PROVIDERS,
        help='Run only selected local provider fixtures unless suites are explicit.',
    )
    parser.add_argument('--authentik-cache', type=Path)
    parser.add_argument(
        '--combine',
        action='append',
        default=[],
        type=Path,
        help='Reverify a completed selection. Repeat for each independent output directory.',
    )
    args = parser.parse_args()
    if args.authentik_cache:
        args.authentik_cache = args.authentik_cache.absolute()
    for key in ('base', 'packages', 'agent', 'output'):
        setattr(args, key, getattr(args, key).absolute())
    qualify(args)


if __name__ == '__main__':
    main()
