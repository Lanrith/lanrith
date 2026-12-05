#!/usr/bin/env python3
"""Build the site-neutral filesystem with the reviewed package universe."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build import components as component_contract
from lanrith.build import image as image_module
from lanrith.build.packages import apt_security, debian_feed, frozen_apt, ids_package, package_stage
from lanrith.build.resources import build_cache, build_resources
from lanrith.build.runtime_boundary import verify_runtime
from lanrith.build.runtime_files import (
    BASE_COMMAND_MODULES,
    BASE_MODULES,
    install_commands,
    install_modules,
    module_files,
)
from lanrith.build.update import state_formats
from lanrith.contracts.release.release import (
    ManifestIdentity,
    canonical,
    file_record,
    require,
    unsigned_manifest,
)

if TYPE_CHECKING:
    from argparse import Namespace
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


PROJECT = Path(__file__).resolve().parents[2]


def run(
    *arguments: str | bytes | Path, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a base-image build command with standard input closed."""
    return subprocess.run(arguments, check=True, stdin=subprocess.DEVNULL, **kwargs)


def locks(path: Path) -> dict:
    """Read named build inputs from the lock file and reject malformed entries."""
    values = {}
    for line in path.read_text().splitlines():
        if not line or line.startswith('#'):
            continue
        key, separator, value = line.partition('=')
        require(
            separator
            and re.fullmatch(r'[A-Z][A-Z0-9_]*', key)
            and key not in values
            and value
            and not any(c.isspace() for c in value),
            'Invalid public build lock.',
        )
        values[key] = value
    return values


def image(component: str, work: Path, inputs: dict) -> str:
    """Build or reuse the selected component image and record its cache identity."""
    context = work / ('context-' + component)
    shutil.copytree(PROJECT / 'builders' / component, context)
    if component == 'mkosi':
        ids_package.stage(PROJECT, context)
    if component == 'vpp':
        shutil.copytree(PROJECT / 'builders/patches', context / 'patches')
    apt_security.stage(PROJECT, context, 'trixie')
    values = {
        key: value
        for key, value in inputs.items()
        if key
        in (component.upper() + '_BUILDER_OCI', 'DEBIAN_SNAPSHOT', 'DEBIAN_SECURITY_SNAPSHOT')
    }
    if component == 'mkosi':
        values['RELEASE_GO_IMAGE'] = json.loads(
            (PROJECT / 'builders/alloy/source.json').read_bytes()
        )['go_image']
    else:
        values.update(locks(PROJECT / 'builders' / (component + '-source.lock')))
    identifier = hashlib.sha256(
        canonical(
            {
                'arguments': values,
                'files': {
                    p.relative_to(context).as_posix(): {
                        'sha256': file_record(p)['sha256'],
                        'mode': stat.S_IMODE(p.stat().st_mode),
                    }
                    for p in sorted(context.rglob('*'))
                    if p.is_file()
                },
            }
        )
    ).hexdigest()
    tag = 'lanrith-' + component + ':' + identifier
    if build_cache.reuse_image(component, tag):
        return tag
    argv = [
        'docker',
        'build',
        '--pull',
        '--platform',
        'linux/amd64',
        '--file',
        str(context / 'Containerfile'),
        '--tag',
        tag,
    ]
    argv += build_resources.arguments()
    argv += build_cache.image_arguments(component)
    for key, value in sorted(values.items()):
        argv += ['--build-arg', key + '=' + value]
    run(*argv, str(context))
    build_cache.record_image(component, tag)
    return tag


def extract_packages(tag: str, destination: Path) -> None:
    """Extract the packaged artifacts from a temporary container and remove the container."""
    result = run('docker', 'create', tag, capture_output=True, text=True)
    container = result.stdout.strip()
    require(re.fullmatch(r'[0-9a-f]{64}', container), 'Invalid package container identity.')
    try:
        run('docker', 'cp', container + ':/packages/.', str(destination))
    finally:
        run('docker', 'rm', container, stdout=subprocess.DEVNULL)


def components(selection: dict, destination: Path) -> None:
    """Stage both qualified component releases identified by the build selection."""
    require(
        set(selection) == {'discovery-bridge', 'router-policy-agent'},
        'Both freshly qualified Lanrith component releases must be pinned before building.',
    )
    for component, pin in selection.items():
        require(
            set(pin) == {'repository', 'tag', 'source_commit', 'workflow_commit', 'files'}
            and pin['repository'] == 'Lanrith/' + component
            and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', pin['tag'])
            and all(
                re.fullmatch(r'[0-9a-f]{40}', pin[key])
                for key in ('source_commit', 'workflow_commit')
            ),
            'Invalid component release selection.',
        )
        directory = destination / component
        directory.mkdir()
        for name, expected in pin['files'].items():
            require(
                re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,191}', name)
                and re.fullmatch(r'[0-9a-f]{64}', expected),
                'Invalid component asset pin.',
            )
            run(
                'gh',
                'release',
                'download',
                pin['tag'],
                '--repo',
                pin['repository'],
                '--pattern',
                name,
                '--pattern',
                name + '.intoto.jsonl',
                '--dir',
                str(directory),
            )
            require(
                file_record(directory / name)['sha256'] == expected,
                'Component asset differs from its lock.',
            )
            run(
                'gh',
                'attestation',
                'verify',
                str(directory / name),
                '--bundle',
                str(directory / (name + '.intoto.jsonl')),
                '--repo',
                pin['repository'],
                '--signer-workflow',
                pin['repository'] + '/.github/workflows/build-release.yml',
                '--source-digest',
                pin['source_commit'],
                '--signer-digest',
                pin['workflow_commit'],
                '--cert-oidc-issuer',
                'https://token.actions.githubusercontent.com',
                '--source-ref',
                'refs/heads/main',
                '--deny-self-hosted-runners',
            )
        require(
            any(path.suffix == '.deb' for path in directory.iterdir()),
            'Component selection contains no packages.',
        )
        component_contract.validate_binaries(component, sorted(directory.glob('*.deb')))
        for path in directory.glob('*.deb'):
            shutil.copyfile(path, destination / path.name)


def compile_packages(args: Namespace, selection: dict, inputs: dict) -> str:
    """Compile the locked packages and retain their build outputs and cache records."""
    cache_receipt = build_cache.initialize(PROJECT, args.work, args.cache_input, os.environ)
    (args.output / 'build-cache.json').write_bytes(canonical(cache_receipt))
    packages = args.work / 'packages'
    packages.mkdir()
    components(selection['component_releases'], packages)
    metadata_transports = {}
    for key in (
        'DEBIAN_RELEASE_SHA256',
        'DEBIAN_SECURITY_RELEASE_SHA256',
        'DEBIAN_BOOKWORM_RELEASE_SHA256',
        'DEBIAN_BOOKWORM_SECURITY_RELEASE_SHA256',
    ):
        prefix = 'DEBIAN_BOOKWORM' if 'BOOKWORM' in key else 'DEBIAN'
        snapshot = inputs[prefix + ('_SECURITY_SNAPSHOT' if 'SECURITY' in key else '_SNAPSHOT')]
        suite = 'bookworm' if 'BOOKWORM' in key else 'trixie'
        archive = 'debian'
        if 'SECURITY' in key:
            archive, suite = 'debian-security', suite + '-security'
        path = args.work / (key + '.Release')
        signed, _, transport = frozen_apt.repository(
            str(PROJECT), archive, snapshot, suite, inputs[key]
        )
        path.write_bytes(frozen_apt.cleartext(signed))
        metadata_transports[key] = transport
    (packages / 'security-diagnostics').mkdir(exist_ok=True)
    (packages / 'security-diagnostics/snapshot-metadata.json').write_bytes(
        canonical(metadata_transports)
    )
    builder = image('mkosi', args.work, inputs)
    extract_packages(builder, packages)
    # Exercise the pinned updater interface before the expensive source builds.
    run(
        'docker',
        'run',
        '--rm',
        '--network',
        'none',
        '-v',
        str(PROJECT) + ':/source:ro',
        '-w',
        '/source',
        builder,
        'python3',
        '-m',
        'unittest',
        '-v',
        'tests.unit.runtime.update.test_update',
    )
    # Non-Debian packages and native PAM are produced and scanned by the same run.
    run(
        sys.executable,
        str(PROJECT / 'scripts/build/custom_packages.py'),
        '--output',
        str(packages),
        '--evidence',
        str(args.work / 'custom-security.json'),
    )
    exporter_pin = PROJECT / 'builders/node-exporter/source.json'
    version = json.loads(exporter_pin.read_text())['package_version']
    exporter_deb = packages / ('prometheus-node-exporter_' + version + '_amd64.deb')
    assessment = json.loads((args.work / 'custom-security.json').read_text())['components'][
        'node-exporter'
    ]
    run(
        'docker',
        'run',
        '--rm',
        '--network',
        'none',
        '--read-only',
        '--cap-drop',
        'ALL',
        '--security-opt',
        'no-new-privileges',
        '--user',
        str(os.getuid()) + ':' + str(os.getgid()),
        '--tmpfs',
        '/tmp:rw,exec,nosuid,nodev,size=128m,mode=1777',
        '-w',
        '/qualification',
        '-v',
        str(PROJECT / 'lanrith') + ':/qualification/lanrith:ro',
        '-v',
        str(exporter_pin) + ':/qualification/pin.json:ro',
        '-v',
        str(exporter_deb) + ':/qualification/exporter.deb:ro',
        builder,
        'python3',
        '-m',
        'lanrith.build.qualification.exporter_qualification',
        'exporter.deb',
        'pin.json',
        assessment['binary_sha256']['prometheus-node-exporter'],
    )
    for component in ('vpp', 'unbound', 'tayga'):
        extract_packages(image(component, args.work, inputs), packages)
    # Retain public package outputs and the exact tools before filesystem
    # assembly, so a later failure can be reproduced without recompilation.
    checkpoint = {
        'schema': 1,
        'qualification_only': True,
        'source_commit': os.environ.get('GITHUB_SHA'),
        'inputs_sha256': file_record(PROJECT / 'build-inputs.json')['sha256'],
        'packages': {
            path.name: file_record(path) for path in sorted(packages.iterdir()) if path.is_file()
        },
        'snapshot_transports': frozen_apt.used(),
    }
    resource_configuration = build_resources.configuration()
    if resource_configuration:
        checkpoint['build_resources'] = {
            'configuration': resource_configuration,
            'counters': build_resources.counters(resource_configuration),
        }
    (args.output / 'package-checkpoint.json').write_bytes(canonical(checkpoint))
    shutil.copyfile(args.work / 'custom-security.json', args.output / 'custom-security.json')
    run('docker', 'tag', builder, 'ghcr.io/lanrith/lanrith-builder:' + os.environ['GITHUB_SHA'])
    run('docker', 'save', '--output', str(args.output / 'builder.tar'), builder)
    return builder


def _qualify_logs_and_directory(args: Namespace, packages: Path, builder: str) -> None:
    alloy = json.loads((args.work / 'custom-security.json').read_text())['components']['alloy']
    alloy_packages = sorted(packages.glob('alloy_*.deb'))
    require(
        len(alloy_packages) == 1
        and file_record(alloy_packages[0])['sha256'] == alloy['package_sha256'],
        'Logging qualification package differs from the scanned subject.',
    )
    run(
        'docker',
        'run',
        '--rm',
        '--network',
        'none',
        '--privileged',
        '--memory',
        '768m',
        '-v',
        str(PROJECT) + ':/source:ro',
        '-v',
        str(packages) + ':/packages:ro',
        '-v',
        str(args.output) + ':/output',
        builder,
        'sh',
        '-eu',
        '-c',
        'dpkg-deb --extract "$1" /tmp/logs-binary\n'
        'exec python3 /source/tests/native/logs/logs_native.py --alloy '
        '/tmp/logs-binary/usr/bin/alloy '
        '--alloy-sha256 "$2" --result /output/logs-qualification.json',
        'logging-qualification',
        '/packages/' + alloy_packages[0].name,
        alloy['binary_sha256'],
    )
    run(
        'docker',
        'run',
        '--rm',
        '--network',
        'none',
        '--privileged',
        '-v',
        str(PROJECT) + ':/source:ro',
        '-v',
        str(args.output) + ':/output',
        builder,
        'python3',
        '/source/tests/native/directory/directory_native.py',
        '--result',
        '/output/directory-qualification.json',
    )


def _qualify_services(args: Namespace, builder: str) -> None:
    run(
        sys.executable,
        str(PROJECT / 'scripts/qualify/credentials/qualify_credentials.py'),
        '--builder',
        builder,
        '--result',
        str(args.output / 'credential-qualification.json'),
    )
    run(
        sys.executable,
        str(PROJECT / 'scripts/qualify/ids/qualify_ids.py'),
        '--builder',
        builder,
        '--base',
        str(args.output / 'lanrith-base.tar.gz'),
        '--result',
        str(args.output / 'ids-qualification.json'),
    )
    run(
        sys.executable,
        str(PROJECT / 'scripts/qualify/dns/qualify_dns.py'),
        '--builder',
        builder,
        '--base',
        str(args.output / 'lanrith-base.tar.gz'),
        '--result',
        str(args.output / 'dns-qualification.json'),
    )
    run(
        sys.executable,
        str(PROJECT / 'scripts/qualify/firewall/qualify_firewall.py'),
        '--builder',
        builder,
        '--base',
        str(args.output / 'lanrith-base.tar.gz'),
        '--result',
        str(args.output / 'firewall-qualification.json'),
    )
    # Qualification has its own disposable authority and regular-file disks.
    # No production key or owner configuration enters the public build.


def _qualify_boot(args: Namespace, builder: str) -> None:
    run(
        'docker',
        'run',
        '--rm',
        '--network',
        'none',
        '--privileged',
        '-v',
        str(PROJECT) + ':/source:ro',
        '-v',
        str(args.work) + ':/work',
        '-v',
        str(args.output) + ':/output',
        builder,
        'python3',
        '/source/tests/native/policy/policy_image.py',
        '--base',
        '/output/lanrith-base.tar.gz',
        '--initrd-base',
        '/output/lanrith-initrd-base.tar.gz',
        '--work',
        '/work/policy-image-qualification',
    )
    run(
        'docker',
        'run',
        '--rm',
        '--network',
        'none',
        '--privileged',
        '-v',
        str(PROJECT) + ':/source:ro',
        '-v',
        str(args.work) + ':/work',
        '-v',
        str(args.output) + ':/output',
        builder,
        'python3',
        '/source/tests/vm/platform/vm.py',
        '--base',
        '/output/lanrith-base.tar.gz',
        '--initrd-base',
        '/output/lanrith-initrd-base.tar.gz',
        '--work',
        '/work/vm-qualification',
        '--result',
        '/output/native-qualification.json',
    )


def _release_manifest(args: Namespace, version: str) -> None:
    with tarfile.open(args.output / 'tools.tar.gz', 'w:gz', format=tarfile.USTAR_FORMAT) as archive:
        for name in (
            'lanrith',
            'scripts',
            'security',
            'mkosi',
            'pyproject.toml',
            'requirements.txt',
            'LICENSE',
        ):
            archive.add(
                PROJECT / name,
                arcname=name,
                filter=lambda entry: None if '__pycache__' in entry.name else entry,
            )
    manifest = unsigned_manifest(
        args.output,
        identity=ManifestIdentity(
            purpose='base',
            version=version,
            sequence=0,
            configuration_sha256=hashlib.sha256(
                (PROJECT / 'build-inputs.json').read_bytes()
            ).hexdigest(),
        ),
        files={
            'filesystem': 'lanrith-base.tar.gz',
            'inventory': 'inventory.json',
            'initrd-filesystem': 'lanrith-initrd-base.tar.gz',
            'sbom': 'sbom.spdx.json',
            'security': 'security.json',
            'inputs': 'inputs.json',
            'tools': 'tools.tar.gz',
        },
    )
    (args.output / 'release.json').write_bytes(canonical(manifest))


def _build_initrd(args: Namespace, builder: str, inputs: dict) -> None:
    initrd = args.work / 'initrd-image'
    initrd.mkdir()
    (initrd / 'mkosi.conf').write_text(
        image_module.initrd_configuration(
            inputs['DEBIAN_SNAPSHOT'], package_manager_tree='/opt/lanrith-apt-bootstrap/sandbox'
        )
    )
    run(
        'docker',
        'run',
        '--rm',
        '--privileged',
        '-v',
        str(args.work) + ':/work',
        '-w',
        '/work/initrd-image',
        builder,
        'mkosi',
        '--force',
        'build',
    )


def _collect_security_evidence(
    args: Namespace, builder: str, generated: Path, packages: Path, version: str
) -> None:
    for source, target in (
        ('lanrith-base.tar.gz', 'lanrith-base.tar.gz'),
        ('lanrith-initrd-base.tar.gz', 'lanrith-initrd-base.tar.gz'),
        ('lanrith-base.manifest', 'inventory.json'),
    ):
        shutil.copyfile(generated / source, args.output / target)
    shutil.copyfile(generated / 'lanrith-base.apt-metadata', args.output / 'apt-metadata')
    shutil.copyfile(packages / 'alloy-beyla.scan', args.output / 'alloy-beyla.scan')
    shutil.copyfile(PROJECT / 'build-inputs.json', args.output / 'inputs.json')
    shutil.copyfile(args.work / 'custom-security.json', args.output / 'custom-security.json')
    feed = debian_feed.prepare(args.output, pr_snapshot=args.pr_advisory_snapshot)
    if feed['mode'] == 'snapshot':
        message = (
            'Debian live feed unavailable; unsigned PR qualification uses verified snapshot '
            + feed['snapshot']['release']
            + ' assessed at '
            + feed['snapshot']['assessed_at']
            + '. Current security evidence is still required for automatic approval and release.'
        )
        sys.stdout.write(message + '\n')
        if os.environ.get('GITHUB_STEP_SUMMARY'):
            with Path(os.environ['GITHUB_STEP_SUMMARY']).open('a') as summary:
                summary.write(message + '\n')
    run(
        'docker',
        'run',
        '--rm',
        '--network',
        'none',
        '-v',
        str(PROJECT) + ':/source:ro',
        '-v',
        str(args.output) + ':/output',
        builder,
        'python3',
        '/source/scripts/release/base_evidence.py',
        '--directory',
        '/output',
        '--version',
        version,
    )
    # The canonical scan archive retains this subject; the raw handoff is temporary.
    (args.output / 'alloy-beyla.scan').unlink()


def _assemble_base(
    args: Namespace, inputs: dict, packages: Path, version: str, builder: str
) -> None:
    build = args.work / 'image'
    build.mkdir()
    shutil.copytree(PROJECT / 'mkosi/base', build, dirs_exist_ok=True)
    base_overlay = build / 'mkosi.extra'
    library = base_overlay / 'usr/lib/lanrith/lanrith'
    install_modules(library, BASE_MODULES)
    install_commands(library, BASE_COMMAND_MODULES)
    verify_runtime(base_overlay, module_files(BASE_MODULES, BASE_COMMAND_MODULES))
    platform = build / 'mkosi.extra/usr/share/lanrith'
    platform.mkdir(parents=True, exist_ok=True)
    (platform / 'platform-version').write_text(version + '\n')

    (platform / 'state-formats.json').write_bytes(canonical(state_formats.FORMATS))
    shutil.copytree(packages, build / 'mkosi.packages')
    pam = build / 'mkosi.extra/usr/lib/x86_64-linux-gnu/security/pam_rssh.so'
    pam.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(packages / 'pam_rssh.so', pam)
    notices = build / 'mkosi.extra/usr/share/doc/pam-rssh/THIRD-PARTY-NOTICES'
    notices.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(packages / 'pam-rssh.notices.txt', notices)
    package_list = json.loads((PROJECT / 'mkosi/packages.json').read_text())['packages']

    (build / 'mkosi.conf').write_text(
        image_module.base_configuration(
            inputs['DEBIAN_SNAPSHOT'],
            version,
            package_list,
            package_manager_tree='/opt/lanrith-apt-bootstrap/sandbox',
        )
    )
    run(
        'docker',
        'run',
        '--rm',
        '--privileged',
        '-v',
        str(args.work) + ':/work',
        '-w',
        '/work/image',
        builder,
        'mkosi',
        '--force',
        'build',
    )


def _check_initrd_inventory(generated: Path) -> None:
    root_inventory = json.loads((generated / 'lanrith-base.manifest').read_text())
    initrd_inventory = json.loads((generated / 'lanrith-initrd-base.manifest').read_text())
    # The root security assessment covers every initrd package, at the identical version.
    root_packages = {(p['name'], p['version']) for p in root_inventory['packages']}
    require(
        all((p['name'], p['version']) in root_packages for p in initrd_inventory['packages']),
        'Initrd packages are not completely covered by the root package assessment.',
    )


def _reviewed_selection() -> dict:
    selection = json.loads((PROJECT / 'build-inputs.json').read_text())
    recipes = {
        p.relative_to(PROJECT).as_posix(): file_record(p)['sha256']
        for p in sorted((PROJECT / 'builders').rglob('*'))
        if p.is_file() and '__pycache__' not in p.parts
    }
    require(
        selection['custom_package_inputs'] == recipes,
        'Builder recipes differ from the reviewed input lock.',
    )
    # Resolve these before allocating an expensive builder. Empty pins are deliberately ineligible.
    require(
        set(selection['component_releases']) == {'discovery-bridge', 'router-policy-agent'},
        'Fresh Lanrith component release pins are required; old release evidence cannot be reused.',
    )
    return selection


def _restore_builder(
    args: argparse.Namespace, stage: package_stage.StageWorkspace, version: str
) -> str:
    require(
        args.package_stage is not None and args.cache_input is None and args.cache_output is None,
        'Image qualification accepts only its immutable same-run package stage.',
    )
    os.environ.pop('LANRITH_BUILD_CACHE', None)
    builder = stage.restore(args.package_stage, version, os.environ['GITHUB_SHA'])
    build_cache.validate_images(args.output / 'builder.tar', {'mkosi': builder})
    run('docker', 'load', '--input', str(args.output / 'builder.tar'))
    run('docker', 'tag', builder, 'ghcr.io/lanrith/lanrith-builder:' + os.environ['GITHUB_SHA'])
    return builder


def _qualify_storage(args: argparse.Namespace, builder: str) -> None:
    run(
        'docker',
        'run',
        '--rm',
        '--network',
        'none',
        '--privileged',
        '-v',
        str(PROJECT) + ':/source:ro',
        '-v',
        str(args.work) + ':/work',
        '-v',
        str(args.output) + ':/output',
        builder,
        'python3',
        '/source/tests/native/factory/storage.py',
        '--work',
        '/work/storage-qualification',
        '--result',
        '/output/storage-qualification.json',
    )


def _qualification_outputs(directory: Path) -> None:
    """Publish separate current-security and production qualification decisions."""
    if os.environ.get('GITHUB_OUTPUT'):
        current = json.loads((directory / 'debian-feed.json').read_bytes())['mode'] == 'current'
        with Path(os.environ['GITHUB_OUTPUT']).open('a') as output:
            output.write('security-current=' + str(current).lower() + '\n')
    if json.loads((directory / 'security.json').read_text()).get(
        'production_qualified'
    ) is True and os.environ.get('GITHUB_OUTPUT'):
        with Path(os.environ['GITHUB_OUTPUT']).open('a') as output:
            output.write('production-qualified=true\n')


def main() -> None:
    """Build the base filesystem from the selected package snapshot and build inputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cache-input', type=Path)
    parser.add_argument('--cache-output', type=Path)
    parser.add_argument('--phase', choices=('all', 'packages', 'image'), default='all')
    parser.add_argument('--package-stage', type=Path)
    parser.add_argument('--pr-advisory-snapshot', action='store_true')
    args = parser.parse_args()
    require(
        not args.pr_advisory_snapshot or debian_feed.allow_pr_snapshot(os.environ),
        'Advisory snapshot fallback is restricted to unsigned pull-request qualification.',
    )
    args.work = args.work.resolve()
    args.output = args.output.resolve()
    require(not args.work.exists() and not args.output.exists(), 'Build directories must be new.')
    selection = _reviewed_selection()
    args.work.mkdir(mode=0o700)
    args.output.mkdir(mode=0o755)
    inputs = locks(PROJECT / 'builders/build-inputs.lock')
    version = (PROJECT / 'VERSION').read_text().strip()
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version), 'Invalid platform release version.')
    stage = package_stage.StageWorkspace(PROJECT, args.work, args.output)

    if args.phase == 'image':
        builder = _restore_builder(args, stage, version)
    else:
        require(
            args.package_stage is None and (args.cache_output is None or args.phase == 'packages'),
            'Cache production must be isolated from privileged image qualification.',
        )
        with build_resources.recording(
            args.work / 'packages/security-diagnostics/build-resources.json'
        ):
            builder = compile_packages(args, selection, inputs)
            if args.phase == 'packages':
                cache_seal = (
                    build_cache.export(args.cache_output, os.environ) if args.cache_output else None
                )
                stage.write(builder, version, os.environ['GITHUB_SHA'])
                if args.cache_output:
                    build_cache.offer(args.cache_output, cache_seal, os.environ)
                return
    packages = args.work / 'packages'
    _qualify_storage(args, builder)
    _assemble_base(args, inputs, packages, version, builder)
    _build_initrd(args, builder, inputs)
    generated = args.work / 'output'
    _check_initrd_inventory(generated)
    _collect_security_evidence(args, builder, generated, packages, version)

    _release_manifest(args, version)
    _qualify_logs_and_directory(args, packages, builder)
    _qualify_services(args, builder)
    _qualify_boot(args, builder)
    run(
        sys.executable,
        str(PROJECT / 'scripts/qualify/qualify_base.py'),
        '--directory',
        str(args.output),
    )
    _qualification_outputs(args.output)


if __name__ == '__main__':
    main()
