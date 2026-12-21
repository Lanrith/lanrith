#!/usr/bin/env python3
"""Admit and assemble owner releases in the trusted reusable workflow."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build import build_inputs, credential_image, owner_inputs
from lanrith.build.media import distribution
from lanrith.build.owner_inputs import integration_pins
from lanrith.build.qualification import admission
from lanrith.build.release import trust
from lanrith.build.release.signing import SIGNING_TMPFS
from lanrith.compiler import render as config
from lanrith.contracts.release import archive as handoff
from lanrith.contracts.release import release

if TYPE_CHECKING:
    from collections.abc import Sequence
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


def run(*argv: str | bytes | Path, **kwargs: Unpack[RunOptions]) -> subprocess.CompletedProcess:
    """Run a consumer image build command with standard input closed."""
    return subprocess.run(argv, check=True, stdin=subprocess.DEVNULL, **kwargs)


def fetch(selection: dict, directory: Path) -> str:
    """Fetch the selected base bundle and verify its build admission evidence."""
    directory.mkdir(mode=0o700)
    names = sorted(set(selection['files']) | {'release.json', 'builder.intoto.jsonl'})
    argv = [
        'gh',
        'release',
        'download',
        selection['version'],
        '--repo',
        trust.REPOSITORY,
        '--dir',
        str(directory),
    ]
    for name in names:
        argv += ['--pattern', name]
        if not name.endswith('.intoto.jsonl'):
            argv += ['--pattern', name + '.intoto.jsonl']
    run(*argv)
    # A retained image needs a fresh assessment even when its package inputs did not change.
    pages = json.loads(
        run(
            'gh',
            'api',
            '--paginate',
            '--slurp',
            'repos/' + trust.REPOSITORY + '/releases?per_page=100',
            capture_output=True,
            text=True,
        ).stdout
    )
    release.require(
        isinstance(pages, list) and all(isinstance(page, list) for page in pages),
        'Published release enumeration is malformed.',
    )
    response = [item for page in pages for item in page]
    suffix = '-' + selection['files']['inventory.json'][:12]
    assessments = [
        item
        for item in response
        if not item['draft']
        and re.fullmatch(r'assessment-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}', item['tag_name'])
        and item['tag_name'].endswith(suffix)
    ]
    if assessments:
        latest = max(assessments, key=lambda item: item['tag_name'])
        run(
            'gh',
            'release',
            'download',
            latest['tag_name'],
            '--repo',
            trust.REPOSITORY,
            '--dir',
            str(directory),
            '--pattern',
            'security-assessment.json',
            '--pattern',
            'security-assessment.json.intoto.jsonl',
        )
    reference = trust.verify(directory, selection)
    trust.verify_builder(selection, directory / 'builder.intoto.jsonl')
    admission.assess(directory, selection)
    return reference


MAX_ENV_SECRETS = 100


def signing_profile() -> str:
    """Read and validate the signing profile selected for the consumer build."""
    profile = os.environ.get('LANRITH_SIGNING_PROFILE', 'protected')
    release.require(
        profile in ('protected', 'solo', 'repository'), 'Unknown private signing profile.'
    )
    return profile


def protections(repository: str) -> dict:
    """Check the repository environment protections required by the signing workflow."""
    require = release.require
    profile = signing_profile()
    require(
        re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository), 'Invalid owner repository.'
    )
    require(
        os.environ.get('GITHUB_REF') == 'refs/heads/main'
        and os.environ.get('GITHUB_EVENT_NAME') in ('push', 'workflow_dispatch'),
        'Private signing requires a main-branch push or manual run.',
    )

    def api(suffix: str) -> dict | list:
        return json.loads(
            run('gh', 'api', 'repos/' + repository + suffix, capture_output=True, text=True).stdout
        )

    description = api('')
    require(
        isinstance(description.get('private'), bool),
        'Owner repository visibility could not be established.',
    )
    require(
        description['default_branch'] == 'main', 'The template requires main as its release branch.'
    )
    if profile == 'repository':
        # Repository secrets are available to repository writers, including on
        # Free. This mode does not claim environment or branch enforcement.
        return {
            'repository': repository,
            'private': description['private'],
            'signing_profile': profile,
            'protected_signing': False,
            'credential_scope': 'repository',
            'writer_trust': 'all-repository-writers',
        }
    rules = api('/rules/branches/main?per_page=100')
    require(
        isinstance(rules, list)
        and any(
            rule['type'] == 'pull_request'
            and rule.get('parameters', {}).get('required_approving_review_count', 0)
            >= int(profile == 'protected')
            and rule.get('parameters', {}).get('dismiss_stale_reviews_on_push') is True
            for rule in rules
        )
        and any(
            rule['type'] == 'required_status_checks'
            and any(
                check.get('context') == 'Configuration checks'
                for check in rule.get('parameters', {}).get('required_status_checks', [])
            )
            for rule in rules
        ),
        'Main requires an active ruleset with review, stale-review dismissal and required checks.',
    )
    for name in ('lanrith-signing', 'lanrith-evidence'):
        environment = api('/environments/' + name)
        policy = environment.get('deployment_branch_policy') or {}
        if profile == 'solo':
            branches = api('/environments/' + name + '/deployment-branch-policies')
            require(
                policy.get('custom_branch_policies') is True
                and branches.get('total_count') == 1
                and [(item['type'], item['name']) for item in branches['branch_policies']]
                == [('branch', 'main')],
                'Solo signing environments must select the main branch only.',
            )
            continue
        require(
            policy.get('protected_branches') is True and not policy.get('custom_branch_policies'),
            'Signing environments must allow only protected branches.',
        )
    return {
        'repository': repository,
        'private': description['private'],
        'signing_profile': profile,
        'protected_signing': True,
        'credential_scope': 'environment',
    }


def service_environment(selected: dict) -> list[str]:
    """Select and order named environment secrets from the active inventory."""
    names = sorted({source['env'] for source in selected.values() if 'env' in source})
    if names:
        release.require(
            all('env' in source for source in selected.values()),
            'Hosted service credentials must use one source mode.',
        )
        release.require(
            len(names) <= MAX_ENV_SECRETS, 'Too many GitHub environment secret bindings.'
        )
    return names


def preflight(owner: Path, bundle: Path) -> dict:
    """Bind the owner inputs and admitted base bundle to an assembly request."""
    profile = signing_profile()
    value, selection, pins, owner_records, selected = owner_inputs.admit_owner(owner)
    fetch(selection, bundle)
    result = {
        'schema': 1,
        'configuration_sha256': hashlib.sha256(release.canonical(value)).hexdigest(),
        'integration_digests': {name: pin[1] for name, pin in pins.items()},
        'platform_lock_sha256': release.file_record(owner / 'platform.lock')['sha256'],
        'boot_certificate_sha256': release.file_record(owner / 'trust/boot.crt')['sha256'],
        'evidence_certificate_sha256': release.file_record(owner / 'trust/evidence.crt')['sha256'],
        'source_commit': os.environ['GITHUB_SHA'],
        'repository': os.environ['GITHUB_REPOSITORY'],
        'workflow_commit': os.environ['LANRITH_WORKFLOW_COMMIT'],
        'signing_profile': profile,
    }
    if (owner / 'trust/pcr.crt').exists():
        release.public_key(owner / 'trust/pcr.crt')
        result['pcr_certificate_sha256'] = release.file_record(owner / 'trust/pcr.crt')['sha256']
    if names := service_environment(selected):
        result['service_environment'] = names
    if owner_records:
        result['owner_inputs'] = owner_records
    return result


def run_assembly(command: Sequence[str | Path], assembly_root: Path) -> None:
    """Run image assembly and restore ownership of its output directory on exit."""
    try:
        run(*command)
    finally:
        # A failed container can leave root-owned trees too. Restore ownership
        # before TemporaryDirectory cleanup, without following payload symlinks.
        run(
            'sudo',
            'chown',
            '--recursive',
            '--no-dereference',
            str(os.getuid()) + ':' + str(os.getgid()),
            '--',
            str(assembly_root),
        )


def _admission_receipt(owner: Path, bundle: Path, request: str | Path) -> dict:
    expected = json.loads(release.read(request, 65536), object_pairs_hook=release.unique)
    receipt = json.loads(
        release.read(bundle / 'signing-admission.json', 65536), object_pairs_hook=release.unique
    )
    actual = receipt['request']
    assessment = bundle / 'security-assessment.json'
    release.require(
        receipt['assessment_sha256']
        == (release.file_record(assessment)['sha256'] if assessment.exists() else None),
        'Security assessment changed after isolated admission.',
    )
    age = dt.datetime.now(dt.UTC) - dt.datetime.fromisoformat(receipt['admitted_at'])
    release.require(
        actual == expected and dt.timedelta(0) <= age <= dt.timedelta(minutes=30),
        'Signing request differs from its fresh isolated admission.',
    )
    release.require(
        actual['signing_profile'] == signing_profile(), 'Signing profile changed after admission.'
    )
    release.require(
        release.file_record(owner / 'platform.lock')['sha256'] == actual['platform_lock_sha256']
        and hashlib.sha256(release.canonical(config.load(owner / 'config.yaml'))).hexdigest()
        == actual['configuration_sha256'],
        'Signing inputs changed after admission.',
    )
    return receipt


def _stage_signing_material(private: Path, owner: Path, actual: dict) -> dict:
    for name, variable in (
        ('boot.key', 'LANRITH_BOOT_KEY'),
        ('boot.crt', 'LANRITH_BOOT_CERTIFICATE'),
    ):
        data = os.environ.pop(variable, '')
        release.require(bool(data), 'Private signing material is incomplete.')
        path = private / name
        path.write_text(data)
        path.chmod(0o600)
    release.require(
        (private / 'boot.crt').read_bytes().strip()
        == release.read(owner / 'trust/boot.crt', 65536).strip(),
        'Boot certificate differs from reviewed owner trust.',
    )
    boot_options = {}
    pcr_key = os.environ.pop('LANRITH_PCR_KEY', '')
    pcr_certificate = os.environ.pop('LANRITH_PCR_CERTIFICATE', '')
    release.require(bool(pcr_key) == bool(pcr_certificate), 'PCR signing material is incomplete.')
    if pcr_key:
        release.require(
            release.file_record(owner / 'trust/pcr.crt')['sha256']
            == actual.get('pcr_certificate_sha256')
            and pcr_certificate.strip().encode()
            == release.read(owner / 'trust/pcr.crt', 65536).strip(),
            'PCR certificate differs from admitted owner trust.',
        )
        for name, data in (('pcr.key', pcr_key), ('pcr.crt', pcr_certificate)):
            (private / name).write_text(data)
            (private / name).chmod(0o600)
        boot_options.update(pcr_key=private / 'pcr.key', pcr_certificate=private / 'pcr.crt')
    recovery_hash = os.environ.pop('LANRITH_RECOVERY_PASSPHRASE_HASH', '')
    if recovery_hash:
        (private / 'recovery.hash').write_text(recovery_hash.strip() + '\n')
        (private / 'recovery.hash').chmod(0o600)
        boot_options['recovery_hash'] = private / 'recovery.hash'
    return boot_options


def stage_credentials(value: dict, owner: Path, private: Path, names: list[str]) -> str:
    """Check the admitted slot order again before resolving private values."""
    pins = integration_pins(owner, value)
    active = credential_image.inventory(value, pins)
    selected = credential_image.selected_sources(value, active)
    release.require(
        names == service_environment(selected),
        'Service secret selection changed after admission.',
    )

    supplied = os.environ.pop('LANRITH_SERVICE_CREDENTIALS', '')
    if names:
        release.require(not supplied, 'Remove the legacy bundle before using named secrets.')
        for index, name in enumerate(names):
            os.environ[name] = os.environ.pop(f'OWNER_SERVICE_{index}', '')
        try:
            credentials = credential_image.resolve(value, pins, environment_only=True)
        finally:
            for name in names:
                os.environ.pop(name, None)
    elif supplied:
        source = private / 'supplied.json'
        source.write_text(supplied)
        source.chmod(0o600)
        credentials = credential_image.load(source, value, pins)
        source.unlink()
    else:
        # Hosted owner configuration is declarative. Never follow its file
        # references into runner files, including signing material in tmpfs.
        credentials = credential_image.validate(value, pins, {})

    credential_digest = credential_image.digest(credentials)
    if credentials:
        with (private / 'credentials.json').open('xb') as stream:
            (private / 'credentials.json').chmod(0o600)
            stream.write(credential_image.encode(credentials))
    del credentials
    return credential_digest


def _serial_digest(value: dict, private: Path) -> str | None:
    serial_digest = None
    if value['administration']['serial']['enabled']:
        data = os.environ.pop('LANRITH_SERIAL_PASSPHRASE_HASH', '')
        release.require(
            bool(data), 'Serial administration requires its protected provisioning hash.'
        )
        (private / 'serial.hash').write_text(data.strip() + '\n')
        (private / 'serial.hash').chmod(0o600)
        serial_digest = release.file_record(private / 'serial.hash')['sha256']
    return serial_digest


def stage_release_password(private: Path, receipt: dict) -> str | None:
    """Require encryption for public owner products before materializing signing keys."""
    password = os.environ.pop('LANRITH_RELEASE_PASSPHRASE', '') or None
    release.require(
        receipt.get('private_repository') is True or password is not None,
        'A public owner release requires LANRITH_RELEASE_PASSPHRASE.',
    )
    if password is not None:
        password = distribution.passphrase(password)
        protected = private / 'release.passphrase'
        protected.write_text(password)
        protected.chmod(0o600)
    return password


def assemble(owner: Path, bundle: Path, request: str | Path, output: Path) -> None:
    """Assemble the requested consumer images and collect their release artifacts."""
    receipt = _admission_receipt(owner, bundle, request)
    actual = receipt['request']

    owner_options, owner_records = owner_inputs.load(owner, config.load(owner / 'config.yaml'))
    release.require(
        owner_records == actual.get('owner_inputs', {}),
        'Owner build inputs changed after admission.',
    )
    selection = trust.lock(owner / 'platform.lock')
    reference = selection['builder'] + '@sha256:' + selection['builder_digest']
    for name, expected_digest in selection['files'].items():
        release.require(
            release.file_record(bundle / name)['sha256'] == expected_digest,
            'Admitted platform bytes changed before signing.',
        )
    release.require(SIGNING_TMPFS.is_mount(), 'Signing inputs require private tmpfs.')
    with (
        tempfile.TemporaryDirectory(prefix='lanrith-signing.', dir=SIGNING_TMPFS) as temporary,
        tempfile.TemporaryDirectory(
            prefix='lanrith-assembly.', dir=os.environ['RUNNER_TEMP']
        ) as assembly_directory,
    ):
        private = Path(temporary)
        assembly_root = Path(assembly_directory)
        assembly_root.chmod(0o700)
        private.chmod(0o700)
        password = stage_release_password(private, receipt)
        boot_options = _stage_signing_material(private, owner, actual)
        value = config.load(owner / 'config.yaml')
        credential_digest = stage_credentials(
            value, owner, private, actual.get('service_environment', [])
        )
        floor = value.get('release', {}).get('sequence_floor', 0)
        serial_digest = _serial_digest(value, private)
        sequence = floor + int(os.environ['GITHUB_RUN_NUMBER'])
        release.require(
            sequence <= release.MAX_DEPLOYMENT_SEQUENCE,
            'Deployment sequence exceeds its supported bound.',
        )
        release.require(sequence > 0, 'Invalid deployment sequence.')
        tools = assembly_root / 'tools'
        tools.mkdir()
        # Authenticated compiler archives have only ordinary source files and directories.
        handoff.extract(
            bundle / 'tools.tar.gz',
            tools,
            limits=handoff.ArchiveLimits(
                entries=10000, maximum_size=64 * 1024 * 1024, maximum_file=4 * 1024 * 1024
            ),
            nested=True,
        )
        workspace = assembly_root / 'work'
        payload = assembly_root / 'update'
        command = [
            'docker',
            'run',
            '--rm',
            '--pull=never',
            '--network',
            'none',
            '--privileged',
            '-v',
            str(private) + ':' + str(private) + ':ro',
            '-v',
            str(assembly_root) + ':' + str(assembly_root),
            '-v',
            str(owner) + ':/owner:ro',
            '-v',
            str(bundle) + ':/platform:ro',
            '-w',
            str(tools),
            reference,
            'python3',
            '-B',
            'scripts/build/assemble_offline.py',
            '--split-downloads',
            '--owner',
            '/owner',
            '--platform',
            '/platform',
            '--private',
            str(private),
            '--workspace',
            str(workspace),
            '--output',
            str(payload),
            '--sequence',
            str(sequence),
        ]
        # This receipt is made only by the trusted host after maintained verifier checks.
        # No download, package transaction or caller build hook runs with the keys present.

        boot_record = build_inputs.record(
            boot_options,
            certificate=private / 'boot.crt',
            image_id=value.get('release', {}).get('image_id', 'lanrith'),
            sequence=sequence,
            tpm_required=value['hardware']['boot'].get('tpm', 'required') == 'required',
        )
        effective_digest = config.effective_digest(
            value,
            actual['integration_digests'],
            serial_digest,
            binding=config.BuildIdentityInputs(
                boot_inputs=build_inputs.digest_fields(boot_record),
                credential_digest=credential_digest,
                **owner_options,
            ),
        )
        (private / 'admitted.json').write_bytes(
            release.canonical(
                {
                    'platform_lock_sha256': release.file_record(owner / 'platform.lock')['sha256'],
                    'workflow_commit': actual['workflow_commit'],
                    'configuration_sha256': actual['configuration_sha256'],
                    'files': selection['files'],
                    'effective_configuration_sha256': effective_digest,
                    'serial_provisioning_sha256': serial_digest,
                    'credential_digest': credential_digest,
                    'integration_digests': actual['integration_digests'],
                    'assessment_sha256': receipt['assessment_sha256'],
                    **({'owner_inputs': owner_records} if owner_records else {}),
                    'boot_inputs': boot_record,
                }
            )
        )
        (private / 'admitted.json').chmod(0o600)
        run_assembly(command, assembly_root)
        verified = release.verify(
            payload,
            private / 'boot.crt',
            policy=release.ReleasePolicy(
                purpose='update',
                image_id=value.get('release', {}).get('image_id', 'lanrith'),
                expected_version=selection['version'][1:],
                expected_configuration=effective_digest,
                minimum_sequence=sequence - 1,
            ),
        )
        release.require(
            verified['deployment_sequence'] == sequence, 'Signed update sequence differs.'
        )
        factory = assembly_root / 'factory'
        verified_factory = release.verify(
            factory,
            private / 'boot.crt',
            policy=release.ReleasePolicy(
                purpose='factory',
                image_id=verified['image_id'],
                expected_version=selection['version'][1:],
                expected_configuration=effective_digest,
                minimum_sequence=sequence - 1,
            ),
        )
        release.require(
            verified_factory['deployment_sequence'] == sequence
            and {
                item['role']: item
                for item in verified_factory['artifacts']
                if item['role'] in release.ROLES['update']
            }
            == {item['role']: item for item in verified['artifacts']},
            'Signed factory and update payloads differ.',
        )
        distribution.export_verified(
            assembly_root / 'products',
            output,
            private / 'boot.crt',
            verified_factory,
            protected=password is not None,
        )
        metadata = assembly_root / 'deployment.json'
        metadata.write_bytes(
            release.canonical(
                {
                    **actual,
                    'effective_configuration_sha256': effective_digest,
                    'serial_provisioning_sha256': serial_digest,
                    'credential_digest': credential_digest,
                    'boot_inputs': boot_record,
                    'deployment_sequence': sequence,
                    'release': verified,
                    'factory': verified_factory,
                    'factory_signature': base64.b64encode(
                        (factory / 'release.json.sig').read_bytes()
                    ).decode(),
                }
            )
        )
        distribution.protect(
            metadata, output / ('deployment.json.age' if password else 'deployment.json'), password
        )


def main() -> None:
    """Run the requested owner release workflow step."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        'command', choices=('check-setup', 'preflight', 'qualify-signing', 'assemble')
    )
    parser.add_argument('--owner', required=True, type=Path)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--request', type=Path)
    parser.add_argument('--request-sha256', help='Digest from the independent preflight job')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.command == 'check-setup':
        sys.stdout.write(json.dumps(protections(os.environ['GITHUB_REPOSITORY'])) + '\n')
    elif args.command in ('preflight', 'qualify-signing'):
        value = preflight(args.owner.resolve(), args.bundle.resolve())
        if args.command == 'preflight':
            args.request.write_bytes(release.canonical(value))
        else:
            if args.request_sha256 is None:
                release.require(
                    json.loads(release.read(args.request, 65536)) == value,
                    'Signing request changed after qualification.',
                )
            else:
                data = release.canonical(value)
                release.require(
                    hashlib.sha256(data).hexdigest() == args.request_sha256,
                    'Signing request differs from the preflight digest.',
                )
                with args.request.open('xb') as admitted:
                    admitted.write(data)
            access = protections(os.environ['GITHUB_REPOSITORY'])
            selection = trust.lock(args.owner / 'platform.lock')
            run('docker', 'pull', selection['builder'] + '@sha256:' + selection['builder_digest'])
            (args.bundle / 'signing-admission.json').write_bytes(
                release.canonical(
                    {
                        'request': value,
                        'private_repository': access['private'],
                        'admitted_at': dt.datetime.now(dt.UTC).isoformat(),
                        'assessment_sha256': release.file_record(
                            args.bundle / 'security-assessment.json'
                        )['sha256']
                        if (args.bundle / 'security-assessment.json').exists()
                        else None,
                    }
                )
            )
            (args.bundle / 'signing-admission.json').chmod(0o600)
            if 'GITHUB_OUTPUT' in os.environ:
                with Path(os.environ['GITHUB_OUTPUT']).open('a') as output:
                    output.writelines(
                        f'service_{index}={name}\n'
                        for index, name in enumerate(value.get('service_environment', []))
                    )
        sys.stdout.write('Configuration and platform admission passed.\n')
    else:
        assemble(
            args.owner.resolve(),
            args.bundle.resolve(),
            args.request.resolve(),
            args.output.resolve(),
        )


if __name__ == '__main__':
    try:
        main()
    except (
        release.ReleaseError,
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        sys.stderr.write(
            str(str(error) if isinstance(error, release.ReleaseError) else 'Consumer build failed.')
            + '\n'
        )
        sys.exit(1)
