"""Build admitted platform inputs on an owner's local container controller."""

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import NamedTuple

from lanrith.build import build_inputs, credential_image, owner_inputs
from lanrith.build.executables import build_tool
from lanrith.build.media import distribution
from lanrith.build.qualification import admission
from lanrith.build.release import archive, trust
from lanrith.build.release.signing import SIGNING_TMPFS
from lanrith.compiler import render as config
from lanrith.contracts.release import release


@contextmanager
def signing_space(engine: str, name: str) -> Iterator[Path]:
    """Hold signing material in tmpfs until the owned container has been removed."""
    controller = build_tool(engine)
    private = Path(tempfile.mkdtemp(prefix=name + '.', dir=SIGNING_TMPFS))
    private.chmod(0o700)
    body_error = None
    try:
        yield private
    except BaseException as error:
        body_error = error
        raise
    finally:
        try:
            # Stop only this transaction's container before removing its keys.
            # Podman reports a missing container with 125; Docker commonly uses
            # 1. The diagnostic must still prove absence, because 125 also
            # represents engine failures.
            observed = subprocess.run(
                [
                    controller,
                    'inspect',
                    '--format',
                    '{{index .Config.Labels "io.lanrith.local.owner"}}',
                    name,
                ],
                check=False,
                capture_output=True,
                timeout=30,
            )
            if observed.returncode == 0:
                release.require(
                    observed.stdout.decode().strip() == name,
                    'Local build container ownership changed.',
                )
                subprocess.run(
                    [controller, 'rm', '--force', name], check=True, capture_output=True, timeout=60
                )
            else:
                diagnostic = observed.stderr.decode(errors='replace').lower()
                release.require(
                    observed.returncode in (1, 125)
                    and any(text in diagnostic for text in ('no such object', 'no such container')),
                    'Container cleanup is unconfirmed; owned private tmpfs retained at '
                    + str(private),
                )
            shutil.rmtree(private)
        except BaseException as cleanup_error:
            if body_error is None:
                raise
            body_error.add_note(
                'Signing cleanup also failed; private material may require managed recovery: '
                + str(cleanup_error)
            )


def consumer() -> ModuleType:
    """Load the consumer build script from this checkout."""
    path = Path(__file__).resolve().parents[2] / 'scripts/build/consumer.py'
    spec = importlib.util.spec_from_file_location('lanrith_consumer', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def inputs(
    owner: Path,
    platform: Path,
    sequence: int,
    serial_hash: Path | None = None,
    boot_options: dict | None = None,
) -> dict:
    """Bind the request to exact owner bytes, not a mutable working directory."""
    release.require(
        owner.is_dir() and owner.resolve() == owner.absolute() and not owner.is_symlink(),
        'Owner directory must be canonical.',
    )
    selection = trust.lock(owner / 'platform.lock')
    value = config.load(owner / 'config.yaml')
    owner_options, owner_records = owner_inputs.load(owner, value)
    release.require(
        type(sequence) is int
        and value.get('release', {}).get('sequence_floor', 0)
        < sequence
        <= release.MAX_DEPLOYMENT_SEQUENCE,
        'Deployment sequence must exceed the configured floor.',
    )
    release.require(
        value['hardware'].get('machine_id'),
        'Initialize the permanent owner machine identity first.',
    )
    pins = consumer().integration_pins(owner, value)
    credential_digest = credential_image.digest(credential_image.resolve(value, pins))
    names = {'config.yaml', 'platform.lock', 'trust/boot.crt'}
    names.update(owner_records)
    release.public_key(owner / 'trust/boot.crt')
    if (owner / 'extensions.lock').exists():
        names.add('extensions.lock')
    for identity, (directory, _) in pins.items():
        names.add(f'extensions/{identity}/extension.json')
        names.update(
            path.relative_to(owner).as_posix()
            for path in (directory / 'root').rglob('*')
            if path.is_file()
        )
    records = {}
    for name in sorted(names):
        path = owner / name
        release.require(
            not any(parent.is_symlink() for parent in path.parents if parent != owner.parent),
            'Owner input has a linked parent.',
        )
        records[name] = {**release.file_record(path), 'mode': stat.S_IMODE(path.stat().st_mode)}
    integration_digests = {name: pin[1] for name, pin in pins.items()}
    release.require(
        all(
            all(records[name][key] == expected for key, expected in record.items())
            for name, record in owner_records.items()
        ),
        'Owner build inputs changed during admission.',
    )
    serial_digest = release.file_record(serial_hash)['sha256'] if serial_hash else None
    result = {
        'schema': 1,
        'purpose': 'local-owner-build',
        'deployment_sequence': sequence,
        'configuration_sha256': hashlib.sha256(release.canonical(value)).hexdigest(),
        'effective_configuration_sha256': config.effective_digest(
            value, integration_digests, serial_digest
        ),
        'integration_digests': integration_digests,
        'files': records,
        'platform_files': selection['files'],
        'platform_manifest_sha256': selection['manifest_sha256'],
        'compiler_source_commit': selection['source_commit'],
        'builder': selection['builder'] + '@sha256:' + selection['builder_digest'],
        'serial_provisioning_sha256': serial_digest,
        'credential_digest': credential_digest,
        'assessment_sha256': release.file_record(platform / 'security-assessment.json')['sha256']
        if (platform / 'security-assessment.json').exists()
        else None,
    }

    boot_record = build_inputs.record(
        boot_options or {},
        certificate=owner / 'trust/boot.crt',
        image_id=value.get('release', {}).get('image_id', 'lanrith'),
        sequence=sequence,
        tpm_required=value['hardware']['boot'].get('tpm', 'required') == 'required',
    )
    if boot_options is not None or build_inputs.digest_fields(boot_record):
        result['boot_inputs'] = boot_record
    result['effective_configuration_sha256'] = config.effective_digest(
        value,
        integration_digests,
        serial_digest,
        binding=config.BuildIdentityInputs(
            boot_inputs=build_inputs.digest_fields(boot_record),
            credential_digest=credential_digest,
            **owner_options,
        ),
    )
    if owner_records:
        result['owner_inputs'] = owner_records
    return result


class BuildSources(NamedTuple):
    """Owner configuration and verified platform bundle used for a local build."""

    owner: Path
    platform: Path


def admit(
    sources: BuildSources,
    sequence: int,
    engine: str,
    serial_hash: Path | None = None,
    boot_options: dict | None = None,
) -> dict:
    """Verify the platform and builder before recording the local build request."""
    selection = trust.lock(sources.owner / 'platform.lock')
    trust.verify(sources.platform, selection)
    reference = trust.verify_builder(selection, sources.platform / 'builder.intoto.jsonl')
    admission.assess(sources.platform, selection)
    subprocess.run(
        [build_tool(engine), 'pull', reference], check=True, stdin=subprocess.DEVNULL, timeout=600
    )
    release.require(
        not config.load(sources.owner / 'config.yaml')['administration']['serial']['enabled']
        or serial_hash is not None,
        'Serial administration needs its provisioning hash during preflight.',
    )
    return inputs(
        sources.owner,
        sources.platform,
        sequence,
        serial_hash,
        **({'boot_options': boot_options} if boot_options is not None else {}),
    )


def private_copy(source: Path, destination: Path, maximum: int) -> None:
    """Read a caller-owned private regular file without following a link."""
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        release.require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and info.st_nlink == 1
            and not info.st_mode & 0o077
            and 0 < info.st_size <= maximum,
            'Signing input must be a private caller-owned regular file.',
        )
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        release.require(
            len(data) == info.st_size
            and (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns),
            'Signing input changed while being read.',
        )
    with destination.open('xb') as output:
        destination.chmod(0o600)
        output.write(data)


def restrict_release(directory: Path) -> None:
    """Keep private media private when individual verified artifacts are moved."""
    directory.chmod(0o700)
    for path in directory.iterdir():
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            release.require(
                stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                'Verified release contains an unexpected file.',
            )
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)


def _stage_service_credentials(private: Path, snapshot: Path, actual: dict) -> None:
    selected = config.load(snapshot / 'config.yaml')
    secrets = credential_image.resolve(selected, consumer().integration_pins(snapshot, selected))
    release.require(
        credential_image.digest(secrets) == actual.get('credential_digest'),
        'Build credentials changed after preflight.',
    )
    if secrets:
        bundle = private / 'credentials.json'
        with bundle.open('xb') as stream:
            bundle.chmod(0o600)
            stream.write(credential_image.encode(secrets))
    del secrets


def _stage_signing_key(private: Path, snapshot: Path, key: Path, certificate: str | Path) -> None:
    private_copy(key, private / 'boot.key', 65536)
    # The public certificate is separately bound to the reviewed owner trust.
    data = release.read(certificate, 65536)
    release.require(
        data.strip() == release.read(snapshot / 'trust/boot.crt', 65536).strip(),
        'Boot certificate differs from reviewed owner trust.',
    )
    (private / 'boot.crt').write_bytes(data)
    (private / 'boot.crt').chmod(0o600)
    public = subprocess.run(
        ['/usr/bin/openssl', 'pkey', '-in', str(private / 'boot.key'), '-pubout'],
        check=True,
        capture_output=True,
        timeout=15,
    ).stdout
    release.require(
        public.strip() == release.public_key(private / 'boot.crt').strip(),
        'Boot key does not match reviewed owner trust.',
    )


class AssemblyPaths(NamedTuple):
    """Reviewed request and destinations for the local assembly."""

    request: str | Path
    work: Path
    output: Path


class SigningInputs(NamedTuple):
    """Private boot signing inputs and optional serial provisioning hash."""

    key: Path
    certificate: str | Path
    serial_hash: Path | None = None
    release_passphrase: str | None = None


def assemble(
    sources: BuildSources,
    paths: AssemblyPaths,
    *,
    signing: SigningInputs,
    engine: str = 'podman',
    boot_options: dict | None = None,
) -> dict:
    """Assemble the admitted local build request and collect its signed output artifacts."""
    expected = json.loads(
        release.read(paths.request, 1024 * 1024), object_pairs_hook=release.unique
    )
    release.require(
        not paths.work.exists()
        and not paths.work.is_symlink()
        and not paths.output.exists()
        and not paths.output.is_symlink(),
        'Local workspace and output must be new.',
    )
    release.require(
        paths.work != paths.output
        and paths.work not in paths.output.parents
        and paths.output not in paths.work.parents,
        'Local workspace and output must be separate.',
    )
    release.require(
        all(
            path.parent.is_dir() and path.parent.resolve() == path.parent.absolute()
            for path in (paths.work, paths.output)
        ),
        'Build destinations need existing canonical parent directories.',
    )
    # Every network operation precedes the first private-file read.
    extra = {'boot_options': boot_options} if boot_options is not None else {}
    actual = admit(
        sources,
        sequence=expected['deployment_sequence'],
        engine=engine,
        serial_hash=signing.serial_hash,
        **extra,
    )
    release.require(
        actual == expected, 'Local build inputs differ from the reviewed preflight request.'
    )
    release.require(SIGNING_TMPFS.is_mount(), 'Signing requires a private tmpfs.')
    paths.work.mkdir(mode=0o700, parents=True)
    snapshot, tools = paths.work / 'owner', paths.work / 'tools'
    owner_inputs.snapshot(sources.owner, snapshot, actual['files'])
    tools.mkdir(mode=0o700)
    tools_archive = paths.work / 'platform-tools.tar.gz'
    shutil.copyfile(sources.platform / 'tools.tar.gz', tools_archive)
    release.require(
        release.file_record(tools_archive)['sha256'] == actual['platform_files']['tools.tar.gz'],
        'Compiler archive changed after admission.',
    )
    archive.extract(
        tools_archive,
        tools,
        limits=archive.ArchiveLimits(
            entries=10000, maximum_size=64 * 1024 * 1024, maximum_file=4 * 1024 * 1024
        ),
        nested=True,
    )
    release.require(
        inputs(
            snapshot, sources.platform, actual['deployment_sequence'], signing.serial_hash, **extra
        )
        == actual,
        'Owner snapshot differs from preflight.',
    )
    name = 'lanrith-local-' + uuid.uuid4().hex
    controller = build_tool(engine)
    with signing_space(controller, name) as private:
        if signing.release_passphrase is not None:
            path = private / 'release.passphrase'
            path.write_text(signing.release_passphrase)
            path.chmod(0o600)
        _stage_service_credentials(private, snapshot, actual)
        _stage_signing_key(private, snapshot, signing.key, signing.certificate)
        if boot_options is not None:
            build_inputs.stage(
                boot_options,
                actual['boot_inputs'],
                private=private,
                work=paths.work,
                private_copy=private_copy,
            )
        if config.load(snapshot / 'config.yaml')['administration']['serial']['enabled']:
            release.require(
                signing.serial_hash is not None,
                'Serial administration needs its private provisioning hash.',
            )
            private_copy(signing.serial_hash, private / 'serial.hash', 512)
            release.require(
                release.file_record(private / 'serial.hash')['sha256']
                == actual['serial_provisioning_sha256'],
                'Serial provisioning changed after preflight.',
            )
        (private / 'admitted.json').write_bytes(
            release.canonical(
                {
                    'platform_lock_sha256': actual['files']['platform.lock']['sha256'],
                    'configuration_sha256': actual['configuration_sha256'],
                    'files': actual['platform_files'],
                    'effective_configuration_sha256': actual['effective_configuration_sha256'],
                    'serial_provisioning_sha256': actual['serial_provisioning_sha256'],
                    'credential_digest': actual.get('credential_digest'),
                    'integration_digests': actual['integration_digests'],
                    'assessment_sha256': actual['assessment_sha256'],
                    **(
                        {'owner_inputs': actual['owner_inputs']} if 'owner_inputs' in actual else {}
                    ),
                    **({'boot_inputs': actual['boot_inputs']} if 'boot_inputs' in actual else {}),
                }
            )
        )
        (private / 'admitted.json').chmod(0o600)
        # Normalize ownership inside this isolated mount only. Rootless Podman's
        # namespace root is the caller; rootful Docker needs the host numeric IDs.
        uid, gid = (0, 0) if engine == 'podman' else (os.getuid(), os.getgid())
        script = (
            'import os,subprocess,sys\n'
            'try:\n'
            ' r=subprocess.run(["python3","scripts/build/assemble_offline.py",*sys.argv[3:]])\n'
            'finally:\n'
            ' for root,dirs,files in os.walk("/work"):\n'
            '  for item in [root,*[os.path.join(root,n) for n in dirs+files]]:\n'
            '   os.chown(item,int(sys.argv[1]),int(sys.argv[2]),follow_symlinks=False)\n'
            'sys.exit(r.returncode)\n'
        )
        subprocess.run(
            [
                controller,
                'run',
                '--rm',
                '--pull=never',
                '--name',
                name,
                '--label',
                'io.lanrith.local.owner=' + name,
                '--network',
                'none',
                '--privileged',
                '-v',
                str(private) + ':' + str(private) + ':ro',
                '-v',
                str(paths.work) + ':/work',
                '-v',
                str(sources.platform) + ':/platform:ro',
                '-w',
                '/work/tools',
                actual['builder'],
                'python3',
                '-c',
                script,
                str(uid),
                str(gid),
                '--owner',
                '/work/owner',
                '--platform',
                '/platform',
                '--private',
                str(private),
                '--workspace',
                '/work/image',
                '--output',
                '/work/update',
                '--sequence',
                str(actual['deployment_sequence']),
                *(
                    ['--fallback-release', '/work/fallback']
                    if boot_options and 'fallback_release' in boot_options
                    else []
                ),
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            timeout=7200,
        )
        image_id = (
            config.load(snapshot / 'config.yaml').get('release', {}).get('image_id', 'lanrith')
        )
        manifests = {}
        for purpose in ('update', 'factory'):
            manifests[purpose] = release.verify(
                paths.work / purpose,
                private / 'boot.crt',
                policy=release.ReleasePolicy(purpose=purpose, image_id=image_id),
            )
            if actual['credential_digest'] is not None:
                restrict_release(paths.work / purpose)
        distribution.export_verified(
            paths.work / 'products',
            paths.output,
            private / 'boot.crt',
            manifests['factory'],
            protected=signing.release_passphrase is not None,
        )
    return actual
