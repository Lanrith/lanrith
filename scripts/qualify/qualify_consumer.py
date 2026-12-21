#!/usr/bin/env python3
"""Assemble the isolated consumer canary with disposable keys and publish only a report."""

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import BinaryIO

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[2]))
from lanrith.build import credential_image
from lanrith.build.executables import build_tool
from lanrith.build.media import downloads, media
from lanrith.build.release import trust
from lanrith.build.release.signing import SIGNING_TMPFS
from lanrith.compiler import loader
from lanrith.compiler import render as config
from lanrith.contracts.release import release
from lanrith.contracts.release.partitions import GUIDS

MAX_ASSEMBLY_ENTRIES = 200_000


def require_assembly_space(owner: Path, bundle: Path, work: Path) -> dict:
    """Budget authenticated expanded inputs and verified outputs after the pull."""
    expanded = 0
    entries = 0
    for name in ('lanrith-base.tar.gz', 'lanrith-initrd-base.tar.gz'):
        with tarfile.open(bundle / name, 'r|gz') as archive:
            for member in archive:
                entries += 1
                release.require(
                    member.size >= 0 and entries <= MAX_ASSEMBLY_ENTRIES,
                    'Canary filesystem inventory exceeds its bound.',
                )
                expanded += member.size
                release.require(
                    expanded <= 16 * 1024**3,
                    'Canary expanded filesystems exceed their disk budget.',
                )
    storage = config.load(owner / 'config.yaml')['hardware']['storage']
    # mkosi staging trees, raw disk plus its two verified split-payload copies,
    # and 4 GiB for metadata, initrd scratch and the runner. Installed /var and
    # the spare slot are provisioned on hardware, not in the factory image.
    payload = (
        storage['root_mib'] + max(64, storage['root_mib'] // 16) + storage['esp_mib']
    ) * 1024**2
    required = 3 * expanded + 3 * payload + 4 * 1024**3
    available = shutil.disk_usage(work).free
    sys.stdout.write(
        f'Consumer assembly disk: {available / 1024**3:.2f} '
        f'GiB free; {required / 1024**3:.2f} GiB required.\n'
    )
    sys.stdout.flush()
    release.require(
        available >= required,
        'Insufficient disk for authenticated consumer inputs and output bounds.',
    )
    return {
        'expanded_input_bytes': expanded,
        'payload_bound_bytes': payload,
        'required_bytes': required,
        'available_bytes': available,
    }


def disposable_serial_hash() -> str:
    """Generate a disposable serial password hash for the consumer qualification image."""
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        secrets.token_bytes(32), salt=salt, n=32768, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024
    )
    return 'scrypt:32768:8:1:' + salt.hex() + ':' + derived.hex()


def disposable_authorities(owner: Path, keys: Path, *, tpm_required: bool) -> dict:
    """Create the signing authorities required by the disposable qualification configuration."""
    authorities = {'boot': 3072, 'evidence': 3072}
    if tpm_required:
        authorities['pcr'] = 2048
    for name, bits in authorities.items():
        key = keys / (name + '.key')
        subprocess.run(
            [
                '/usr/bin/openssl',
                'req',
                '-x509',
                '-newkey',
                'rsa:' + str(bits),
                '-nodes',
                '-sha256',
                '-days',
                '1',
                '-subj',
                '/CN=Lanrith disposable canary ' + name,
                '-keyout',
                str(key),
                '-out',
                str(owner / 'trust' / (name + '.crt')),
            ],
            check=True,
            capture_output=True,
        )
        key.chmod(0o600)
    return authorities


def canary_credential(owner: Path, keys: Path) -> dict:
    """Compile a disposable per-device SSH host key into the installed image."""
    path = keys / 'canary-host-key'
    subprocess.run(
        [
            build_tool('ssh-keygen'),
            '-q',
            '-t',
            'ed25519',
            '-N',
            '',
            '-C',
            'lanrith-canary',
            '-f',
            path,
        ],
        check=True,
        capture_output=True,
    )
    source = owner / 'config.yaml'
    profile = loader.load(source)
    name = 'qualification-ssh-key'
    profile['administration']['host_key_credential'] = name
    profile.setdefault('credentials', {})[name] = {'file': '/run/private-build/' + name}
    source.write_bytes(release.canonical(profile))
    return {name: path.read_bytes()}


def check_markers(blocks: Iterable[bytes], markers: tuple[bytes, ...]) -> None:
    """Look across block boundaries without recording any matched secret."""
    previous = b''
    overlap = max(map(len, markers)) - 1
    for block in blocks:
        window = previous + block
        release.require(
            not any(marker in window for marker in markers),
            'Canary credentials appeared in the public handoff.',
        )
        previous = window[-overlap:]


def initrd_blocks(stream: BinaryIO) -> Iterable[bytes]:
    """Read every four-byte-aligned zstd frame in the UKI's initrd section."""
    zstandard = importlib.import_module('zstandard')
    decoder = None
    for chunk in iter(lambda: stream.read(65536), b''):
        block = chunk
        while block:
            if decoder is None:
                block = block.lstrip(b'\0')
                if not block:
                    break
                decoder = zstandard.ZstdDecompressor().decompressobj()
            yield decoder.decompress(block)
            block = decoder.unused_data
            if decoder.eof:
                decoder = None
    release.require(decoder is None, 'Truncated canary initrd.')


def check_canary_boot(image: Path, work: Path, markers: tuple[bytes, ...]) -> None:
    """Inspect the flashable image's expanded boot root and embedded initrd."""
    table = json.loads(media.command('sfdisk', '--json', image))['partitiontable']
    sector = table['sectorsize']
    (esp,) = [p for p in table['partitions'] if p['name'] == 'esp']
    (root,) = [p for p in table['partitions'] if p['type'].lower() == GUIDS['root']]
    split = work / 'bootstrap.erofs'
    with image.open('rb') as source, split.open('xb') as target:
        source.seek(root['start'] * sector)
        remaining = root['size'] * sector
        while remaining:
            block = source.read(min(remaining, 1024**2))
            release.require(block, 'Truncated canary root partition.')
            target.write(block)
            remaining -= len(block)
    unpacked = work / 'root'
    media.command(
        'fsck.erofs',
        '--extract=' + str(unpacked),
        '--no-preserve-owner',
        '--no-preserve-perms',
        split,
    )
    for path in unpacked.rglob('*'):
        if not path.is_symlink() and path.is_file():
            with path.open('rb') as stream:
                check_markers(iter(lambda: stream.read(1024**2), b''), markers)
    binding = json.loads((unpacked / 'usr/share/lanrith/installed.json').read_bytes())
    release.require(
        binding['factory_payload']['protected'] is True,
        'Canary boot root permits plaintext payloads.',
    )
    uki, initrd = work / 'boot.efi', work / 'initrd'
    media.command(
        'mcopy',
        '-i',
        str(image) + '@@' + str(esp['start'] * sector),
        '::/EFI/Linux/' + binding['uki_name'],
        uki,
    )
    media.command('objcopy', '--dump-section', '.initrd=' + str(initrd), uki)
    with initrd.open('rb') as stream:
        check_markers(initrd_blocks(stream), markers)


def check_canary_artifacts(artifacts: Path, product: dict, credentials: dict, work: Path) -> None:
    """Inspect the handoff before the workflow can publish a qualification result."""
    key = next(iter(credentials.values()))
    markers = (key.splitlines()[2], credential_image.digest(credentials).encode())
    for path in artifacts.iterdir():
        with path.open('rb') as stream:
            check_markers(iter(lambda: stream.read(1024**2), b''), markers)
    if len(product['parts']) == 1:
        image = artifacts / product['name']
        downloads.collect(artifacts, product)
    else:
        image = work / 'installer.img'
        with image.open('xb') as stream:
            downloads.collect(artifacts, product, stream)
    check_canary_boot(image, work, markers)


def qualification(owner: Path, output: Path) -> None:
    """Build and qualify the disposable consumer image for the selected owner checkout."""
    release.require(
        os.environ.get('GITHUB_REPOSITORY') == 'Lanrith/config-template-qualification',
        'Disposable image qualification is restricted to the isolated canary repository.',
    )
    release.require(
        not any(
            value
            for name, value in os.environ.items()
            if name.startswith(('LANRITH_', 'OWNER_SERVICE_'))
            and (
                name.startswith(('LANRITH_SERVICE_', 'OWNER_SERVICE_'))
                or name.endswith(('_KEY', '_CERTIFICATE', '_PASSPHRASE_HASH'))
                or name == 'LANRITH_RELEASE_PASSPHRASE'
            )
        ),
        'The isolated canary must not receive deployment credentials.',
    )
    release.require(SIGNING_TMPFS.is_mount(), 'Canary keys require private tmpfs.')
    spec = importlib.util.spec_from_file_location(
        'canary_consumer', ROOT / 'scripts/build/consumer.py'
    )
    consumer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(consumer)
    with (
        tempfile.TemporaryDirectory(
            prefix='lanrith-canary.', dir=os.environ['RUNNER_TEMP']
        ) as temporary,
        tempfile.TemporaryDirectory(prefix='lanrith-canary-keys.', dir=SIGNING_TMPFS) as private,
    ):
        work, keys = Path(temporary), Path(private)
        copied = work / 'owner'
        shutil.copytree(owner, copied, symlinks=True, ignore=shutil.ignore_patterns('.git'))
        release.require(
            not any(p.is_symlink() for p in copied.rglob('*')),
            'Canary configuration contains a symlink.',
        )
        authorities = disposable_authorities(
            copied,
            keys,
            tpm_required=config.load(copied / 'config.yaml')['hardware']['boot'].get(
                'tpm', 'required'
            )
            == 'required',
        )
        # These keys are generated for this test only. No image or private key is
        # uploaded, and this code cannot authorize a deployable owner release.
        os.environ['LANRITH_SIGNING_PROFILE'] = 'repository'
        credentials = canary_credential(copied, keys)
        bundle = work / 'platform'
        request = consumer.preflight(copied, bundle)
        request_path = work / 'request.json'
        request_path.write_bytes(release.canonical(request))
        selection = trust.lock(copied / 'platform.lock')
        subprocess.run(
            [
                build_tool('docker'),
                'pull',
                selection['builder'] + '@sha256:' + selection['builder_digest'],
            ],
            check=True,
        )
        require_assembly_space(copied, bundle, work)
        (bundle / 'signing-admission.json').write_bytes(
            release.canonical(
                {
                    'request': request,
                    'private_repository': False,
                    'admitted_at': dt.datetime.now(dt.UTC).isoformat(),
                    'assessment_sha256': release.file_record(bundle / 'security-assessment.json')[
                        'sha256'
                    ]
                    if (bundle / 'security-assessment.json').exists()
                    else None,
                }
            )
        )
        os.environ['LANRITH_BOOT_KEY'] = (keys / 'boot.key').read_text()
        os.environ['LANRITH_BOOT_CERTIFICATE'] = (copied / 'trust/boot.crt').read_text()
        if 'pcr' in authorities:
            os.environ['LANRITH_PCR_KEY'] = (keys / 'pcr.key').read_text()
            os.environ['LANRITH_PCR_CERTIFICATE'] = (copied / 'trust/pcr.crt').read_text()
        if config.load(copied / 'config.yaml')['administration']['serial']['enabled']:
            os.environ['LANRITH_SERIAL_PASSPHRASE_HASH'] = disposable_serial_hash()
        password = secrets.token_urlsafe(32)
        os.environ['LANRITH_RELEASE_PASSPHRASE'] = password
        os.environ['LANRITH_SERVICE_CREDENTIALS'] = credential_image.encode(credentials).decode()
        try:
            consumer.assemble(copied, bundle, request_path, work / 'image')
        finally:
            for name in (
                'LANRITH_RELEASE_PASSPHRASE',
                'LANRITH_SERVICE_CREDENTIALS',
                'LANRITH_BOOT_KEY',
                'LANRITH_BOOT_CERTIFICATE',
                'LANRITH_SERIAL_PASSPHRASE_HASH',
                'LANRITH_PCR_KEY',
                'LANRITH_PCR_CERTIFICATE',
            ):
                os.environ.pop(name, None)
        artifacts = work / 'image'
        index = downloads.verified_index(artifacts, copied / 'trust/boot.crt')
        release.require(index['protected'], 'Canary distribution is missing protection.')
        metadata = keys / 'deployment.json'
        media.command(
            build_tool('lanrith-age'),
            'open',
            artifacts / 'deployment.json.age',
            metadata,
            input_text=password,
        )
        deployment = release.read(metadata, 1024**2)
        release.require(
            json.loads(deployment)['credential_digest'] == credential_image.digest(credentials),
            'Canary installation omitted its disposable SSH key.',
        )
        check_canary_artifacts(artifacts, index['products']['installer'], credentials, work)
        output.write_bytes(
            release.canonical(
                {
                    'schema': 1,
                    'kind': 'isolated-consumer-qualification',
                    'result': 'pass',
                    'repository': os.environ['GITHUB_REPOSITORY'],
                    'source_commit': os.environ['GITHUB_SHA'],
                    'workflow_commit': os.environ['LANRITH_WORKFLOW_COMMIT'],
                    'platform_version': selection['version'],
                    'platform_lock_sha256': request['platform_lock_sha256'],
                    'configuration_sha256': request['configuration_sha256'],
                    'deployment_record_sha256': hashlib.sha256(deployment).hexdigest(),
                    'deployable': False,
                    'signing_authority': 'disposable-per-run',
                    'run_url': 'https://github.com/'
                    + os.environ['GITHUB_REPOSITORY']
                    + '/actions/runs/'
                    + os.environ['GITHUB_RUN_ID'],
                }
            )
        )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--owner', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    qualification(args.owner.resolve(), args.output.resolve())
