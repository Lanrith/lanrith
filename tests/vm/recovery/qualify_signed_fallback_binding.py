#!/usr/bin/env python3
"""Qualify a bound initrd in a synthetic signed image, without boot authorization."""

import argparse
import datetime as dt
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.executables import build_tool
from lanrith.build.release.signing import sign
from lanrith.compiler import render as config
from lanrith.contracts.release import release
from lanrith.runtime.boot import early_failure
from lanrith.runtime.update import repair, update
from tests.vm.platform.vm import require_matching_base


def command(executable: str, *args: str | bytes | Path) -> bytes:
    """Run a signed fallback verification command and return its output bytes."""
    return subprocess.run(
        [build_tool(executable), *args], check=True, capture_output=True, timeout=600
    ).stdout


def _previous_release(work: Path, key: Path, cert: Path) -> Path:
    previous = work / 'previous'
    previous.mkdir(mode=0o700)
    files = {'uki': 'lanrith_9.efi'}
    for index, role in enumerate(update.PARTITION_ROLES, 1):
        uuid = f'12345678-1234-1234-1234-{index:012d}'
        files[role] = f'lanrith_9_{uuid}.{role}.raw'
    for role, name in files.items():
        (previous / name).write_bytes(('nonbootable synthetic ' + role).encode())
    manifest = release.unsigned_manifest(
        previous,
        identity=release.ManifestIdentity(
            purpose='update', version='0.1.0', sequence=9, configuration_sha256='a' * 64
        ),
        files=files,
    )
    (previous / 'release.json').write_bytes(release.canonical(manifest))
    sign(previous, key)
    release.verify(
        previous, cert, policy=release.ReleasePolicy(purpose='update', image_id='lanrith')
    )
    return previous


def _embedded_failure_identity(assembly: Path, cert: Path, work: Path) -> dict:
    output = assembly / 'output'
    uki = output / 'lanrith_10.efi'
    archive = output / 'initrd.cpio.zst'
    command('sbverify', '--cert', str(cert), str(uki))
    section = work / 'uki-initrd.bin'
    command('objcopy', '--dump-section', '.initrd=' + str(section), str(uki))
    release.require(
        section.read_bytes().count(archive.read_bytes()) == 1,
        'Signed UKI does not contain exactly one generated initrd.',
    )
    source = subprocess.Popen(
        [build_tool('zstd'), '-d', '-c', str(archive)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        extracted = subprocess.run(
            [
                build_tool('cpio'),
                '-i',
                '--quiet',
                '--to-stdout',
                'usr/share/lanrith/initrd-failure.json',
            ],
            stdin=source.stdout,
            capture_output=True,
            timeout=120,
            check=True,
        ).stdout
    finally:
        source.stdout.close()
    release.require(source.wait(timeout=120) == 0, 'Initrd archive failed to decompress.')
    return json.loads(extracted, object_pairs_hook=release.unique)


def main() -> None:
    """Inspect the signed fallback binding in the test image and its generated initrd."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--initrd-base', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--result', type=Path, required=True)
    args = parser.parse_args()
    matched_files = require_matching_base(args.base)
    work = args.work
    release.require(
        work.is_absolute() and not work.exists() and work.parent.resolve() == work.parent,
        'Qualification requires a new disposable workspace.',
    )
    work.mkdir(mode=0o700)
    report = {
        'schema': 1,
        'scope': 'synthetic-signed-binding-build-only',
        'result': 'fail',
        'physical_homelab_qualified': False,
        'automatic_fallback_qualified': False,
        'filesystem_sha256': release.file_record(args.base)['sha256'],
        'initrd_sha256': release.file_record(args.initrd_base)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    report['branch_overlay_files_matched'] = matched_files
    try:
        with tempfile.TemporaryDirectory(
            prefix='lanrith-binding-authority.', dir='/dev/shm'
        ) as temporary:
            private = Path(temporary)
            key, cert = private / 'key', private / 'cert'
            command(
                'openssl',
                'req',
                '-x509',
                '-newkey',
                'rsa:2048',
                '-nodes',
                '-days',
                '1',
                '-subj',
                '/CN=Lanrith Synthetic Binding Authority',
                '-keyout',
                str(key),
                '-out',
                str(cert),
            )
            key.chmod(0o600)
            previous = _previous_release(work, key, cert)
            value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
            assembly = work / 'candidate'
            identity = build.assembly(
                value,
                args.base.resolve(),
                assembly,
                version='0.1.0',
                sequence=10,
                certificate=cert,
                private_key=key,
                initrd_base=args.initrd_base.resolve(),
                fallback_release=previous,
                fallback_disk_by_id='/dev/disk/by-id/synthetic-disk',
                fallback_esp_uuid='abcdefab-1234-1234-1234-123456789abc',
            )
            build.run(assembly)
            embedded = _embedded_failure_identity(assembly, cert, work)

            expected = repair.signed_fallback_binding(previous, cert, image_id='lanrith')[
                'fallback'
            ]
            early_failure.failure_identity(embedded)
            release.require(
                embedded['fallback_binding']
                == {
                    'disk_by_id': '/dev/disk/by-id/synthetic-disk',
                    'esp_uuid': 'abcdefab-1234-1234-1234-123456789abc',
                    'release': expected,
                },
                'Signed initrd binding differs from its verified source.',
            )
            target = work / 'update'
            build.update_payload(assembly, identity, target)
            sign(target, key)
            release.verify(
                target, cert, policy=release.ReleasePolicy(purpose='update', image_id='lanrith')
            )
            release.require(
                not early_failure.FALLBACK_AUTHENTICATION_QUALIFIED,
                'Unqualified automatic fallback was unexpectedly enabled.',
            )
            report.update(
                result='pass',
                checks=[
                    'verified-synthetic-prior-release',
                    'signed-candidate-uki',
                    'generated-initrd-in-signed-uki',
                    'exact-binding-in-initrd',
                    'signed-update-release',
                    'fallback-remains-disabled',
                ],
            )
    finally:
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic signed fallback binding build passed.\n')


if __name__ == '__main__':
    main()
