#!/usr/bin/env python3
"""Prepare an owner-signed update on Linux, macOS or Windows."""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build.media.downloads import (
    AGE_HEADER,
    bounded,
    collect,
    extract_update,
    verified_index,
    verify_signature,
)
from lanrith.build.media.media import command
from lanrith.contracts.release import release


def verify_update(root: Path, certificate: Path, image_id: str) -> dict:
    """Authenticate the manifest and check the complete upload directory."""
    raw = bounded(root / 'release.json', release.MAX_MANIFEST_BYTES)
    verify_signature(
        certificate, raw, bounded(root / 'release.json.sig', release.MAX_SIGNATURE_BYTES)
    )
    manifest = release.document(raw)
    release.require(
        manifest['purpose'] == 'update' and manifest['image_id'] == image_id,
        'Update purpose or image identity differs.',
    )
    expected = {'release.json', 'release.json.sig'}
    for item in manifest['artifacts']:
        path = root / item['name']
        expected.add(item['name'])
        with path.open('rb') as stream:
            release.require(
                path.stat().st_size == item['size']
                and hashlib.file_digest(stream, 'sha256').hexdigest() == item['sha256'],
                'Update payload differs from the signed release.',
            )
    release.require(expected == {path.name for path in root.iterdir()}, 'Unexpected update files.')
    return manifest


def installer(directory: Path, certificate: Path, output: Path) -> None:
    """Reconstruct a verified flashable image, including split release assets."""
    index = verified_index(directory, certificate)
    release.require(not os.path.lexists(output), 'Choose a new installer image path.')
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        image = Path(temporary) / 'installer.img'
        with image.open('xb') as stream:
            collect(directory, index['products']['installer'], stream)
        release.require(not os.path.lexists(output), 'Output appeared during verification.')
        image.rename(output)


def prepare(bundle: Path, certificate: Path, output: Path, image_id: str) -> None:
    """Publish the update directory only after decryption and verification succeed."""
    release.require(not os.path.lexists(output), 'Choose a new output directory.')
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        private = Path(temporary)
        index = None
        if bundle.is_dir():
            index = verified_index(bundle, certificate)
            product = index['products']['update']
            joined = private / product['name']
            with joined.open('xb') as stream:
                collect(bundle, product, stream)
            bundle = joined
        release.require(
            bundle.is_file() and not bundle.is_symlink(), 'Choose a regular update file.'
        )
        with bundle.open('rb') as stream:
            encrypted = stream.read(len(AGE_HEADER)) == AGE_HEADER
        if index is not None:
            release.require(
                index['protected'] is encrypted and index['image_id'] == image_id,
                'Update protection or identity differs from the distribution.',
            )
        if encrypted:
            executable = shutil.which('age')
            release.require(executable, 'Install age to unlock this update.')
            decrypted = private / 'decrypted.tar.gz'
            command(
                executable,
                '--decrypt',
                '--output',
                str(decrypted),
                str(bundle.resolve()),
                interactive=True,
            )
            bundle = decrypted

        root = private / 'verified'
        root.mkdir(mode=0o700)
        extract_update(bundle, root, certificate, image_id)
        manifest = verify_update(root, certificate, image_id)
        if index is not None:
            release.require(
                manifest['deployment_sequence'] == index['deployment_sequence'],
                'Update sequence differs from the signed distribution.',
            )
        for member in root.iterdir():
            member.chmod(0o600)
        release.require(not os.path.lexists(output), 'Output appeared during verification.')
        root.rename(output)


def main() -> None:
    """Parse the selected distribution operation."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    update = commands.add_parser('prepare-update')
    update.add_argument('bundle', type=Path)
    update.add_argument('--certificate', required=True, type=Path)
    update.add_argument('--output', required=True, type=Path)
    update.add_argument('--image-id', default='lanrith')
    image = commands.add_parser('prepare-installer')
    image.add_argument('directory', type=Path)
    image.add_argument('--certificate', required=True, type=Path)
    image.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if args.action == 'prepare-installer':
        installer(args.directory, args.certificate, args.output)
        sys.stdout.write('Verified installer ready to flash.\n')
        return
    prepare(args.bundle, args.certificate, args.output, args.image_id)
    sys.stdout.write('Verified update ready for upload.\n')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise SystemExit(
            'Update preparation failed: ' + (str(error) or 'invalid signature')
        ) from None
