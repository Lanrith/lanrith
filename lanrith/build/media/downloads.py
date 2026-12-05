"""Verify and stream signed release downloads on Linux, macOS and Windows."""

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import BinaryIO

from lanrith.build.media.media import command
from lanrith.build.release import archive
from lanrith.contracts.release import release

MAX_PARTS = 9999
MAX_INDEX = 1024**2
AGE_HEADER = b'age-encryption.org/v1\n'


def bounded(path: Path, maximum: int) -> bytes:
    """Read a bounded metadata file using portable filesystem operations."""
    release.require(path.is_file() and not path.is_symlink(), 'Expected an ordinary metadata file.')
    with path.open('rb') as stream:
        data = stream.read(maximum + 1)
    release.require(0 < len(data) <= maximum, 'Invalid metadata length.')
    return data


def verify_signature(certificate: Path, data: bytes, signature: bytes) -> None:
    """Verify the exact signed bytes against a separately supplied owner certificate."""
    raw = bounded(certificate, release.MAX_CERTIFICATE_BYTES)
    executable = shutil.which('openssl')
    release.require(executable, 'Install OpenSSL and make the openssl command available.')
    with tempfile.TemporaryDirectory() as temporary:
        private = Path(temporary)
        cert = private / 'owner.crt'
        cert.write_bytes(raw)
        encoding = 'PEM' if raw.startswith(b'-----BEGIN') else 'DER'
        public = command(executable, 'x509', '-inform', encoding, '-in', cert, '-noout', '-pubkey')
        key, signed, sig = private / 'public.pem', private / 'metadata', private / 'signature'
        key.write_text(public, encoding='ascii')
        signed.write_bytes(data)
        sig.write_bytes(signature)
        try:
            command(executable, 'dgst', '-sha256', '-verify', key, '-signature', sig, signed)
        except subprocess.CalledProcessError as error:
            msg = 'Release signature does not match the owner certificate.'
            raise release.ReleaseError(msg) from error


def extract_update(bundle: Path, root: Path, certificate: Path, image_id: str) -> set[str]:
    """Bound expansion by the authenticated member sizes before extracting payloads."""
    sizes = {}
    unverified = 0

    def admit(name: str, size: int) -> None:
        nonlocal unverified
        if name in ('release.json', 'release.json.sig'):
            limit = (
                release.MAX_MANIFEST_BYTES
                if name == 'release.json'
                else release.MAX_SIGNATURE_BYTES
            )
            release.require(0 < size <= limit, 'Oversized update metadata.')
            return
        if not sizes and (root / 'release.json').exists() and (root / 'release.json.sig').exists():
            raw = bounded(root / 'release.json', release.MAX_MANIFEST_BYTES)
            verify_signature(
                certificate, raw, bounded(root / 'release.json.sig', release.MAX_SIGNATURE_BYTES)
            )
            manifest = release.document(raw)
            release.require(
                manifest['purpose'] == 'update' and manifest['image_id'] == image_id,
                'Unexpected signed update identity.',
            )
            sizes.update({item['name']: item['size'] for item in manifest['artifacts']})
        if sizes:
            release.require(
                sizes.get(name) == size, 'Archive member differs from the signed release.'
            )
        else:
            # Older archives can put files first. Bound those bytes until the
            # signature is available and verify them all before publishing.
            unverified += size
            release.require(
                size <= 3 * 1024**3 and unverified <= 4 * 1024**3,
                'Unauthenticated update exceeds extraction limits.',
            )

    return archive.extract(
        bundle,
        root,
        limits=archive.ArchiveLimits(
            entries=6,
            maximum_size=shutil.disk_usage(root).free,
            maximum_file=2**40,
            admit_file=admit,
        ),
    )


def verified_index(directory: Path, certificate: Path) -> dict:
    """Authenticate product names, part order, lengths and digests before use."""
    data = bounded(directory / 'distribution.json', MAX_INDEX)
    verify_signature(
        certificate, data, bounded(directory / 'distribution.json.sig', release.MAX_SIGNATURE_BYTES)
    )
    index = json.loads(data, object_pairs_hook=release.unique)
    release.require(
        isinstance(index, dict)
        and set(index) == {'schema', 'products', 'protected', 'image_id', 'deployment_sequence'}
        and index['schema'] == 'lanrith-distribution-v1'
        and isinstance(index['image_id'], str)
        and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', index['image_id'])
        and type(index['deployment_sequence']) is int
        and 0 < index['deployment_sequence'] <= release.MAX_DEPLOYMENT_SEQUENCE
        and isinstance(index['products'], dict)
        and set(index['products']) == {'installer', 'update'}
        and isinstance(index['protected'], bool),
        'Invalid release distribution.',
    )
    for kind, product in index['products'].items():
        expected = (
            'installer.img'
            if kind == 'installer'
            else 'update.tar.gz' + ('.age' if index['protected'] else '')
        )
        release.require(
            isinstance(product, dict)
            and set(product) == {'name', 'parts', 'size', 'sha256'}
            and type(product['size']) is int
            and product['size'] > 0
            and isinstance(product['sha256'], str)
            and re.fullmatch(r'[0-9a-f]{64}', product['sha256']),
            'Invalid distribution product.',
        )
        parts = product['parts']
        release.require(
            product['name'] == expected and isinstance(parts, list) and 0 < len(parts) <= MAX_PARTS,
            'Incomplete distribution product.',
        )
        for number, part in enumerate(parts, 1):
            name = expected if len(parts) == 1 else f'{expected}.part{number:04d}'
            release.require(
                isinstance(part, dict)
                and set(part) == {'name', 'size', 'sha256'}
                and part['name'] == name
                and type(part['size']) is int
                and isinstance(part['sha256'], str)
                and part['size'] > 0
                and re.fullmatch(r'[0-9a-f]{64}', part['sha256']),
                'Invalid distribution part.',
            )
        release.require(product['size'] == sum(p['size'] for p in parts), 'Invalid product length.')
    return index


def collect(directory: Path, product: dict, output: BinaryIO | None = None) -> None:
    """Read every published part in signed order and verify the combined bytes."""
    combined = hashlib.sha256()
    for part in product['parts']:
        digest, size = hashlib.sha256(), 0
        path = directory / part['name']
        release.require(
            path.is_file() and not path.is_symlink(), 'Expected a regular download part.'
        )
        with path.open('rb') as source:
            while block := source.read(1024**2):
                digest.update(block)
                combined.update(block)
                size += len(block)
                release.require(
                    size <= part['size'], 'Distribution part exceeds its signed length.'
                )
                if output is not None:
                    release.require(output.write(block) == len(block), 'Incomplete output write.')
        release.require(
            size == part['size'] and digest.hexdigest() == part['sha256'],
            'Corrupt distribution part.',
        )
    release.require(combined.hexdigest() == product['sha256'], 'Corrupt distribution product.')
