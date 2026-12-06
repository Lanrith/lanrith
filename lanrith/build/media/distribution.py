"""Assemble the boot-bound factory payload and workstation update download."""

import getpass
import gzip
import json
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import NamedTuple

from lanrith.build import credential_image
from lanrith.build.executables import build_tool
from lanrith.build.media import downloads, media
from lanrith.build.media.media import command
from lanrith.build.release.signing import sign_bytes
from lanrith.contracts.release import release

MAX_PASSPHRASE = 1024
MIN_PASSPHRASE = 16


def passphrase(value: str) -> str:
    """Admit a console-enterable password without silently trimming spaces."""
    release.require(
        MIN_PASSPHRASE <= len(value.encode()) <= MAX_PASSPHRASE
        and value.isascii()
        and value.isprintable(),
        'Use a release passphrase of 16 to 1024 printable ASCII characters.',
    )
    return value


def read_password(file: Path | None, *, prompt: bool = False) -> str | None:
    """Read a private file or confirm a hidden interactive build passphrase."""
    if file is not None:
        return passphrase(
            credential_image.private_read(file.absolute(), MAX_PASSPHRASE + 1)
            .decode()
            .removesuffix('\n')
        )
    if prompt:
        release.require(sys.stdin.isatty(), 'Interactive protection requires a terminal.')
        secret = passphrase(getpass.getpass('Release passphrase: '))
        release.require(
            secret == getpass.getpass('Repeat release passphrase: '), 'Passphrases differ.'
        )
        return secret
    return None


def protect(source: Path, destination: Path, password: str | None) -> None:
    """Publish a fresh protected object using an independent age file key."""
    if password is None:
        source.rename(destination)
    else:
        command(build_tool('lanrith-age'), 'seal', source, destination, input_text=password)
        header = downloads.AGE_HEADER + b'-> scrypt '
        with destination.open('rb') as sealed:
            release.require(
                sealed.read(len(header)) == header, 'Expected an age passphrase envelope.'
            )


def update_archive(update: Path, output: Path, password: str | None) -> Path:
    """Package exactly the signed updater files, compressing before encryption."""
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = 'update.tar.gz' + ('.age' if password else '')
    with tempfile.TemporaryDirectory(dir=output) as staging:
        archive = Path(staging) / 'update.tar.gz'
        with tarfile.open(archive, 'w:gz', compresslevel=1) as stream:
            # Allow the recipient to authenticate expanded sizes before allocating space.
            for file in sorted(
                update.iterdir(),
                key=lambda p: (p.name not in ('release.json', 'release.json.sig'), p.name),
            ):
                stream.add(file, arcname=file.name, recursive=False)
        protect(archive, output / name, password)
    return output / name


def factory_files(source: Path, payload: Path, disk_name: str, password: str | None) -> dict:
    """Seal the owner profile, measured UKI and exact installed disk independently."""
    overlay = source / 'mkosi.extra/usr/share/lanrith'
    installed = json.loads((overlay / 'installed.json').read_bytes())
    image = source / 'output' / disk_name
    profile = {
        'installed': installed,
        'interfaces': json.loads((source / 'factory-interfaces.json').read_bytes()),
        'disk': release.file_record(image),
        'definitions': {
            p.name: p.read_text()
            for p in sorted(
                (source / 'provisioning.extra/usr/lib/lanrith/provisioning/repart.d').glob('*.conf')
            )
        },
    }
    binding = {'protected': password is not None, 'files': {}}
    with tempfile.TemporaryDirectory(dir=source) as staging:
        private = Path(staging)
        metadata = private / 'profile'
        metadata.write_bytes(release.canonical(profile))
        for name, original in (
            ('profile', metadata),
            ('uki', source / 'output' / installed['uki_name']),
            ('disk', image),
        ):
            compressed = private / (name + '.gz')
            with (
                original.open('rb') as incoming,
                gzip.open(compressed, 'wb', compresslevel=1) as stream,
            ):
                shutil.copyfileobj(incoming, stream, length=1024 * 1024)
            stored = payload / name
            protect(compressed, stored, password)
            binding['files'][name] = release.file_record(stored)
    return binding


def append_partition(image: Path, payload: Path, workspace: Path) -> None:
    """Append the read-only installation payload before the image is distributed."""
    before = json.loads(command('sfdisk', '--json', image))['partitiontable']
    release.require(
        before['label'] == 'gpt' and before['sectorsize'] == media.SECTOR_BYTES,
        'Installer requires a 512-byte GPT image.',
    )
    # Keep all existing partitions at their signed offsets. Reserve space for
    # ext4 metadata and the backup GPT at the new end of the raw image.
    alignment = 1024**2
    size = sum(p.stat().st_size for p in payload.iterdir())
    capacity = ((size + size // 10 + alignment - 1) // alignment + 32) * alignment
    start = (image.stat().st_size + alignment - 1) // alignment * alignment
    filesystem = workspace / 'payload.ext4'
    with filesystem.open('xb') as stream:
        stream.truncate(capacity)
    command('mkfs.ext4', '-q', '-F', '-m', '0', '-d', payload, filesystem)
    with image.open('r+b') as target:
        target.truncate(start + capacity + alignment)
    command('sfdisk', '--relocate', 'gpt-bak-std', image)
    command(
        'sfdisk',
        '--append',
        '--wipe',
        'never',
        '--wipe-partitions',
        'never',
        image,
        input_text=f'start={start // media.SECTOR_BYTES}, size={capacity // media.SECTOR_BYTES}, '
        'type=0fc63daf-8483-4772-8e79-3d69d8477de4, name="lanrith-factory-media"\n',
    )
    after = json.loads(command('sfdisk', '--json', image))['partitiontable']
    _, partition = media.partitions(before, after)
    release.require(
        partition['start'] * media.SECTOR_BYTES == start
        and partition['size'] * media.SECTOR_BYTES == capacity,
        'Installer payload offset differs from its reserved extent.',
    )
    with filesystem.open('rb') as source, image.open('r+b') as target:
        target.seek(start)
        shutil.copyfileobj(source, target, length=alignment)
        target.flush()
        release.require(
            media.digest_range(source, 0, capacity) == media.digest_range(target, start, capacity),
            'Installer payload partition failed read-back.',
        )


PART_BYTES = 1900 * 1024**2


class DistributionOptions(NamedTuple):
    """Protect release products and optionally split them for a size-limited host."""

    password: str | None = None
    part_bytes: int | None = None


def publish_file(source: Path, output: Path, name: str, part_bytes: int | None) -> dict:
    """Copy or split one product and bind each published byte to the signed index."""
    record = release.file_record(source) | {'name': name}
    release.require(
        part_bytes is None
        or (part_bytes > 0 and record['size'] <= part_bytes * downloads.MAX_PARTS),
        'Product exceeds the supported multipart layout.',
    )
    parts = []
    if part_bytes is None or record['size'] <= part_bytes:
        shutil.copyfile(source, output / name)
        parts.append(dict(record))
    else:
        with source.open('rb') as incoming:
            while incoming.tell() < record['size']:
                path = output / f'{name}.part{len(parts) + 1:04d}'
                remaining = min(part_bytes, record['size'] - incoming.tell())
                with path.open('xb') as part:
                    while remaining:
                        block = incoming.read(min(1024**2, remaining))
                        release.require(block, 'Truncated distribution input.')
                        part.write(block)
                        remaining -= len(block)
                parts.append(release.file_record(path))
    return record | {'parts': parts}


def publish(
    factory: Path, update: Path, output: Path, key: Path, options: DistributionOptions
) -> None:
    """Publish a complete flashable image and update, with signed transport metadata."""
    manifest = release.document((factory / 'release.json').read_bytes())
    release.require(not output.exists(), 'Distribution output already exists.')
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        work = Path(temporary)
        products = work / 'products'
        products.mkdir(mode=0o700)
        bundle = update_archive(update, work / 'bundle', options.password)
        image = next(item for item in manifest['artifacts'] if item['role'] == 'provisioner')
        records = {
            'installer': publish_file(
                factory / image['name'], products, 'installer.img', options.part_bytes
            ),
            'update': publish_file(bundle, products, bundle.name, options.part_bytes),
        }
        data = release.canonical(
            {
                'schema': 'lanrith-distribution-v1',
                'protected': options.password is not None,
                'image_id': manifest['image_id'],
                'deployment_sequence': manifest['deployment_sequence'],
                'products': records,
            }
        )
        (products / 'distribution.json').write_bytes(data)
        (products / 'distribution.json.sig').write_bytes(sign_bytes(data, key))
        products.rename(output)


def export_verified(
    source: Path, output: Path, certificate: Path, factory: dict, *, protected: bool
) -> None:
    """Allow only the authenticated distribution and its verified product bytes into the handoff."""
    index = downloads.verified_index(source, certificate)
    release.require(index['protected'] is protected, 'Unexpected distribution protection.')
    provisioner = next(item for item in factory['artifacts'] if item['role'] == 'provisioner')
    installer = index['products']['installer']
    release.require(
        all(installer[field] == provisioner[field] for field in ('size', 'sha256'))
        and index['image_id'] == factory['image_id']
        and index['deployment_sequence'] == factory['deployment_sequence'],
        'Installer differs from the signed factory release.',
    )
    names = {'distribution.json', 'distribution.json.sig'}
    for product in index['products'].values():
        downloads.collect(source, product)
        names.update(part['name'] for part in product['parts'])
    release.require(
        all(p.is_file() and not p.is_symlink() for p in source.iterdir())
        and names == {p.name for p in source.iterdir()},
        'Unexpected distribution files.',
    )
    with (source / index['products']['update']['parts'][0]['name']).open('rb') as stream:
        release.require(
            (stream.read(len(downloads.AGE_HEADER)) == downloads.AGE_HEADER) is protected,
            'Update protection differs from its signed index.',
        )
    shutil.move(source, output)
