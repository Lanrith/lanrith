"""Bounded extraction of Lanrith's ordinary-file handoff archives."""

import gzip
import os
import re
import tarfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO, NamedTuple

from lanrith.contracts.release.release import ReleaseError, require

MAX_ARCHIVE_METADATA_BYTES = 4096
MAX_ARCHIVE_PATH_BYTES = 255
MAX_ARCHIVE_COMPONENT_BYTES = 100


# Debian uses a tilde in prerelease and backport versions.
DEBIAN_PACKAGE_PATH = re.compile(
    r'packages/[a-z0-9][a-z0-9.+-]*_[0-9][A-Za-z0-9.+~-]*_[a-z0-9][a-z0-9-]*\.deb'
)


class ArchiveLimits(NamedTuple):
    """Maximum member count, total payload and individual member size for a handoff."""

    entries: int
    maximum_size: int
    maximum_file: int
    admit_file: Callable[[str, int], None] | None = None


def _pax_metadata(stream: gzip.GzipFile, member: tarfile.TarInfo) -> dict[bytes, str]:
    extended = {}
    metadata = stream.read(member.size)
    require(len(metadata) == member.size, 'Truncated archive metadata.')
    while metadata:
        length, separator, _ = metadata.partition(b' ')
        require(
            separator and re.fullmatch(rb'[1-9][0-9]{0,3}', length),
            'Invalid archive metadata.',
        )
        size = int(length)
        record, metadata = metadata[:size], metadata[size:]
        require(
            len(record) == size and record.endswith(b'\n'),
            'Invalid archive metadata length.',
        )
        key, separator, data = record[len(length) + 1 : -1].partition(b'=')
        require(
            separator and key in (b'path', b'size', b'mtime') and key not in extended,
            'Unsupported archive metadata.',
        )
        extended[key] = data.decode('utf-8')
    padding_size = (-member.size) % tarfile.BLOCKSIZE
    require(
        stream.read(padding_size) == bytes(padding_size),
        'Invalid archive metadata padding.',
    )
    return extended


def _check_archive_end(stream: gzip.GzipFile, extended: dict[bytes, str]) -> None:
    require(
        not extended and stream.read(tarfile.BLOCKSIZE) == bytes(tarfile.BLOCKSIZE),
        'Missing archive terminator.',
    )
    padding = stream.read(tarfile.RECORDSIZE + 1)
    require(
        len(padding) <= tarfile.RECORDSIZE
        and len(padding) % tarfile.BLOCKSIZE == 0
        and not any(padding),
        'Unexpected data after the archive terminator.',
    )


def _apply_pax_metadata(member: tarfile.TarInfo, extended: dict[bytes, str]) -> None:
    member.name = extended.get(b'path', member.name)
    if b'size' in extended:
        require(
            re.fullmatch(r'0|[1-9][0-9]{0,14}', extended[b'size']),
            'Invalid extended archive size.',
        )
        member.size = int(extended[b'size'])
    require(
        b'mtime' not in extended or re.fullmatch(r'[0-9]{1,15}(\.[0-9]{1,9})?', extended[b'mtime']),
        'Invalid extended archive timestamp.',
    )


def _windows_reserved(part: str) -> bool:
    return part.endswith('.') or part.split('.', maxsplit=1)[0].upper() in {
        'CON',
        'PRN',
        'AUX',
        'NUL',
        *(f'COM{number}' for number in range(1, 10)),
        *(f'LPT{number}' for number in range(1, 10)),
    }


def _extract_file(stream: gzip.GzipFile, target: Path, member: tarfile.TarInfo) -> None:
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    descriptor = os.open(
        target,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, 'O_NOFOLLOW', 0)
        | getattr(os, 'O_BINARY', 0),
        0o600,
    )
    with os.fdopen(descriptor, 'wb') as output:
        remaining = member.size
        while remaining:
            block = stream.read(min(1024 * 1024, remaining))
            require(block, 'Truncated archive member.')
            output.write(block)
            remaining -= len(block)
    target.chmod(member.mode & 0o755)
    padding_size = (-member.size) % tarfile.BLOCKSIZE
    require(
        stream.read(padding_size) == bytes(padding_size),
        'Invalid archive member padding.',
    )


def extract(
    source: Path | BinaryIO,
    destination: Path,
    *,
    limits: ArchiveLimits,
    nested: bool = False,
    debian_packages: bool = False,
) -> set[str]:
    """Reject links, metadata extensions, duplicates and oversized input before copying."""
    destination = Path(destination)
    require(
        destination.is_dir() and not destination.is_symlink() and not any(destination.iterdir()),
        'Archive destination must be an empty ordinary directory.',
    )
    seen, total, extended = set(), 0, {}
    try:
        with gzip.open(source, 'rb') as stream:
            while True:
                header = stream.read(tarfile.BLOCKSIZE)
                require(len(header) == tarfile.BLOCKSIZE, 'Truncated handoff archive.')
                if header == bytes(tarfile.BLOCKSIZE):
                    _check_archive_end(stream, extended)
                    break
                member = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
                # Bound PAX metadata before parsing it. This supports large disk images
                # without tarfile allocating an attacker-selected extension size.
                if member.type == tarfile.XHDTYPE:
                    require(
                        not extended and 0 < member.size <= MAX_ARCHIVE_METADATA_BYTES,
                        'Oversized or repeated archive metadata.',
                    )
                    extended = _pax_metadata(stream, member)
                    continue
                require(
                    member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE),
                    'Archive links and metadata extensions are not permitted.',
                )
                if extended:
                    _apply_pax_metadata(member, extended)
                    extended = {}
                name = member.name.rstrip('/') if member.isdir() else member.name
                parts = name.split('/')
                plain = all(re.fullmatch(r'[A-Za-z0-9_.+@-]+', part) for part in parts)
                package = (
                    debian_packages and member.isfile() and DEBIAN_PACKAGE_PATH.fullmatch(name)
                )
                require(
                    name
                    and len(name) <= MAX_ARCHIVE_PATH_BYTES
                    and (plain or package)
                    and all(
                        0 < len(part) <= MAX_ARCHIVE_COMPONENT_BYTES
                        and part not in ('.', '..')
                        and (os.name != 'nt' or not _windows_reserved(part))
                        for part in parts
                    )
                    and (nested or len(parts) == 1)
                    and name not in seen,
                    'Unsafe or duplicate archive path.',
                )
                seen.add(name)
                require(
                    len(seen) <= limits.entries
                    and 0 <= member.size <= limits.maximum_file
                    and not member.mode & 0o7000,
                    'Archive entry exceeds its permitted bounds.',
                )
                total += member.size
                require(total <= limits.maximum_size, 'Archive exceeds its permitted total size.')
                target = destination.joinpath(*parts)
                if member.isdir():
                    require(nested and member.size == 0, 'Unexpected archive directory.')
                    target.mkdir(mode=0o755, parents=True, exist_ok=True)
                else:
                    if limits.admit_file is not None:
                        limits.admit_file(name, member.size)
                    _extract_file(stream, target, member)
    except (OSError, EOFError, UnicodeError, tarfile.TarError, zlib.error) as error:
        msg = 'Invalid handoff archive.'
        raise ReleaseError(msg) from error
    return seen
