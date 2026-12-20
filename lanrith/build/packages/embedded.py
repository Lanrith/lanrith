"""Bind an independent scan subject to its exact bytes in a deployed binary."""

import hashlib
import mmap
import tempfile
from pathlib import Path

from lanrith.build import components
from lanrith.contracts.release.release import file_record, require


def _copy(container: Path, pin: dict, destination: Path) -> None:
    remaining = pin['size']
    require(
        0 < remaining <= 512 * 1024 * 1024 and pin['offset'] >= 0,
        'Invalid embedded vendor artifact bounds.',
    )
    with container.open('rb') as source, destination.open('xb') as target:
        source.seek(pin['offset'])
        while remaining:
            block = source.read(min(1024 * 1024, remaining))
            require(block, 'Incomplete embedded vendor artifact.')
            remaining -= target.write(block)

    require(
        file_record(destination)['sha256'] == pin['sha256'], 'Embedded vendor artifact differs.'
    )


def extract(container: Path, pin: dict, destination: Path) -> None:
    """Extract the pinned bytes and, for compressed components, verify both digests."""
    if 'zstd' not in pin:
        _copy(container, pin, destination)
        return

    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        frame = Path(temporary) / 'component.zst'
        record = pin['zstd']
        _copy(container, record, frame)
        require(
            _verify_raw(container, frame, record['sha256']) == record,
            'Compressed component location differs from its pin.',
        )
        with frame.open('rb') as source, destination.open('xb') as target:
            components.unpack_zstd(source, target, pin['size'])

    require(
        file_record(destination)['sha256'] == pin['sha256'], 'Embedded vendor artifact differs.'
    )


def verify(container: Path, subject: Path, expected: str, *, zstd: dict | None = None) -> dict:
    """Verify that the admitted subject occurs with the expected digest in the container."""
    require(
        subject.is_file()
        and not subject.is_symlink()
        and 0 < subject.stat().st_size <= 512 * 1024 * 1024,
        'Embedded scan subject is missing or oversized.',
    )
    with subject.open('rb') as stream:
        require(
            hashlib.file_digest(stream, 'sha256').hexdigest() == expected,
            'Embedded scan subject differs from its fresh assessment.',
        )

    size = subject.stat().st_size
    if zstd is not None:
        record = {'zstd': zstd, 'size': size, 'sha256': expected}
        with tempfile.TemporaryDirectory() as temporary:
            extract(container, record, Path(temporary) / 'component')
        return record

    return _verify_raw(container, subject, expected)


def _verify_raw(container: Path, subject: Path, expected: str) -> dict:
    size = subject.stat().st_size
    with subject.open('rb') as stream:
        prefix = stream.read(65536)

    offsets = []
    with (
        container.open('rb') as stream,
        mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as binary,
    ):
        start = 0
        while (offset := binary.find(prefix, start)) >= 0:
            if offset + size <= len(binary):
                with memoryview(binary)[offset : offset + size] as content:
                    if hashlib.sha256(content).hexdigest() == expected:
                        offsets.append(offset)
            start = offset + 1
    require(
        len(offsets) == 1,
        'Installed binary does not contain the exact independently scanned payload once.',
    )
    return {'offset': offsets[0], 'size': size, 'sha256': expected}
