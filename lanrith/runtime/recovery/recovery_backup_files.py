"""Experimental authenticated regular-file backup; not an operator workflow.

The public fixture entry point refuses block devices and cannot restore anything.
It does not establish that the input is an encrypted volume, a consistent
snapshot, or an independently held backup. Production media admission,
device binding, rollback policy and destructive restore remain separate gates.
"""

import json
import os
import re
import secrets
import stat
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

from lanrith.contracts.release import release
from lanrith.runtime.recovery import recovery_backup_auth as auth
from lanrith.runtime.recovery import recovery_backup_verity

PRIVATE_FILE_MODE = 0o600
MAX_SEAL_BYTES = 4096


def private_directory(path: Path) -> int:
    """Open an absolute private backup directory after validating its ownership."""
    release.require(
        isinstance(path, Path) and path.is_absolute() and path.resolve() == path,
        'Backup directory is not canonical.',
    )
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        release.require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == stat.S_IRWXU,
            'Backup directory is not private.',
        )
    except BaseException:
        os.close(fd)
        raise

    return fd


def regular(fd: int, *, private: bool = False) -> os.stat_result:
    """Inspect an open regular backup file and enforce its link and permission constraints."""
    info = os.fstat(fd)
    release.require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_size > 0
        and (
            not private
            or (info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == PRIVATE_FILE_MODE)
        ),
        'Backup file is unsafe or is not a regular file.',
    )
    return info


def fingerprint(info: os.stat_result) -> tuple:
    """Record the file identity, size and timestamps used to detect a concurrent change."""
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _write_all(fd: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = os.write(fd, data[offset:])
        release.require(written > 0, 'Backup metadata write failed.')
        offset += written


class PublicationChecks(NamedTuple):
    """Final source revalidation and optional immutable payload protection."""

    revalidate: Callable[[], None]
    protect: Callable[[int], object] | None = None


def publish_bound_source(
    directory: Path, source_fd: int, secret: bytearray, value: dict, checks: PublicationChecks
) -> str:
    """Publish from an already bound source after the caller's precommit checks.

    The caller holds the device, mount and write authorizations and revalidates
    their bindings before publication.
    """
    value = dict(auth.descriptor(value))
    release.require(
        callable(checks.revalidate) and (checks.protect is None or callable(checks.protect)),
        'Backup source revalidation is required.',
    )
    parent = private_directory(directory)
    backup_fd = None
    try:
        checks.revalidate()
        space = os.fstatvfs(parent)
        # Allow for a SHA-256 Merkle tree even on 1 KiB filesystem blocks.
        reserve = 64 * 1024 * 1024 + (
            (value['size'] + 24) // 25 if checks.protect is not None else 0
        )
        release.require(
            space.f_bavail * space.f_frsize >= value['size'] + reserve,
            'Backup destination lacks space and reserve.',
        )
        name = 'backup-' + secrets.token_hex(16)
        os.mkdir(name, 0o700, dir_fd=parent)
        backup_fd = os.open(
            name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent
        )
        output_fd = os.open(
            'payload',
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=backup_fd,
        )
        with (
            os.fdopen(os.dup(source_fd), 'rb') as input_stream,
            os.fdopen(output_fd, 'wb') as output,
        ):
            mac = auth.copy_and_authenticate(input_stream, output, secret, value)
            output.flush()
            os.fsync(output.fileno())
        if checks.protect is not None:
            protected_fd = os.open(
                'payload', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=backup_fd
            )
            try:
                checks.protect(protected_fd)
                os.fsync(protected_fd)
            finally:
                os.close(protected_fd)
        checks.revalidate()
        seal = release.canonical({'schema': 1, 'descriptor': value, 'authenticator': mac})
        temporary = os.open(
            '.seal',
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=backup_fd,
        )
        try:
            _write_all(temporary, seal)
            os.fsync(temporary)
        finally:
            os.close(temporary)
        os.rename('.seal', 'seal', src_dir_fd=backup_fd, dst_dir_fd=backup_fd)
        os.fsync(backup_fd)
        os.fsync(parent)
        return name
    finally:
        if backup_fd is not None:
            os.close(backup_fd)
        os.close(parent)


def create(
    directory: Path, source: Path, secret: bytearray, *, image_id: str, volume_uuid: str
) -> str:
    """Publish one synthetic regular-file backup and return its generated name."""
    release.require(
        isinstance(source, Path) and source.is_absolute() and source.resolve() == source,
        'Backup source is not canonical.',
    )
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = regular(source_fd)
        value = {
            'schema': 1,
            'image_id': image_id,
            'volume_uuid': volume_uuid,
            'size': before.st_size,
            'salt': secrets.token_hex(32),
        }

        def revalidate() -> None:
            release.require(
                fingerprint(regular(source_fd)) == fingerprint(before)
                and source.resolve() == source
                and fingerprint(source.stat()) == fingerprint(before),
                'Backup source changed during copy.',
            )

        return publish_bound_source(
            directory, source_fd, secret, value, PublicationChecks(revalidate=revalidate)
        )
    finally:
        os.close(source_fd)


def _backup_members(directory_fd: int) -> set[str]:
    with os.scandir(directory_fd) as entries:
        return {entry.name for entry in entries}


class BackupIdentity(NamedTuple):
    """Image and encrypted volume identities authenticated by the backup record."""

    image_id: str
    volume_uuid: str


@contextmanager
def open_authenticated(
    directory: Path,
    name: str,
    secret: bytearray,
    *,
    identity: BackupIdentity,
    require_verity: bool = True,
) -> Iterator[tuple[int, dict]]:
    """Hold the authenticated file open without granting disk-write authority.

    A future restore must require verity and independently bind its offline
    media, destination, authorization, freshness and interruption protocol.
    """
    release.require(type(require_verity) is bool, 'Invalid immutable-backup requirement.')
    release.require(
        isinstance(name, str) and re.fullmatch(r'backup-[0-9a-f]{32}', name),
        'Invalid backup identifier.',
    )
    parent = private_directory(directory)
    backup = seal_fd = payload_fd = None
    try:
        backup = os.open(
            name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent
        )
        info = os.fstat(backup)
        release.require(
            info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == stat.S_IRWXU
            and _backup_members(backup) == {'payload', 'seal'},
            'Backup is incomplete or unsafe.',
        )
        seal_fd = os.open(
            'seal', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=backup
        )
        seal_info = regular(seal_fd, private=True)
        release.require(seal_info.st_size <= MAX_SEAL_BYTES, 'Backup metadata is oversized.')
        raw = os.read(seal_fd, 4097)
        release.require(
            len(raw) == seal_info.st_size
            and fingerprint(regular(seal_fd, private=True)) == fingerprint(seal_info),
            'Backup metadata changed during inspection.',
        )
        try:
            record = json.loads(
                raw,
                object_pairs_hook=release.unique,
                parse_constant=lambda _: (_ for _ in ()).throw(
                    ValueError('Invalid backup metadata.')
                ),
            )
        except (ValueError, UnicodeError, RecursionError):
            msg = 'Invalid backup metadata.'
            raise release.ReleaseError(msg) from None
        release.require(
            isinstance(record, dict)
            and set(record) == {'schema', 'descriptor', 'authenticator'}
            and type(record['schema']) is int
            and record['schema'] == 1
            and raw == release.canonical(record),
            'Invalid backup metadata.',
        )
        value = auth.descriptor(record['descriptor'])
        release.require(
            value['image_id'] == identity.image_id and value['volume_uuid'] == identity.volume_uuid,
            'Backup identity differs from the expected volume.',
        )
        payload_fd = os.open(
            'payload', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=backup
        )
        before = regular(payload_fd, private=True)
        release.require(before.st_size == value['size'], 'Backup payload size differs.')
        if require_verity:
            observation = recovery_backup_verity.verify_pinned(
                payload_fd, secret, value, record['authenticator']
            )
        else:
            with os.fdopen(os.dup(payload_fd), 'rb') as stream:
                observation = auth.verify(stream, secret, value, record['authenticator'])

        def revalidate() -> None:
            if require_verity:
                release.require(
                    recovery_backup_verity.measure(payload_fd).hex()
                    == observation['measurement_sha256'],
                    'Immutable backup measurement changed.',
                )
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            release.require(
                fingerprint(os.fstat(backup)) == fingerprint(info)
                and fingerprint(current) == fingerprint(info)
                and stat.S_ISDIR(current.st_mode)
                and fingerprint(regular(payload_fd, private=True)) == fingerprint(before)
                and fingerprint(regular(seal_fd, private=True)) == fingerprint(seal_info)
                and fingerprint(os.stat('payload', dir_fd=backup, follow_symlinks=False))
                == fingerprint(before)
                and fingerprint(os.stat('seal', dir_fd=backup, follow_symlinks=False))
                == fingerprint(seal_info)
                and _backup_members(backup) == {'payload', 'seal'},
                'Backup changed during inspection.',
            )

        revalidate()
        os.lseek(payload_fd, 0, os.SEEK_SET)
        yield payload_fd, observation
        revalidate()
    finally:
        for fd in (payload_fd, seal_fd, backup, parent):
            if fd is not None:
                os.close(fd)


def inspect(
    directory: Path,
    name: str,
    secret: bytearray,
    *,
    identity: BackupIdentity,
    require_verity: bool = False,
) -> dict:
    """Authenticate a backup as an observation; no handle or restore authority escapes."""
    with open_authenticated(
        directory,
        name,
        secret,
        identity=identity,
        require_verity=require_verity,
    ) as (_, observation):
        return observation
