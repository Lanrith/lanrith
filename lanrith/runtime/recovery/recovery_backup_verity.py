"""Experimental immutable-backup support; does not authorize restoration.

An fs-verity measurement protects subsequent reads from a pinned file but is
not itself an authentication or freshness guarantee. The backup MAC, trusted
binding, exclusive offline devices, replay policy and write transaction remain
separate requirements. This module is not installed in an image.
"""

import fcntl
import os
import stat
import struct

from lanrith.contracts.release import release
from lanrith.runtime.recovery import recovery_backup_auth

PRIVATE_FILE_MODE = 0o600
MIN_BLOCK_BYTES = 1024
MAX_VERITY_BLOCK_BYTES = 65_536
VERITY_ENABLE_ARG_BYTES = 128
SHA256_DIGEST_BYTES = 32


# Linux fsverity.h ioctl ABI: _IOW('f', 133, 128) and _IOWR('f', 134, 4).
ENABLE_VERITY = 0x40806685
MEASURE_VERITY = 0xC0046686
SHA256 = 1


def regular(fd: int) -> os.stat_result:
    """Verify the open file meets the size, link and ownership requirements for verity."""
    info = os.fstat(fd)
    release.require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_size > 0
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == PRIVATE_FILE_MODE
        and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
        'Immutable backup payload is unsafe.',
    )
    return info


def enable(fd: int) -> bytes:
    """Enable fs-verity on a private read-only file descriptor before publication."""
    regular(fd)
    # SHA-256 Merkle blocks must be a power of two no larger than either
    # the page or filesystem block size. Authentication is separate.
    page = os.sysconf('SC_PAGESIZE')
    filesystem = os.fstatvfs(fd).f_bsize
    release.require(
        type(page) is int
        and type(filesystem) is int
        and page >= MIN_BLOCK_BYTES
        and filesystem >= MIN_BLOCK_BYTES,
        'Immutable backup block size is invalid.',
    )
    block = min(page, filesystem)
    release.require(
        block <= MAX_VERITY_BLOCK_BYTES and block & (block - 1) == 0,
        'Immutable backup block size is invalid.',
    )
    argument = struct.pack('=IIIIQIIQ11Q', 1, SHA256, block, 0, 0, 0, 0, 0, *([0] * 11))
    release.require(len(argument) == VERITY_ENABLE_ARG_BYTES, 'Unsupported fs-verity ABI.')
    try:
        fcntl.ioctl(fd, ENABLE_VERITY, argument)
    except OSError:
        msg = 'Immutable backup protection is unavailable.'
        raise release.ReleaseError(msg) from None
    return measure(fd)


def measure(fd: int) -> bytes:
    """Read the kernel's enforced SHA-256 fs-verity file measurement."""
    regular(fd)
    data = bytearray(struct.pack('=HH', 0, 32) + bytes(32))
    try:
        fcntl.ioctl(fd, MEASURE_VERITY, data)
    except OSError:
        msg = 'Immutable backup protection is unavailable.'
        raise release.ReleaseError(msg) from None
    algorithm, size = struct.unpack_from('=HH', data)
    release.require(
        algorithm == SHA256 and size == SHA256_DIGEST_BYTES,
        'Immutable backup measurement is invalid.',
    )
    return bytes(data[4:])


def verify_pinned(fd: int, secret: bytearray, descriptor: dict, authenticator: str) -> dict:
    """Authenticate exactly one pinned, verity-enforced file; never authorize writes."""
    before = regular(fd)
    first = measure(fd)
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(os.dup(fd), 'rb') as source:
        result = recovery_backup_auth.verify(source, secret, descriptor, authenticator)
    after = regular(fd)
    release.require(
        (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        and measure(fd) == first
        and result.get('authorized_to_restore') is False,
        'Immutable backup changed during authentication.',
    )
    os.lseek(fd, 0, os.SEEK_SET)
    return {
        'schema': 1,
        'scope': 'immutable-backup-observation',
        'measurement_sha256': first.hex(),
        'authorized_to_restore': False,
    }
