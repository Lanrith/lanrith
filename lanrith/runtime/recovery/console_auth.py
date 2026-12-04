"""Physical terminal authentication shared by signed recovery environments."""

import hashlib
import hmac
import re
import stat
import termios
from pathlib import Path
from typing import BinaryIO, TextIO

from lanrith.contracts.release import release

MAX_PASSPHRASE_BYTES = 512
MAX_PASSPHRASE_LINE_BYTES = 513

HASH = re.compile(r'scrypt:32768:8:1:([0-9a-f]{32}):([0-9a-f]{64})\n?\Z')


def protected_file(path: Path, maximum: int, *, private: bool) -> bytes:
    """Read a bounded root-owned file with the requested privacy checks."""
    info = path.lstat()
    release.require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and info.st_nlink == 1
        and not info.st_mode & (0o077 if private else 0o022),
        'Unsafe recovery console input.',
    )
    return release.read(path, maximum)


def verify_secret(secret: bytes | bytearray, stored: str) -> bool:
    """Compare the supplied recovery passphrase with the stored scrypt digest."""
    match = HASH.fullmatch(stored)
    if (
        match is None
        or not isinstance(secret, bytearray)
        or not 1 <= len(secret) <= MAX_PASSPHRASE_BYTES
        or b'\0' in secret
    ):
        return False
    try:
        actual = hashlib.scrypt(
            secret,
            salt=bytes.fromhex(match[1]),
            n=32768,
            r=8,
            p=1,
            dklen=32,
            maxmem=64 * 1024 * 1024,
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(actual, bytes.fromhex(match[2]))


def secret_from_tty(
    stream: BinaryIO, output: TextIO, *, prompt: str = 'Recovery passphrase: '
) -> bytearray:
    """Read a bounded secret with echo disabled; never log or pass it as an argument."""
    descriptor = stream.fileno()
    saved = termios.tcgetattr(descriptor)
    changed = list(saved)
    changed[3] &= ~termios.ECHO
    try:
        termios.tcsetattr(descriptor, termios.TCSAFLUSH, changed)
        release.require(
            prompt in ('Recovery passphrase: ', 'Offline recovery key: '),
            'Invalid recovery prompt.',
        )
        output.write(prompt)
        output.flush()
        data = stream.readline(514)
    finally:
        termios.tcsetattr(descriptor, termios.TCSAFLUSH, saved)
        output.write('\n')
        output.flush()
    if (
        not isinstance(data, bytes)
        or not data.endswith(b'\n')
        or len(data) > MAX_PASSPHRASE_LINE_BYTES
    ):
        return bytearray()
    return bytearray(data.rstrip(b'\r\n'))
