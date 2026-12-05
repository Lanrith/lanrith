"""Bounded reads of protected device records."""

import json
import os
import stat
from collections.abc import Collection, Iterable
from pathlib import Path


class PolicyRuntimeError(ValueError):
    """A fixed runtime prerequisite is absent or differs from the image policy."""


def unique(pairs: Iterable[tuple[str, object]]) -> dict:
    """Build a JSON object while rejecting duplicate field names."""
    value = {}
    for key, item in pairs:
        if key in value:
            msg = 'Duplicate JSON field.'
            raise PolicyRuntimeError(msg)
        value[key] = item
    return value


def decode(data: bytes, maximum: int) -> object:
    """Decode a bounded JSON document supplied to the policy runtime."""
    if not isinstance(data, bytes) or not 0 < len(data) <= maximum:
        msg = 'Runtime document exceeds its boundary.'
        raise PolicyRuntimeError(msg)
    try:
        return json.loads(data, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError) as error:
        msg = 'Runtime document is invalid.'
        raise PolicyRuntimeError(msg) from error


def read(path: Path, maximum: int, *, owner: int = 0, private: bool = False) -> bytes:
    """Read a bounded policy file after validating its owner and required permissions."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        allowed = (0o400, 0o600) if private else tuple(range(0o400, 0o645))
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != owner
            or before.st_nlink != 1
            or before.st_size <= 0
            or before.st_size > maximum
            or (private and stat.S_IMODE(before.st_mode) not in allowed)
            or (not private and stat.S_IMODE(before.st_mode) & 0o022)
        ):
            msg = 'Runtime input metadata differs.'
            raise PolicyRuntimeError(msg)
        value = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        if len(value) != before.st_size or (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            msg = 'Runtime input changed while being read.'
            raise PolicyRuntimeError(msg)
        return value


def exact(value: object, keys: Collection[str], label: str) -> dict:
    """Require the runtime record to have exactly the specified fields."""
    if not isinstance(value, dict) or set(value) != set(keys):
        raise PolicyRuntimeError(label + ' structure differs.')
    return value
