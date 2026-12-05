"""Read directory health records and the validity of configured trust anchors."""

import pwd
import time
from pathlib import Path

from lanrith.runtime.records import decode, exact, read

MAX_DIRECTORY_ENDPOINTS = 8


MANIFEST = Path('/usr/share/lanrith/directory-health.json')

OBSERVATION = Path('/run/lanrith-directory-health/health.json')

FIELDS = {
    'schema',
    'boot_id',
    'observed_monotonic_ns',
    'observed_timestamp_seconds',
    'tls_verified',
    'endpoints_total',
    'endpoints_verified',
    'certificate_not_after_seconds',
}


class DirectoryHealthError(ValueError):
    """The immutable transport contract or bounded observation differs."""


def require(condition: object) -> None:
    """Reject a directory probe input or observation that fails its contract."""
    if not condition:
        msg = 'Directory health contract differs.'
        raise DirectoryHealthError(msg)


def load(path: Path = MANIFEST, *, owner: int = 0) -> dict:
    """Read the configured directory probe targets and transport policy."""
    return decode(read(path, 16 * 1024, owner=owner), 16 * 1024)


def remaining(deadline: float) -> float:
    """Return the time left on the shared directory probe deadline."""
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        msg = 'Directory TLS deadline elapsed.'
        raise TimeoutError(msg)
    return seconds


def read_observation(
    path: Path = OBSERVATION,
    *,
    owner: int | None = None,
    now: int | None = None,
    boot_id: str | None = None,
) -> dict:
    """Validate a published directory observation before returning it."""
    owner = pwd.getpwnam('lanrith-directory-health').pw_uid if owner is None else owner
    value = exact(decode(read(path, 4096, owner=owner), 4096), FIELDS, 'Directory observation')
    boot_id = (
        Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot_id is None else boot_id
    )
    now = time.monotonic_ns() if now is None else now
    require(
        type(value['schema']) is int
        and value['schema'] == 1
        and value['boot_id'] == boot_id
        and type(value['tls_verified']) is bool
        and all(
            type(value[k]) is int and 0 <= value[k] < 2**63
            for k in (
                'observed_monotonic_ns',
                'observed_timestamp_seconds',
                'endpoints_total',
                'endpoints_verified',
                'certificate_not_after_seconds',
            )
        )
        and 0 <= now - value['observed_monotonic_ns'] <= 90 * 10**9
        and 1 <= value['endpoints_total'] <= MAX_DIRECTORY_ENDPOINTS
        and 0 <= value['endpoints_verified'] <= value['endpoints_total']
        and value['tls_verified'] == (value['endpoints_total'] == value['endpoints_verified'])
        and (
            value['certificate_not_after_seconds'] > 0
            if value['tls_verified']
            else value['certificate_not_after_seconds'] == 0
        )
    )
    return value
