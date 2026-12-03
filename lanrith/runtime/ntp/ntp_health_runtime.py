"""Observe Chrony as its service identity without exposing its control socket."""

import json
import os
import pwd
import stat
import sys
import time
from pathlib import Path

from lanrith.runtime.metrics import router_metrics_runtime
from lanrith.runtime.policy.policy_runtime import decode, exact, read

OUTPUT = Path('/run/lanrith-ntp-health/health.json')
CONTROL = Path('/run/chrony/chronyd.sock')
NAMESPACE = Path('/run/netns/lanrith-services')
HEALTH_SCHEMA = 2
MAX_OBSERVATION_BYTES = 4096
OBSERVATION_MODE = 0o640

FIELDS = {
    'schema',
    'boot_id',
    'network_namespace_inode',
    'observed_monotonic_ns',
    'observed_timestamp_seconds',
    'query_success',
    'synchronised',
}


class NtpHealthError(ValueError):
    """An NTP observation is unavailable or outside its fixed boundary."""


def require(condition: object) -> None:
    """Reject an inconsistent or unavailable NTP health observation."""
    if not condition:
        msg = 'NTP health contract differs.'
        raise NtpHealthError(msg)


def private_directory(path: Path, uid: int, gid: int, mode: int) -> None:
    """Check the runtime directory ownership and permissions before using its contents."""
    info = path.lstat()
    require(
        path.resolve() == path
        and stat.S_ISDIR(info.st_mode)
        and info.st_uid == uid
        and info.st_gid == gid
        and stat.S_IMODE(info.st_mode) == mode
    )


def boot_id() -> str:
    """Read the kernel boot identifier used to detect stale observations."""
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def probe() -> dict:
    """Read Chrony tracking data and bind the result to this boot and network namespace."""
    account = pwd.getpwnam('_chrony')
    boot, namespace = boot_id(), Path('/proc/self/ns/net').stat().st_ino
    require(namespace == NAMESPACE.stat().st_ino)
    succeeded = False
    try:
        private_directory(CONTROL.parent, account.pw_uid, account.pw_gid, 0o700)
        before = CONTROL.lstat()
        require(
            stat.S_ISSOCK(before.st_mode)
            and before.st_uid == account.pw_uid
            and before.st_gid == account.pw_gid
            and not before.st_mode & 0o022
        )
        row = router_metrics_runtime.command(
            ['/usr/bin/chronyc', '-h', str(CONTROL), '-n', '-c', 'tracking'],
            time.monotonic() + 2,
            limit=4096,
        )
        measurements = router_metrics_runtime.tracking_measurements(row)
        after = CONTROL.lstat()
        require(
            (before.st_dev, before.st_ino, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_ctime_ns)
        )
        succeeded = True
    except (OSError, ValueError, KeyError, TypeError):
        measurements = {
            'synchronised': False,
            'reference_timestamp_seconds': None,
            'clock_error_bound_seconds': None,
        }
    require(boot == boot_id() and namespace == NAMESPACE.stat().st_ino)
    return {
        'schema': HEALTH_SCHEMA,
        'boot_id': boot,
        'network_namespace_inode': namespace,
        'observed_monotonic_ns': time.monotonic_ns(),
        'observed_timestamp_seconds': int(time.time()),
        'query_success': succeeded,
        **measurements,
    }


def publish(value: dict, path: Path = OUTPUT) -> None:
    """Atomically publish a bounded observation for the host metrics reader."""
    account = pwd.getpwnam('_chrony')
    private_directory(path.parent, account.pw_uid, account.pw_gid, 0o750)
    data = json.dumps(value, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
    require(len(data) <= MAX_OBSERVATION_BYTES)
    # A single systemd oneshot serializes this producer. A fixed temporary name
    # bounds debris even if the process is killed before its atomic rename.
    temporary = path.with_name('.health.json.tmp')
    for candidate in (path, temporary):
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            continue
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == account.pw_uid
            and info.st_gid == account.pw_gid
            and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) in (0o600, OBSERVATION_MODE)
        )
    temporary.unlink(missing_ok=True)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), OBSERVATION_MODE)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def read_observation(
    path: Path = OUTPUT,
    *,
    now: int | None = None,
    boot: str | None = None,
    namespace: int | None = None,
) -> dict:
    """Read a fresh observation for the expected boot and network namespace."""
    account = pwd.getpwnam('_chrony')
    private_directory(path.parent, account.pw_uid, account.pw_gid, 0o750)
    info = path.lstat()
    require(info.st_gid == account.pw_gid and stat.S_IMODE(info.st_mode) == OBSERVATION_MODE)
    value = decode(read(path, MAX_OBSERVATION_BYTES, owner=account.pw_uid), MAX_OBSERVATION_BYTES)
    require(
        isinstance(value, dict)
        and type(value.get('schema')) is int
        and value['schema'] in (1, HEALTH_SCHEMA)
    )
    fields = (
        FIELDS
        if value['schema'] == 1
        else FIELDS | {'reference_timestamp_seconds', 'clock_error_bound_seconds'}
    )
    exact(value, fields, 'NTP observation')
    if value['schema'] == HEALTH_SCHEMA:
        reference, error = value['reference_timestamp_seconds'], value['clock_error_bound_seconds']
        if reference is not None or error is not None:
            require(
                value['synchronised'] is True
                and type(reference) in (int, float)
                and 0 < reference <= sys.float_info.max
                and type(error) in (int, float)
                and 0 <= error <= sys.float_info.max
            )
    boot = boot_id() if boot is None else boot
    namespace = NAMESPACE.stat().st_ino if namespace is None else namespace
    now = time.monotonic_ns() if now is None else now
    require(
        value['boot_id'] == boot
        and type(value['query_success']) is bool
        and type(value['synchronised']) is bool
        and (value['query_success'] or not value['synchronised'])
        and all(
            type(value[key]) is int and 0 < value[key] < 2**63
            for key in (
                'observed_monotonic_ns',
                'observed_timestamp_seconds',
                'network_namespace_inode',
            )
        )
        and value['network_namespace_inode'] == namespace
        and 0 <= now - value['observed_monotonic_ns'] <= 90 * 10**9
        and value['observed_timestamp_seconds'] <= time.time() + 5
    )
    return value


def main() -> int:
    """Publish one observation under the configured Chrony identity."""
    try:
        account = pwd.getpwnam('_chrony')
        require(
            os.getuid() == os.geteuid() == account.pw_uid != 0
            and os.getgid() == os.getegid() == account.pw_gid
            and len(sys.argv) == 1
        )
        publish(probe())
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.stderr.write(f'ntp-health: {type(error).__name__}; observation unavailable\n')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
