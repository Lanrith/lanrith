"""Supervise the compiled exporter component graph."""

import argparse
import contextlib
import http.client
import json
import math
import os
import pwd
import re
import signal
import socket
import stat
import tempfile
import time
import uuid
from collections.abc import Sequence
from contextlib import suppress
from http import HTTPStatus
from pathlib import Path
from types import FrameType
from typing import TypedDict, Unpack

from lanrith.runtime.observations.log_health import (
    COUNTERS,
    LOCAL_COUNTERS,
    OBSERVATION,
    QUEUE_CAPACITY_BYTES,
    LogsRuntimeError,
    read_observation,
)
from lanrith.runtime.records import decode, read

__all__ = ['read_observation']

MAX_GRAPH_COMPONENTS = 4096


MAX_OBSERVATION_FILES = 8
MAX_OBSERVATION_BYTES = 4096


MANIFEST = Path('/usr/share/lanrith/logs.json')
LOCAL = Path('/run/lanrith-log-observations')
GRAPH = re.compile(
    r'alloy_component_controller_running_components\{controller_id="",'
    r'controller_path="/",health_type="([a-z_]+)"\} ([^\s]+)\Z'
)
EVALUATING = re.compile(
    r'alloy_component_controller_evaluating\{controller_id="",'
    r'controller_path="/"\} ([^\s]+)\Z'
)


def load(path: Path = MANIFEST, *, owner: int = 0) -> dict:
    """Read the compiler-validated log delivery manifest."""
    return decode(read(path, 64 * 1024, owner=owner), 64 * 1024)


def _observation_names(directory_fd: int) -> list[str]:
    with os.scandir(directory_fd) as entries:
        return [entry.name for entry in entries]


def _claim_observation_directory(
    descriptor: int, account: pwd.struct_passwd, observer: dict
) -> None:
    info = os.fstat(descriptor)
    # Recover only an empty, unpublished directory left between mkdir and
    # chown. An existing root-owned nonempty/unexpected path is not adopted.
    if info.st_uid == 0 and account.pw_uid != 0:
        if (
            info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != stat.S_IRWXU
            or _observation_names(descriptor)
        ):
            msg = 'Unpublished log observation directory differs.'
            raise LogsRuntimeError(msg)
        os.fchown(descriptor, account.pw_uid, account.pw_gid)
        info = os.fstat(descriptor)
    if (
        info.st_uid != account.pw_uid
        or info.st_gid not in (account.pw_gid, observer['gid'])
        or info.st_mode & 0o027
    ):
        msg = 'Log observation directory differs.'
        raise LogsRuntimeError(msg)


def _prepare_observation_files(descriptor: int, account: pwd.struct_passwd, gid: int) -> None:
    entries = _observation_names(descriptor)
    if len(entries) > MAX_OBSERVATION_FILES:
        msg = 'Log observation inventory exceeds its bound.'
        raise LogsRuntimeError(msg)
    for name in entries:
        temporary = re.fullmatch(r'\.health\.[a-z0-9_]{8}', name) is not None
        if (
            not temporary
            and name != 'health.json'
            and not re.fullmatch(
                r'events(?:-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{3})?\.jsonl', name
            )
        ):
            msg = 'Log observation filename differs.'
            raise LogsRuntimeError(msg)
        file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        try:
            current = os.fstat(file)
            if (
                not stat.S_ISREG(current.st_mode)
                or current.st_uid != account.pw_uid
                or current.st_nlink != 1
                or current.st_mode & 0o022
                or current.st_size > (4096 if name == 'health.json' or temporary else 1024 * 1024)
            ):
                msg = 'Log observation file differs.'
                raise LogsRuntimeError(msg)
            if temporary:
                os.unlink(name, dir_fd=descriptor)
            else:
                os.fchown(file, account.pw_uid, gid)
                os.fchmod(file, 0o640)
        finally:
            os.close(file)


def prepare_local(observer: dict, account: pwd.struct_passwd, path: Path = LOCAL) -> None:
    """Keep the optional reader out of the credential group and all write paths.

    Root prepares this separate fixed directory: systemd must not reset its
    reader group between pre-start and the main command. A missing/reassigned reader
    closes only read access; the exporter can continue writing private metadata.
    Existing aliases or unexpected files are never repaired or followed.
    """
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            msg = 'Log observation ancestor differs.'
            raise LogsRuntimeError(msg)
    with contextlib.suppress(FileExistsError):
        path.mkdir(mode=0o700)
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _claim_observation_directory(descriptor, account, observer)
        try:
            reader = pwd.getpwnam(observer['user'])
            admitted = (reader.pw_uid, reader.pw_gid) == (observer['uid'], observer['gid'])
        except KeyError:
            admitted = False
        gid = observer['gid'] if admitted else account.pw_gid
        _prepare_observation_files(descriptor, account, gid)
        os.fchown(descriptor, account.pw_uid, gid)
        os.fchmod(descriptor, 0o2750 if admitted else 0o2700)
    finally:
        os.close(descriptor)


def pipeline_healthy(text: str, *, minimum_components: int = 9) -> bool:
    """Alloy's HTTP health endpoints also succeed for an exited exporter.

    Require the complete selected graph, no evaluation in
    progress, and no failed/unknown/exited component. Extra admitted components
    must also be healthy; metrics from nested controllers cannot substitute.
    """
    counts = {}
    evaluating = []
    try:
        for line in text.splitlines():
            if match := GRAPH.fullmatch(line):
                name, number = match.groups()
                value = float(number)
                if (
                    name in counts
                    or not math.isfinite(value)
                    or not value.is_integer()
                    or not 0 <= value <= MAX_GRAPH_COMPONENTS
                ):
                    return False
                counts[name] = int(value)
            elif match := EVALUATING.fullmatch(line):
                evaluating.append(float(match[1]))
        return (
            evaluating == [0]
            and counts.get('healthy', 0) >= minimum_components
            and all(number == 0 for name, number in counts.items() if name != 'healthy')
        )
    except (ValueError, OverflowError):
        return False


def health(*, local: bool = False, minimum_components: int = 9) -> dict:
    """Query the local log service and check its readiness response."""
    # A transient transport error gets one retry before publishing any observation.
    try:
        return _scrape_health(local=local, minimum_components=minimum_components)
    except (OSError, http.client.HTTPException):
        pass

    try:
        return _scrape_health(local=local, minimum_components=minimum_components)
    except (OSError, http.client.HTTPException) as error:
        msg = 'Log component graph is unavailable.'
        raise LogsRuntimeError(msg) from error


def _scrape_health(*, local: bool, minimum_components: int) -> dict:
    connection = http.client.HTTPConnection('127.0.0.1', 12345, timeout=5)
    try:
        connection.request('GET', '/metrics', headers={'Connection': 'close'})
        response = connection.getresponse()
        data = response.read(1024 * 1024 + 1)
        if response.status != HTTPStatus.OK or len(data) > 1024 * 1024:
            msg = 'Log component graph is not healthy.'
            raise LogsRuntimeError(msg)
        metrics = data.decode('ascii')
        if not pipeline_healthy(metrics, minimum_components=minimum_components):
            msg = 'Log component graph is not healthy.'
            raise LogsRuntimeError(msg)
        return observation(metrics, local=local)
    except UnicodeError as error:
        msg = 'Log component metrics are malformed.'
        raise LogsRuntimeError(msg) from error
    finally:
        connection.close()


def _metric_value(line: str, message: str) -> int:
    try:
        number = float(line.rsplit(' ', 1)[1])
    except (ValueError, IndexError) as error:
        raise LogsRuntimeError(message) from error
    if not math.isfinite(number) or not number.is_integer() or not 0 <= number < 2**63:
        raise LogsRuntimeError(message)
    return int(number)


def _local_counters(text: str) -> dict[str, int]:
    values = {}
    for field, metric in LOCAL_COUNTERS.items():
        numbers = [
            _metric_value(line, 'Local log metric differs.')
            for line in text.splitlines()
            if (
                line.startswith(metric + '{')
                and 'component_id="otelcol.exporter.file.router_observations"' in line
            )
        ]

        if len(numbers) > 1:
            msg = 'Local log metric series differs.'
            raise LogsRuntimeError(msg)
        # Exporter counters are created on the first successful/failed send.
        values[field] = numbers[0] if numbers else 0
    return values


def observation(text: str, *, local: bool = False) -> dict:
    """Convert the local pipeline metrics into a boot-bound health observation."""
    values = {}
    for field, metric in COUNTERS.items():
        numbers = [
            _metric_value(line, 'Log metric value differs.')
            for line in text.splitlines()
            if (
                line.startswith(metric + '{')
                and 'component_id="otelcol.exporter.otlphttp.router"' in line
                and ('data_type="logs"' in line or 'data_type=' not in line)
            )
        ]

        # Counters appear on the first event. Queue gauges must always exist.
        if len(numbers) > 1 or (field.startswith('queue_') and not numbers):
            msg = 'Log metric series differs.'
            raise LogsRuntimeError(msg)
        values[field] = numbers[0] if numbers else 0
    if (
        values['queue_capacity_bytes'] != QUEUE_CAPACITY_BYTES
        or values['queue_size_bytes'] > values['queue_capacity_bytes']
    ):
        msg = 'Log queue bounds differ.'
        raise LogsRuntimeError(msg)
    if local:
        values.update(_local_counters(text))
    return {
        'schema': 1,
        'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'observed_monotonic_ns': time.monotonic_ns(),
        **values,
    }


def publish_observation(value: dict, path: Path = OBSERVATION) -> None:
    """Write a log health observation to its private destination."""
    data = json.dumps(value, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
    if len(data) > MAX_OBSERVATION_BYTES:
        msg = 'Log observation exceeds its bound.'
        raise LogsRuntimeError(msg)
    descriptor, temporary = tempfile.mkstemp(prefix='.health.', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o640)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        Path(temporary).replace(path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def notify(message: str) -> None:
    """Send a readiness or status notification to the service manager."""
    address = os.environ.get('NOTIFY_SOCKET')
    if address:
        if address.startswith('@'):
            address = '\0' + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as stream:
            stream.sendto(message.encode('ascii'), address)


class SupervisionOptions(TypedDict, total=False):
    """Timing and output overrides for the collector watchdog."""

    startup_seconds: int
    interval: int
    observation_path: Path


def _publish_health(minimum_components: int, observation_path: Path, epoch: str | None) -> None:
    value = health(local=epoch is not None, minimum_components=minimum_components)
    publish_observation(value, observation_path)
    if epoch is not None:
        # Remote delivery and its watchdog continue through a local filesystem fault.
        with suppress(OSError, LogsRuntimeError):
            publish_observation({**value, 'producer_epoch': epoch}, LOCAL / 'health.json')


def _component_count(authentication: str, *, local: bool) -> int:
    if authentication not in ('none', 'basic'):
        msg = 'Log authentication mode differs.'
        raise LogsRuntimeError(msg)
    return (9 if authentication == 'basic' else 7) + (3 if local else 0)


def observe(
    *,
    local: bool = False,
    authentication: str = 'basic',
    **options: Unpack[SupervisionOptions],
) -> None:
    """Observe the systemd-owned collector and publish its graph readiness."""
    if unknown := options.keys() - SupervisionOptions.__optional_keys__:
        msg = f'Unknown supervision options: {sorted(unknown)}'
        raise TypeError(msg)
    startup_seconds = options.get('startup_seconds', 60)
    interval = options.get('interval', 3)
    observation_path = options.get('observation_path', OBSERVATION)

    minimum_components = _component_count(authentication, local=local)
    stopping = False

    def stop(_signum: int, _frame: FrameType | None) -> None:
        nonlocal stopping
        stopping = True

    previous = {name: signal.signal(name, stop) for name in (signal.SIGTERM, signal.SIGINT)}
    epoch = uuid.uuid4().hex if local else None
    try:
        deadline = time.monotonic() + startup_seconds
        ready = False
        while not stopping:
            try:
                _publish_health(minimum_components, observation_path, epoch)
            except LogsRuntimeError:
                if ready or time.monotonic() >= deadline:
                    raise
            else:
                if not ready:
                    notify('READY=1')
                    ready = True
                notify('WATCHDOG=1')
            time.sleep(interval)
    finally:
        for name, handler in previous.items():
            signal.signal(name, handler)


def main(arguments: Sequence[str] | None = None) -> int:
    """Run supervision or observation for the installed log exporter."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('prepare-local', 'observe'))
    args = parser.parse_args(arguments)
    try:
        if args.operation == 'prepare-local':
            if os.geteuid() != 0:
                msg = 'Preparing log observation permissions requires root.'
                raise LogsRuntimeError(msg)
            prepare_local(load()['observer'], pwd.getpwnam('alloy'))
        else:
            policy = load()
            observe(
                local='observer' in policy, authentication=policy.get('authentication', 'basic')
            )
    except (OSError, KeyError, TypeError, ValueError) as error:
        print(
            'logs-runtime: ' + type(error).__name__ + '; delivery remains closed',
            file=os.sys.stderr,
        )
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
