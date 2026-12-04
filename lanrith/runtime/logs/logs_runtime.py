"""Stage log credentials and supervise the compiled exporter component graph."""

import argparse
import contextlib
import grp
import http.client
import ipaddress as ip
import json
import math
import os
import pwd
import re
import signal
import socket
import stat
import subprocess
import tempfile
import time
import uuid
from collections.abc import Sequence
from contextlib import suppress
from http import HTTPStatus
from pathlib import Path
from types import FrameType
from typing import TypedDict, Unpack
from urllib.parse import urlsplit

from lanrith.runtime.credentials.systemd_credential import read as read_credential
from lanrith.runtime.policy.policy_runtime import decode, exact, read

MAX_GRAPH_COMPONENTS = 4096


MIN_OBSERVER_ID = 100
MAX_OBSERVER_ID = 59_999
MAX_DNS_NAME_LENGTH = 253
MAX_USERNAME_LENGTH = 64
MAX_CREDENTIAL_BYTES = 4096
MAX_OBSERVATION_FILES = 8
QUEUE_CAPACITY_BYTES = 67_108_864
MAX_OBSERVATION_BYTES = 4096


MANIFEST = Path('/usr/share/lanrith/logs.json')
RUNTIME = Path('/run/lanrith-logs')
LOCAL = Path('/run/lanrith-log-observations')
NAME = re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')
ALLOY = (
    '/usr/bin/alloy',
    'run',
    '--stability.level=public-preview',
    '--disable-reporting',
    '--server.http.listen-addr=127.0.0.1:12345',
    '--storage.path=/var/lib/lanrith-alloy/state',
    '/etc/alloy/config.alloy',
)
GRAPH = re.compile(
    r'alloy_component_controller_running_components\{controller_id="",'
    r'controller_path="/",health_type="([a-z_]+)"\} ([^\s]+)\Z'
)
EVALUATING = re.compile(
    r'alloy_component_controller_evaluating\{controller_id="",'
    r'controller_path="/"\} ([^\s]+)\Z'
)
OBSERVATION = RUNTIME / 'health.json'
COUNTERS = {
    'queue_capacity_bytes': 'otelcol_exporter_queue_capacity',
    'queue_size_bytes': 'otelcol_exporter_queue_size',
    'enqueue_failed_records': 'otelcol_exporter_enqueue_failed_log_records_total',
    'send_failed_records': 'otelcol_exporter_send_failed_log_records_total',
}
LOCAL_COUNTERS = {
    'local_sent_records': 'otelcol_exporter_sent_log_records_total',
    'local_failed_records': 'otelcol_exporter_send_failed_log_records_total',
}


class LogsRuntimeError(ValueError):
    """The compiled delivery contract or protected credential differs."""


def load(path: Path = MANIFEST, *, owner: int = 0) -> dict:
    """Read and validate the installed log delivery manifest."""
    return validate_manifest(decode(read(path, 64 * 1024, owner=owner), 64 * 1024))


def validate_manifest(value: dict) -> dict:
    """Check log destinations, credentials and observer limits."""
    if not isinstance(value, dict):
        msg = 'Log delivery contract differs.'
        raise LogsRuntimeError(msg)
    mode = value.get('authentication', 'basic')
    if mode not in ('none', 'basic'):
        msg = 'Log authentication mode differs.'
        raise LogsRuntimeError(msg)
    auth_fields = {'username', 'credential_name'} if mode == 'basic' else set()
    value = exact(
        value,
        {'schema_version', 'endpoint', 'target', 'source', 'tls_server_name'}
        | auth_fields
        | ({'authentication'} if 'authentication' in value else set())
        | ({'observer'} if 'observer' in value else set()),
        'logs runtime',
    )
    if 'observer' in value:
        observer = exact(value['observer'], {'user', 'uid', 'gid'}, 'Log observer')
        if (
            not isinstance(observer['user'], str)
            or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', observer['user'])
            or any(
                type(observer[key]) is not int
                or not MIN_OBSERVER_ID <= observer[key] <= MAX_OBSERVER_ID
                for key in ('uid', 'gid')
            )
        ):
            msg = 'Log observer identity differs.'
            raise LogsRuntimeError(msg)
    try:
        target = ip.ip_address(value['target'])
        source = ip.ip_address(value['source'])
        parsed = urlsplit(value['endpoint'])
    except (TypeError, ValueError) as error:
        msg = 'Log delivery address differs.'
        raise LogsRuntimeError(msg) from error
    if (
        type(value['schema_version']) is not int
        or value['schema_version'] != 1
        or parsed.scheme != 'https'
        or parsed.hostname != str(target)
        or parsed.port not in (None, 443)
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or target.version != source.version
        or not isinstance(value['tls_server_name'], str)
        or not 1 <= len(value['tls_server_name']) <= MAX_DNS_NAME_LENGTH
    ):
        msg = 'Log delivery contract differs.'
        raise LogsRuntimeError(msg)
    if mode == 'basic' and (
        not isinstance(value['username'], str)
        or not 1 <= len(value['username']) <= MAX_USERNAME_LENGTH
        or not isinstance(value['credential_name'], str)
        or not NAME.fullmatch(value['credential_name'])
    ):
        msg = 'Log authentication contract differs.'
        raise LogsRuntimeError(msg)
    return value


def credential(name: str) -> bytes:
    """Read a private credential for the log delivery service."""
    root = os.environ.get('CREDENTIALS_DIRECTORY')
    if not root or '/' in name or name in ('', '.', '..'):
        msg = 'Log credential transport differs.'
        raise LogsRuntimeError(msg)
    raw = read_credential(Path(root) / name, 4097, pwd.getpwnam('alloy').pw_uid)
    if raw.endswith(b'\n'):
        raw = raw[:-1]
    if not 1 <= len(raw) <= MAX_CREDENTIAL_BYTES or b'\x00' in raw or b'\n' in raw or b'\r' in raw:
        msg = 'Log credential value differs.'
        raise LogsRuntimeError(msg)
    return raw


def write(path: Path, data: bytes, uid: int, gid: int) -> None:
    """Atomically stage data with the requested service ownership."""
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    temporary = Path(temporary)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), 0o400)
            os.fchown(stream.fileno(), uid, gid)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        Path(temporary).replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def stage(path: Path = MANIFEST) -> None:
    """Materialize receiver configuration and credentials for the log pipeline."""
    if os.getuid() != 0 or os.geteuid() != 0:
        msg = 'Log credential staging requires root.'
        raise LogsRuntimeError(msg)
    policy = load(path)
    account = __import__('pwd').getpwnam('alloy')
    group = grp.getgrnam('alloy')
    info = RUNTIME.lstat()
    if not stat.S_ISDIR(info.st_mode):
        msg = 'Log runtime directory differs.'
        raise LogsRuntimeError(msg)
    os.chown(RUNTIME, account.pw_uid, group.gr_gid)
    Path(RUNTIME).chmod(0o750)
    if 'observer' in policy:
        prepare_local(policy['observer'], account)
    if policy.get('authentication', 'basic') == 'basic':
        write(
            RUNTIME / 'password',
            credential(policy['credential_name']),
            account.pw_uid,
            group.gr_gid,
        )
    else:
        (RUNTIME / 'password').unlink(missing_ok=True)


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


def read_observation(
    path: Path = OBSERVATION,
    *,
    owner: int | None = None,
    now: int | None = None,
    boot_id: str | None = None,
) -> dict:
    """Read a published log health record and validate its bounds."""
    owner = pwd.getpwnam('alloy').pw_uid if owner is None else owner
    boot_id = (
        Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot_id is None else boot_id
    )
    value = decode(read(path, 4096, owner=owner), 4096)
    fields = (
        set(LOCAL_COUNTERS)
        if isinstance(value, dict) and set(value) & LOCAL_COUNTERS.keys()
        else set()
    )
    epoch = {'producer_epoch'} if isinstance(value, dict) and 'producer_epoch' in value else set()
    value = exact(
        value,
        {'schema', 'boot_id', 'observed_monotonic_ns', *COUNTERS, *fields, *epoch},
        'Log observation',
    )
    if epoch and (
        not fields
        or not isinstance(value['producer_epoch'], str)
        or re.fullmatch(r'[a-f0-9]{32}', value['producer_epoch']) is None
    ):
        msg = 'Local log producer epoch differs.'
        raise LogsRuntimeError(msg)
    # A concurrent atomic publication can be newer than a clock sampled before
    # opening the file. Compare against the time after this snapshot was read.
    now = time.monotonic_ns() if now is None else now
    if (
        type(value['schema']) is not int
        or value['schema'] != 1
        or value['boot_id'] != boot_id
        or type(value['observed_monotonic_ns']) is not int
        or value['observed_monotonic_ns'] < 0
        or not 0 <= now - value['observed_monotonic_ns'] <= 15 * 10**9
        or not all(
            type(value[key]) is int and 0 <= value[key] < 2**63 for key in {*COUNTERS, *fields}
        )
        or value['queue_capacity_bytes'] != QUEUE_CAPACITY_BYTES
        or value['queue_size_bytes'] > value['queue_capacity_bytes']
    ):
        msg = 'Log observation is stale or differs from the compiled queue.'
        raise LogsRuntimeError(msg)
    return value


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


def _stop_collector(child: subprocess.Popen | None) -> None:
    if child is None or child.poll() is not None:
        return
    child.terminate()
    try:
        child.wait(timeout=10)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=2)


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


def supervise(
    command: Sequence[str] = ALLOY,
    *,
    local: bool = False,
    authentication: str = 'basic',
    **options: Unpack[SupervisionOptions],
) -> None:
    """Launch the collector and supervise its lifecycle and health."""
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
    child = None
    epoch = uuid.uuid4().hex if local else None
    try:
        environment = {
            key: value
            for key, value in os.environ.items()
            if key not in ('NOTIFY_SOCKET', 'WATCHDOG_PID', 'WATCHDOG_USEC')
        }
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, env=environment)
        deadline = time.monotonic() + startup_seconds
        ready = False
        while not stopping:
            if child.poll() is not None:
                msg = 'Log exporter exited.'
                raise LogsRuntimeError(msg)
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
        try:
            _stop_collector(child)
        finally:
            for name, handler in previous.items():
                signal.signal(name, handler)


def main(arguments: Sequence[str] | None = None) -> int:
    """Run credential setup, supervision or observation for the installed log exporter."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('stage', 'run'))
    args = parser.parse_args(arguments)
    try:
        if args.operation == 'stage':
            stage()
        else:
            policy = load()
            supervise(
                local='observer' in policy, authentication=policy.get('authentication', 'basic')
            )
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(
            'logs-runtime: ' + type(error).__name__ + '; delivery remains closed',
            file=os.sys.stderr,
        )
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
