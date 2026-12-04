#!/usr/bin/python3
"""Qualify timer, journal provenance and receiver freshness in a disposable offline PID 1 guest."""

import base64
import gzip
import itertools
import json
import os
import pwd
import runpy
import shutil
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import TypeVar

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))

from lanrith.build import assembly as build
from lanrith.contracts.release.release import canonical
from lanrith.runtime.dns.dns_metadata import varint
from lanrith.runtime.logs import logs_runtime
from lanrith.runtime.update import image_operation
from lanrith.runtime.update import operations as runtime
from tests.native.logs import heartbeat_writer
from tests.support.network.intent import minimal

_Result = TypeVar('_Result')


WIRE_LENGTH_DELIMITED = 2
OWNER_READ_MODE = 0o400
MIN_INITIAL_STREAMS = 2
MIN_RECOVERY_STREAMS = 3
MAX_HEARTBEAT_RUNTIME_SECONDS = 20
MIN_HEALTHY_INTERVAL_SECONDS = 50
MAX_HEALTHY_INTERVAL_SECONDS = 90
MAX_RECOVERY_INTERVAL_SECONDS = 180


WORK = Path('/run/heartbeat-fixture')
UNITS = Path('/etc/systemd/system')
UNIT = 'lanrith-telemetry-heartbeat.service'
TIMER = UNIT.replace('.service', '.timer')
STATIC = '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n'
CHECKER = ROOT / 'scripts/qualify/logs/check_heartbeat_receipts.py'


def run(*args: str | bytes | Path, ok: bool = True) -> subprocess.CompletedProcess:
    """Run a heartbeat fixture command and optionally require success."""
    result = subprocess.run(args, check=False, capture_output=True, text=True, timeout=100)
    if ok and result.returncode:
        raise AssertionError((args, result.returncode, result.stderr))
    return result


def until(check: Callable[[], _Result | None], timeout: float) -> _Result:
    """Wait for the heartbeat observation until the fixture deadline."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if result := check():
            return result
        time.sleep(0.5)
    msg = 'Fixture timed out'
    raise AssertionError(msg)


def fields(data: bytes, number: int) -> Iterator[int | bytes]:
    """Yield values of the selected field from the encoded heartbeat message."""
    # OTLP protobuf allows repeated KeyValues, ScopeLogs and LogRecords.
    offset = 0
    while offset < len(data):
        tag, offset = varint(data, offset)
        wire = tag & 7
        if wire == 0:
            value, offset = varint(data, offset)
        else:
            if wire == WIRE_LENGTH_DELIMITED:
                size, offset = varint(data, offset)
            else:
                size = {1: 8, 5: 4}[wire]
            if not (size <= len(data) - offset):
                raise AssertionError
            value = data[offset : offset + size]
            offset += size
        if tag >> 3 == number:
            yield value


def one(data: bytes, number: int) -> int | bytes:
    """Return the sole value of the requested message field."""
    (item,) = fields(data, number)
    return item


def attributes(message: bytes, number: int) -> dict:
    """Decode string attributes carried by the selected telemetry message field."""
    return {
        one(item, 1).decode(): one(one(item, 2), 1).decode() for item in fields(message, number)
    }


def received_streams(data: bytes) -> Iterator[dict]:
    """Extract the heartbeat unit's streams from the received telemetry payload."""
    for resource in fields(data, 1):
        labels = attributes(one(resource, 1), 1)
        if labels.get('unit') != UNIT:
            continue
        for scope in fields(resource, 2):
            for record in fields(scope, 2):
                body = one(one(record, 5), 1).decode()
                if '"event":"lanrith-heartbeat"' in body:
                    stamp = int.from_bytes(one(record, 1), 'little')
                    metadata = attributes(record, 6)
                    if metadata['journal_boot'] != json.loads(body)['boot_id'].replace('-', ''):
                        raise AssertionError
                    if metadata['journal_transport'] != 'stdout':
                        raise AssertionError
                    yield {'stream': {**labels, **metadata}, 'values': [[str(stamp), body]]}


def _check_guest() -> None:
    if not (os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd'):
        raise AssertionError
    if 'rdinit=/fixture-init' not in Path('/proc/cmdline').read_text().split():
        raise AssertionError
    if {i['ifname'] for i in json.loads(run('ip', '-j', 'link').stdout)} != {'lo'}:
        raise AssertionError
    if runtime.INSTALLED.exists():
        raise AssertionError


def _build_fixture(password: Path, target: str) -> tuple[str, Path]:
    value = minimal()
    value['credentials'] = {'ingest': {'file': str(password)}}
    value['observability'] = {
        'logs': {
            'enabled': True,
            'endpoint': 'https://' + target + '/otlp',
            'username': 'router',
            'credential': 'ingest',
            'tls_server_name': 'logs.example.test',
        }
    }
    base = WORK / 'base'
    base.touch()
    build.assembly(value, base, WORK / 'assembly', version='0.1.32', sequence=7)
    image = WORK / 'assembly/mkosi.extra'
    return value['hostname'], image


def _install_services(image: Path) -> dict:
    for name in (
        'usr/share/lanrith',
        'usr/lib/lanrith',
        'etc/alloy',
        'etc/systemd/system/alloy.service.d',
    ):
        shutil.copytree(image / name, '/' + name, dirs_exist_ok=True)
    for name in ('lanrith-runtime', 'lanrith-credentials'):
        shutil.copy2(image / 'usr/bin' / name, Path('/usr/bin') / name)
    for name in (UNIT, TIMER, 'lanrith-credential-log-password.service'):
        shutil.copy2(image / 'usr/lib/systemd/system' / name, UNITS / name)
    platform = Path('/opt/fixture-platform')
    shutil.copy2(platform / 'usr/lib/systemd/system/alloy.service', UNITS / 'alloy.service')
    Path('/usr/bin/alloy').unlink(missing_ok=True)
    Path('/usr/bin/alloy').symlink_to(platform / 'usr/bin/alloy')
    for unit in ('lanrith-services.service', 'nftables.service'):
        (UNITS / unit).write_text(STATIC)
    (UNITS / 'boot-complete.target').write_text(
        '[Unit]\nDescription=Fixture complete target\nDefaultDependencies=no\n'
    )
    accounts = WORK / 'accounts.conf'
    accounts.write_text('u alloy - "Fixture exporter" /\n')
    run('systemd-sysusers', str(accounts))
    installed = runtime.installed()
    state = Path(installed['state_directory'])
    state.mkdir(exist_ok=True, mode=0o700)
    state.chmod(0o700)
    Path('/var/lib/lanrith-alloy').mkdir(exist_ok=True)
    return installed


def _configure_route(image: Path, target: str) -> str:
    run('ip', 'link', 'set', 'lo', 'up')
    source = json.loads(logs_runtime.MANIFEST.read_bytes())['source']
    plane = json.loads((image / 'usr/share/lanrith/service-plane.json').read_bytes())
    (route,) = [r for r in plane['dependency_routes'] if r['to'] == target + '/32']
    if route['source'] != source:
        raise AssertionError
    for address in (source, target):
        run('ip', 'address', 'add', address + '/32', 'dev', 'lo')
    run(
        'ip', 'route', 'replace', 'local', route['to'], 'dev', 'lo', 'src', source, 'table', 'local'
    )
    run('ip', 'netns', 'attach', 'lanrith-services', '1')
    return source


def _configure_writer() -> None:
    Path('/var/log/journal').mkdir(exist_ok=True)
    run('systemd-tmpfiles', '--create', '--prefix=/var/log/journal')
    run('journalctl', '--flush')
    run(
        'openssl',
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '1',
        '-subj',
        '/CN=logs.example.test',
        '-addext',
        'subjectAltName=DNS:logs.example.test',
        '-keyout',
        WORK / 'key',
        '-out',
        WORK / 'ca.crt',
    )
    (UNITS / 'alloy.service.d/99-fixture.conf').write_text(
        '[Service]\nEnvironment=SSL_CERT_FILE=' + str(WORK / 'ca.crt') + '\n'
    )
    probe = UNITS / (UNIT + '.d')
    probe.mkdir()
    access = WORK / 'fixture.py'
    shutil.copyfile(heartbeat_writer.__file__, access)
    (probe / 'fixture.conf').write_text(
        '[Service]\nExecStartPre=/usr/bin/python3 ' + str(access) + ' access\n'
    )


def _collector(source: str, password: Path, streams: list[dict]) -> type[BaseHTTPRequestHandler]:
    auth = 'Basic ' + base64.b64encode(b'router:' + password.read_bytes()).decode()

    class Collector(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if not (self.client_address[0] == source and self.headers['Authorization'] == auth):
                raise AssertionError
            if not (
                self.path == '/otlp/v1/logs'
                and self.headers['Content-Type'] == 'application/x-protobuf'
            ):
                raise AssertionError
            data = self.rfile.read(int(self.headers['Content-Length']))
            if self.headers.get('Content-Encoding') == 'gzip':
                data = gzip.decompress(data)
            streams.extend(received_streams(data))
            self.send_response(200)
            self.send_header('Content-Type', 'application/x-protobuf')
            self.send_header('Content-Length', '0')
            self.end_headers()

        def log_message(self, *_: object) -> None:
            pass

    return Collector


def _accept_image(password: Path, installed: dict, streams: list[dict]) -> dict:
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', 'alloy.service', 'boot-complete.target')
    staged = logs_runtime.RUNTIME / 'password'
    if not (
        staged.read_bytes() == password.read_bytes()
        and staged.stat().st_mode & 0o777 == OWNER_READ_MODE
    ):
        raise AssertionError
    if staged.stat().st_uid != pwd.getpwnam('alloy').pw_uid:
        raise AssertionError
    selected = Path(installed['uki_name'])
    runtime.publish_boot(installed, selected)
    run('systemctl', 'start', TIMER)
    until(
        lambda: run('systemctl', 'show', UNIT, '-P', 'Result').stdout.strip() == 'exec-condition',
        85,
    )
    if streams:
        raise AssertionError
    image_operation.save_accepted(installed)
    runtime.publish_boot(installed, selected, accepted=True)
    status = runtime.status()
    (WORK / 'status.json').write_bytes(canonical(status))
    return status


def _check_overdue(streams: list[dict], checker_cli: list[str | Path]) -> None:
    (WORK / 'hold').touch()
    until(
        lambda: run('systemctl', 'show', UNIT, '-P', 'Result').stdout.strip() == 'timeout',
        105,
    )
    (WORK / 'hold').unlink()
    last = json.loads(streams[-1]['values'][0][1])['emitted_unix_ns']
    until(lambda: time.time_ns() > last + 90 * 10**9, 35)
    # Use the actual received records as an independent query client
    # would see them during silence. Replays and delayed input must
    # leave the alarm active until the timer emits again.
    alarm = run(*checker_cli, ok=False)
    if not (alarm.returncode == 1 and 'overdue' in alarm.stderr):
        raise AssertionError


def _reject_old_receipts(
    streams: list[dict], query: Callable[[], dict], evaluate: Callable[[dict, int], int]
) -> None:
    original = streams[-1]
    _, line = original['values'][0]
    event = json.loads(line)
    now = time.time_ns()
    delayed = {'stream': original['stream'], 'values': [[str(now), line]]}
    old_boot = {
        **event,
        'boot_id': '00000000-0000-0000-0000-000000000001',
        'emitted_unix_ns': now,
        'monotonic_ns': event['monotonic_ns'] + 1,
    }
    other = {
        'stream': {
            **original['stream'],
            'journal_boot': old_boot['boot_id'].replace('-', ''),
        },
        'values': [[str(now), json.dumps(old_boot)]],
    }
    for additions in ([], [original], [delayed], [other]):
        response = query()
        response['data']['result'].extend(additions)
        try:
            evaluate(response, now)
        except ValueError:
            pass
        else:
            msg = 'Silence or an unrelated record cleared the receiver alarm'
            raise AssertionError(msg)


def _verify_receipts(
    hostname: str, installed: dict, status: dict, streams: list[dict], image: Path
) -> None:
    checker = runpy.run_path(str(CHECKER))

    def query() -> dict:
        return {
            'status': 'success',
            'data': {'resultType': 'streams', 'result': streams.copy()},
        }

    def evaluate(response: dict, now: int) -> int:
        return checker['check'](hostname, installed, status, response, checker['Freshness'](now))

    until(lambda: len(streams) >= 1, 85)
    until(lambda: len(streams) >= MIN_INITIAL_STREAMS, 85)
    tick = evaluate(query(), time.time_ns())
    checker_cli = [
        sys.executable,
        CHECKER,
        '--image-root',
        image,
        '--status',
        WORK / 'status.json',
        WORK / 'range.json',
    ]
    (WORK / 'range.json').write_bytes(canonical(query()))
    run(*checker_cli)

    _check_overdue(streams, checker_cli)
    _reject_old_receipts(streams, query, evaluate)

    until(lambda: len(streams) >= MIN_RECOVERY_STREAMS, 60)
    if evaluate(query(), time.time_ns()) <= tick:
        raise AssertionError
    (WORK / 'range.json').write_bytes(canonical(query()))
    run(*checker_cli)
    until(lambda: run('systemctl', 'show', UNIT, '-P', 'SubState').stdout.strip() == 'dead', 8)
    if run('systemctl', 'show', UNIT, '-P', 'Result').stdout.strip() != 'success':
        raise AssertionError


def _verify_journal(streams: list[dict]) -> str:
    rows = [
        json.loads(row)
        for row in run(
            'journalctl', '-u', UNIT, '-b', '-o', 'json', '--no-pager'
        ).stdout.splitlines()
    ]
    writer_uid = ''
    for stream in streams:
        ((stamp, body),) = stream['values']
        (row,) = [row for row in rows if row.get('MESSAGE') == body]
        if not (
            row['_SYSTEMD_UNIT'] == UNIT
            and int(row['_UID'])
            not in (
                0,
                pwd.getpwnam('alloy').pw_uid,
            )
        ):
            raise AssertionError
        if int(stamp) != int(row['__REALTIME_TIMESTAMP']) * 1000:
            raise AssertionError
        writer_uid = row['_UID']
    return writer_uid


def _report_intervals(streams: list[dict], writer_uid: str) -> None:
    elapsed = {}
    for key in ('InactiveExitTimestampMonotonic', 'InactiveEnterTimestampMonotonic'):
        elapsed[key] = int(run('systemctl', 'show', UNIT, '-P', key).stdout.strip())
    duration = (
        elapsed['InactiveEnterTimestampMonotonic'] - elapsed['InactiveExitTimestampMonotonic']
    ) / 10**6
    if not 0 < duration < MAX_HEARTBEAT_RUNTIME_SECONDS:
        raise AssertionError
    ticks = [json.loads(stream['values'][0][1])['monotonic_ns'] for stream in streams]
    intervals = [
        round((later - earlier) / 10**9, 3) for earlier, later in itertools.pairwise(ticks)
    ]
    if not (
        MIN_HEALTHY_INTERVAL_SECONDS
        <= intervals[0]
        <= MAX_HEALTHY_INTERVAL_SECONDS
        < intervals[1]
        <= MAX_RECOVERY_INTERVAL_SECONDS
    ):
        raise AssertionError(intervals)
    sys.stdout.write(
        (
            json.dumps(
                {
                    'received': len(streams),
                    'writer_uid': writer_uid,
                    'normal_seconds': duration,
                    'emission_intervals_seconds': intervals,
                    'stop_timeout_seconds': 5,
                    'start_timeout_seconds': 20,
                    'overdue_seconds': 90,
                    'recovered': True,
                }
            )
        )
        + '\n'
    )
    sys.stdout.flush()


def qualify() -> None:
    """Check heartbeat generation and receipt through the installed logging pipeline."""
    _check_guest()
    WORK.mkdir()
    password = WORK / 'credential'
    password.write_bytes(b'disposable-heartbeat-qualification')
    password.chmod(0o600)
    target = '192.168.10.31'
    hostname, image = _build_fixture(password, target)
    installed = _install_services(image)
    source = _configure_route(image, target)
    _configure_writer()

    streams = []
    with HTTPServer((target, 443), _collector(source, password, streams)) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(WORK / 'ca.crt', WORK / 'key')
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            status = _accept_image(password, installed, streams)
            _verify_receipts(hostname, installed, status, streams, image)
            writer_uid = _verify_journal(streams)
            _report_intervals(streams, writer_uid)
        finally:
            server.shutdown()
            if sys.exc_info()[0]:
                sys.stdout.write(
                    (
                        str(
                            run(
                                'journalctl',
                                '-b',
                                '-u',
                                UNIT,
                                '-u',
                                'alloy.service',
                                '-n',
                                '35',
                                '--no-pager',
                            ).stdout
                        )
                    )
                    + '\n'
                )


if __name__ == '__main__':
    if sys.argv[1:] == ['access']:
        heartbeat_writer.writer_access()
    else:
        qualify()
