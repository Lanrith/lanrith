"""Real Prometheus scrape checks for the isolated metrics_native fixture."""

import contextlib
import json
import multiprocessing
import os
import pwd
import socket
import subprocess
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from multiprocessing.sharedctypes import Synchronized
from multiprocessing.synchronize import Event
from pathlib import Path
from typing import TextIO
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener

SCRAPE_DEADLINE_SECONDS = 2.8


CYCLES = (
    'good',
    'short',
    'good',
    'disconnect',
    'good',
    'size',
    'good',
    'deadline',
    'good',
    'omit',
    'good',
)
FAILURES = {'short', 'disconnect', 'size', 'deadline'}


def _check_scrape_request(handler: BaseHTTPRequestHandler, source: str) -> None:
    if handler.client_address[0] != source:
        message = 'Scrape came from an unexpected client address.'
        raise AssertionError(message)
    if handler.requestline != 'GET /metrics HTTP/1.1':
        message = 'Unexpected scrape request line.'
        raise AssertionError(message)
    if set(handler.headers.keys()) != {'Host', 'Accept', 'Accept-Encoding', 'Connection'}:
        message = 'Unexpected headers on the scrape request.'
        raise AssertionError(message)
    if not (
        handler.headers['Host'] == 'localhost' and handler.headers['Accept-Encoding'] == 'identity'
    ):
        message = 'Scrape requires the localhost identity and an unencoded response.'
        raise AssertionError(message)


def counted_exporter(settings: dict, gathers: Synchronized, ready: Event) -> None:
    """Serve fixture metrics and count the collections made by the test scraper."""
    account = pwd.getpwnam('prometheus')
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            _check_scrape_request(self, settings['source'])
            with gathers.get_lock():
                gathers.value += 1
                cycle = gathers.value
            mode = CYCLES[cycle - 1] if cycle <= len(CYCLES) else 'good'
            # Each prefix is a complete, valid Prometheus exposition on its own.
            head = f'fixture_head{{cycle="{cycle}"}} {cycle}\n'.encode()
            tail = f'fixture_tail{{cycle="{cycle}"}} {cycle}\n'.encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; version=0.0.4')
            if mode == 'short':
                self.send_header('Content-Length', str(len(head) + len(tail)))
                self.end_headers()
                self.wfile.write(head)
                return
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            self.wfile.write(b'%x\r\n' % len(head) + head + b'\r\n')
            if mode == 'disconnect':
                return
            if mode == 'deadline':
                time.sleep(1.5)
                return
            if mode == 'size':
                # A second ordinary chunk crosses the fixture's 4 KiB body limit.
                excess = b'# ' + b'x' * 4093 + b'\n'
                self.wfile.write(b'%x\r\n' % len(excess) + excess + b'\r\n')
            elif mode != 'omit':
                self.wfile.write(b'%x\r\n' % len(tail) + tail + b'\r\n')
            self.wfile.write(b'0\r\n\r\n')

    with HTTPServer((settings['backend'], 9101), Handler) as server:
        ready.set()
        server.serve_forever()


@contextlib.contextmanager
def client_namespace() -> Iterator[None]:
    """Enter the test client's network namespace and restore the original namespace on exit."""
    # The guest starts with only loopback; metrics_native creates this client.
    with (
        Path('/proc/self/ns/net').open('rb') as previous,
        Path('/run/netns/lan-test').open('rb') as client,
    ):
        os.setns(client.fileno(), 0)
        try:
            yield
        finally:
            os.setns(previous.fileno(), 0)


def tcp_probe(address: str) -> None:
    """Open a TCP connection to the selected metrics endpoint."""
    with socket.create_connection((address, 9100), timeout=2):
        pass


def qualify(root: Path, settings: dict, address: str, binary: Path) -> dict:
    """Exercise the scraper against an exporter that counts its collections."""
    context = multiprocessing.get_context('fork')
    gathers = context.Value('I', 0)
    ready = context.Event()
    backend = context.Process(target=counted_exporter, args=(settings, gathers, ready))
    backend.start()
    try:
        if not ready.wait(5):
            message = 'Counting exporter did not start'
            raise AssertionError(message)
        with client_namespace():
            deadline = time.monotonic() + 5
            while True:
                try:
                    tcp_probe(address)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            return run_scraper(root, address, binary, gathers)
    finally:
        backend.terminate()
        backend.join(5)
        if backend.is_alive():
            message = 'Counting exporter did not stop.'
            raise AssertionError(message)


def _wait_for_gathers(
    scraper: subprocess.Popen, log: TextIO, gathers: Synchronized, address: str
) -> tuple[int, float]:
    seen = 0
    end = time.monotonic() + 100
    while seen < len(CYCLES) and time.monotonic() < end:
        if scraper.poll() is not None:
            log.seek(0)
            raise AssertionError(log.read()[-2048:])
        if gathers.value > seen:
            tcp_probe(address)
            seen += 1
        else:
            time.sleep(0.05)
    if seen != len(CYCLES):
        message = f'Only {seen} gathers arrived'
        raise AssertionError(message)
    return seen, end


def _check_scrape_outcomes(
    samples: Callable, gathers: Synchronized, end: float, seen: int
) -> tuple[list, int]:
    while time.monotonic() < end:
        up = samples('up{job="router"}[3m]')
        count = gathers.value
        if up and len(up[0]['values']) == count and count >= seen:
            break
        time.sleep(0.05)
    if len(up) != 1:
        message = 'Expected exactly one up series for this router.'
        raise AssertionError(message)
    points = up[0]['values']
    if len(points) != count:
        message = 'TCP reachability checks triggered extra gathers'
        raise AssertionError(message)
    if [int(v) for _, v in points[:seen]] != [int(mode not in FAILURES) for mode in CYCLES]:
        message = 'Reported scrape outcomes differ from the fixture cycles.'
        raise AssertionError(message)
    return points, count


def _check_sample_families(samples: Callable, points: list) -> None:
    for family in ('fixture_head', 'fixture_tail'):
        received = {int(s['metric']['cycle']): s['values'] for s in samples(family + '[3m]')}
        for cycle, mode in enumerate(CYCLES, 1):
            expected = mode not in FAILURES and (family == 'fixture_head' or mode != 'omit')
            if expected:
                if received[cycle] != [[points[cycle - 1][0], str(cycle)]]:
                    raise AssertionError(
                        (
                            family,
                            cycle,
                            received,
                        )
                    )
            elif cycle in received:
                raise AssertionError((family, cycle, received))


def run_scraper(root: Path, address: str, binary: Path, gathers: Synchronized) -> dict | None:
    """Start the selected scraper and check its samples against the recorded collections."""
    # Scraper and its TSDB/API stay in the client namespace.
    data = root / 'scraper'
    data.mkdir()
    account = pwd.getpwnam('prometheus')
    os.chown(data, account.pw_uid, account.pw_gid)
    target = f'[{address}]:9100'
    config = data / 'scraper.yml'
    config.write_text(
        json.dumps(
            {
                'global': {'scrape_interval': '3s', 'scrape_timeout': '2800ms'},
                'scrape_configs': [
                    {'job_name': 'router', 'static_configs': [{'targets': [target]}]}
                ],
            }
        )
    )
    opener = build_opener(ProxyHandler({}))

    def samples(query: str) -> list[dict]:
        url = 'http://127.0.0.1:9090/api/v1/query?' + urlencode({'query': query})
        with opener.open(url, timeout=2) as response:
            result = json.load(response)
        if result['status'] != 'success':
            message = 'Metrics query did not succeed.'
            raise AssertionError(message)
        return result['data']['result']

    with (data / 'scraper.log').open('w+') as log:
        scraper = subprocess.Popen(
            [
                str(binary),
                '--config.file=' + str(config),
                '--storage.tsdb.path=' + str(data / 'tsdb'),
                '--web.listen-address=127.0.0.1:9090',
            ],
            cwd=data,
            user='prometheus',
            group='prometheus',
            extra_groups=(),
            stdout=log,
            stderr=log,
            env={**os.environ, 'GOMAXPROCS': '2'},
        )
        try:
            seen, end = _wait_for_gathers(scraper, log, gathers, address)
            points, count = _check_scrape_outcomes(samples, gathers, end, seen)
            _check_sample_families(samples, points)
            durations = samples('scrape_duration_seconds{job="router"}[3m]')[0]['values']
            if not all(float(v) < SCRAPE_DEADLINE_SECONDS for _, v in durations[:seen]):
                message = 'Scrape duration exceeded the collection deadline.'
                raise AssertionError(message)
            return {
                'cycles': list(CYCLES),
                'up': [int(v) for _, v in points[:seen]],
                'target': target,
                'tcp_probes_during_scrapes': seen,
                'gathers': count,
                'maximum_scrape_seconds': max(float(v) for _, v in durations[:seen]),
            }
        finally:
            scraper.terminate()
            scraper.wait(timeout=10)
