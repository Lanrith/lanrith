#!/usr/bin/env python3
"""Recover overdue maintenance from an independent host with a dispatch-only operational scope."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

ROOT = 'Lanrith/lanrith'
NOTIFICATION_HOST = os.environ.get('LANRITH_HEARTBEAT_NOTIFICATION_HOST', '')
WORKFLOWS = {
    'maintenance-reconcile.yml': 3600,
    'update-inputs.yml': 21600,
    'prepare-workflow-updates.yml': 21600,
}
TARGETS = {
    ROOT: {
        **WORKFLOWS,
        'watchdog.yml': 21600,
        'security-audit.yml': 43200,
        'automation-canary.yml': 86400,
    },
    'Lanrith/discovery-bridge': WORKFLOWS,
    'Lanrith/router-policy-agent': WORKFLOWS,
}
MAX_RESPONSE = 4 * 1024 * 1024
MAX_CREDENTIAL = 8192
ASCII_SPACE = 32
POLL_SECONDS = 300
MAX_ACTIVE_SECONDS = 3600


def encode(value: object) -> bytes:
    """Use stable JSON for the persisted reservation and its correlation identifier."""
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def timestamp(value: str) -> dt.datetime:
    """Require UTC-offset-aware server timestamps."""
    result = dt.datetime.fromisoformat(value)
    if result.tzinfo is None:
        msg = 'Heartbeat received a timestamp without timezone.'
        raise ValueError(msg)
    return result


def decide(
    target: tuple[str, str], main: str, rows: list, previous: dict, *, clock: dt.datetime
) -> dict:
    """Reserve at most one recovery for each observed workflow attempt and protected source."""
    repo, workflow = target
    interval = TARGETS[repo][workflow]
    if not re.fullmatch(r'[0-9a-f]{40}', main):
        msg = 'Invalid protected main identity.'
        raise ValueError(msg)
    actual = [
        r
        for r in rows
        if r['head_branch'] == 'main'
        and r['path'] == '.github/workflows/' + workflow
        and r['head_repository']['full_name'] == repo
    ]
    if len(actual) != len(rows):
        msg = 'Heartbeat workflow response contains a foreign subject.'
        raise ValueError(msg)
    active = [r for r in actual if r['status'] != 'completed']
    if active:
        age = max((clock - timestamp(r['created_at'])).total_seconds() for r in active)
        return {
            'state': 'active' if 0 <= age < MAX_ACTIVE_SECONDS else 'blocked-active-run',
            'run_ids': [r['id'] for r in active],
            'age_seconds': age,
        }
    completed = [
        r
        for r in actual
        if not (
            repo == ROOT
            and workflow in ('update-inputs.yml', 'security-audit.yml', 'maintenance-reconcile.yml')
            and r['event'] == 'workflow_run'
            and r['conclusion'] == 'skipped'
        )
    ]
    latest = max(completed, key=lambda r: (timestamp(r['updated_at']), r['id']), default=None)
    age = (clock - timestamp(latest['updated_at'])).total_seconds() if latest else interval
    subject = {
        'repository': repo,
        'workflow': workflow,
        'main': main,
        'previous_run': latest['id'] if latest else None,
        'previous_attempt': latest['run_attempt'] if latest else None,
    }
    identity = hashlib.sha256(encode(subject)).hexdigest()
    result = {**subject, 'subject': identity, 'age_seconds': age, 'interval_seconds': interval}
    if age < 0:
        return {**result, 'state': 'blocked-clock'}
    if age < interval:
        return {**result, 'state': 'current'}
    if previous.get('subject') == identity:
        return {**result, 'state': 'blocked-reserved', 'reservation': previous}
    return {
        **result,
        'state': 'dispatch-needed',
        'reason': 'No completed evaluation within its expected interval.',
    }


def request(url: str, *, token: str | None = None, payload: dict | None = None) -> dict | None:
    """Make one bounded HTTPS operation, without redirects or mutation retries."""
    parsed = urllib.parse.urlsplit(url)
    github = parsed.hostname == 'api.github.com' and (
        parsed.path.startswith('/repos/Lanrith/')
        or parsed.path == '/app'
        or re.fullmatch(r'/app/installations/[1-9][0-9]*/access_tokens', parsed.path)
    )
    notification = (
        bool(NOTIFICATION_HOST)
        and parsed.hostname == NOTIFICATION_HOST
        and parsed.path.startswith('/api/webhook/')
    )
    if (
        parsed.scheme != 'https'
        or parsed.port not in (None, 443)
        or parsed.username
        or parsed.password
        or parsed.fragment
        or not (github or notification)
    ):
        msg = 'Heartbeat destination is outside the reviewed HTTPS origins.'
        raise ValueError(msg)
    if (token and not github) or (not token and not notification):
        msg = 'Credential destination is outside the fixed GitHub origin.'
        raise ValueError(msg)
    headers = {
        'Accept': 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'User-Agent': 'lanrith-maintenance-heartbeat',
        'X-GitHub-Api-Version': '2022-11-28',
    }
    if token:
        headers['Authorization'] = 'Bearer ' + token
    connection = http.client.HTTPSConnection(parsed.hostname, timeout=20)
    try:
        endpoint = parsed.path + ('?' + parsed.query if parsed.query else '')
        connection.request(
            'POST' if payload is not None else 'GET',
            endpoint,
            body=encode(payload) if payload is not None else None,
            headers=headers,
        )
        response = connection.getresponse()
        raw = response.read(MAX_RESPONSE + 1)
    except (http.client.HTTPException, TimeoutError, OSError):
        msg = 'Remote operation failed; transport outcome is unknown.'
        raise RuntimeError(msg) from None
    finally:
        connection.close()
    if not HTTPStatus.OK <= response.status < HTTPStatus.MULTIPLE_CHOICES:
        msg = 'Remote operation rejected: HTTP ' + str(response.status)
        raise RuntimeError(msg)
    if len(raw) > MAX_RESPONSE:
        msg = 'Heartbeat response exceeds the bound.'
        raise ValueError(msg)
    return json.loads(raw) if raw and github else None


def save(path: Path, value: dict) -> None:
    """Persist intent before mutation, including across pod restarts."""
    temporary = path.with_suffix('.pending')
    with temporary.open('wb') as stream:
        stream.write(encode(value))
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def evaluate(
    state: dict, *, get: Callable, persist: Callable, clock: dt.datetime, apply: bool
) -> dict:
    """Observe schedules and request only allowlisted main maintenance with saved reservations."""
    results = {}
    for repo, workflows in TARGETS.items():
        info = get(f'repos/{repo}')
        if info['default_branch'] != 'main':
            msg = 'Maintenance default branch changed.'
            raise ValueError(msg)
        main = get(f'repos/{repo}/git/ref/heads/main')['object']['sha']
        for workflow in workflows:
            key = repo + '/' + workflow
            endpoint = f'repos/{repo}/actions/workflows/{workflow}'
            enabled = get(endpoint)
            if enabled['state'] != 'active':
                results[key] = {'state': 'blocked-disabled-workflow'}
                continue
            rows = get(endpoint + '/runs?branch=main&per_page=100')['workflow_runs']
            decision = decide((repo, workflow), main, rows, state.get(key, {}), clock=clock)
            results[key] = decision
            if decision['state'] != 'dispatch-needed' or not apply:
                continue
            if get(f'repos/{repo}/git/ref/heads/main')['object']['sha'] != main:
                decision['state'] = 'blocked-main-advanced'
                continue
            # Save before POST. Even a crash or response loss consumes this
            # reservation until a new run or protected-main identity is observed.
            reservation = {
                'subject': decision['subject'],
                'requested_at': clock.isoformat(),
                'decision': decision,
                'state': 'requesting',
            }
            state[key] = reservation
            persist(state)
            try:
                get(endpoint + '/dispatches', payload={'ref': 'main'})
            except (RuntimeError, ValueError, OSError):
                reservation['state'] = 'outcome-unknown'
                persist(state)
                decision['state'] = 'blocked-dispatch-outcome-unknown'
            else:
                reservation['state'] = 'requested'
                persist(state)
                decision['state'] = 'dispatch-requested'
    return results


def credential(path: Path) -> str:
    """Reload a mounted secret without logging its contents."""
    with path.open('rb') as stream:
        raw = stream.read(MAX_CREDENTIAL + 1)
    if len(raw) > MAX_CREDENTIAL:
        msg = 'Heartbeat credential exceeds its bound.'
        raise ValueError(msg)
    raw = raw.strip()
    if not raw or len(raw) > MAX_CREDENTIAL or any(c <= ASCII_SPACE for c in raw):
        msg = 'Heartbeat credential is missing or malformed.'
        raise ValueError(msg)
    return raw.decode('ascii')


def app_token(app_id: str, installation: str, key: Path) -> str:
    """Mint a short-lived token from an App limited to source reads and Actions recovery."""
    if not re.fullmatch(r'[1-9][0-9]*', app_id) or not re.fullmatch(r'[1-9][0-9]*', installation):
        msg = 'Invalid heartbeat App identity.'
        raise ValueError(msg)

    def encoded(value: dict) -> bytes:
        return base64.urlsafe_b64encode(encode(value)).rstrip(b'=')

    issued = int(time.time())
    signing = (
        encoded({'alg': 'RS256', 'typ': 'JWT'})
        + b'.'
        + encoded({'iat': issued - 60, 'exp': issued + 300, 'iss': app_id})
    )
    if not key.is_absolute() or not key.is_file():
        msg = 'Heartbeat App key must be a mounted absolute file.'
        raise ValueError(msg)
    with key.open('rb') as stream:
        private = stream.read(MAX_CREDENTIAL + 1)
    if not private or len(private) > MAX_CREDENTIAL:
        msg = 'Heartbeat App key exceeds its bound.'
        raise ValueError(msg)
    with tempfile.TemporaryDirectory(prefix='heartbeat-jwt.') as temporary:
        (Path(temporary) / 'payload').write_bytes(signing)
        # Key bytes enter OpenSSL through stdin, never argv, the environment or disk.
        # Only the public JWT claims are written in this private temporary directory.
        signed = subprocess.run(
            ['/usr/bin/openssl', 'dgst', '-sha256', '-sign', '/dev/stdin', 'payload'],
            input=private,
            cwd=temporary,
            capture_output=True,
            timeout=10,
            check=False,
        )
    if signed.returncode:
        msg = 'Heartbeat App signing failed.'
        raise ValueError(msg)
    jwt = (signing + b'.' + base64.urlsafe_b64encode(signed.stdout).rstrip(b'=')).decode('ascii')
    app = request('https://api.github.com/app', token=jwt)
    permissions = app['permissions']
    if (
        app['id'] != int(app_id)
        or permissions.get('actions') != 'write'
        or permissions.get('contents') != 'read'
        or any(
            name not in ('actions', 'contents', 'metadata')
            or (name == 'metadata' and value != 'read')
            for name, value in permissions.items()
        )
    ):
        msg = (
            'Heartbeat requires a dedicated App without source-write, '
            'approval or administration authority.'
        )
        raise ValueError(msg)
    value = request(
        f'https://api.github.com/app/installations/{installation}/access_tokens',
        token=jwt,
        payload={
            'repositories': [repo.split('/')[1] for repo in TARGETS],
            'permissions': {'actions': 'write', 'contents': 'read'},
        },
    )
    if (
        value['permissions'].get('actions') != 'write'
        or value['permissions'].get('contents') != 'read'
        or any(
            name not in ('actions', 'contents', 'metadata')
            or (name == 'metadata' and level != 'read')
            for name, level in value['permissions'].items()
        )
        or {item['full_name'] for item in value.get('repositories', [])} != set(TARGETS)
    ):
        msg = 'Heartbeat installation token has unexpected authority.'
        raise ValueError(msg)
    return value['token']


def notify(
    path: Path, blocked: list, state: dict, state_path: Path, *, clock: dt.datetime
) -> bool | None:
    """Reserve changed-condition or daily notifications before sending to the alert channel."""
    signature = hashlib.sha256(encode(blocked)).hexdigest()
    notice = state.get('notification', {})
    due = not notice or clock - timestamp(notice['at']) >= dt.timedelta(hours=24)
    if not ((notice.get('signature') != signature or (blocked and due)) and (blocked or notice)):
        return None
    try:
        url = credential(path)
        state['notification'] = {'signature': signature, 'at': clock.isoformat()}
        save(state_path, state)
        request(
            url,
            payload={
                'severity': 'error' if blocked else 'info',
                'message': 'Lanrith maintenance heartbeat: ' + (', '.join(blocked) or 'recovered'),
            },
        )
    except (RuntimeError, ValueError, OSError):
        return False
    else:
        return True


def arguments() -> argparse.Namespace:
    """Select exactly one mounted authentication mechanism and the persisted state path."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--token-file', type=Path)
    parser.add_argument('--app-id')
    parser.add_argument('--installation-id')
    parser.add_argument('--app-key-file', type=Path)
    parser.add_argument('--notify-file', type=Path)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    app_values = (args.app_id, args.installation_id, args.app_key_file)
    if (args.token_file and any(app_values)) or (not args.token_file and not all(app_values)):
        parser.error('Choose a dedicated App or a mounted fine-grained token.')
    return args


def main() -> None:
    """Run the independent timer with persistent reservations and Prometheus health metrics."""
    args = arguments()
    state = json.loads(args.state.read_bytes()) if args.state.exists() else {}
    metrics = {
        'lanrith_heartbeat_last_tick_seconds': 0,
        'lanrith_heartbeat_blocked': 1,
        'lanrith_heartbeat_notification_failed': 0,
    }

    class Metrics(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != '/metrics':
                self.send_error(404)
                return
            raw = ''.join(f'{key} {value}\n' for key, value in metrics.copy().items()).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; version=0.0.4')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_args: object) -> None:
            pass

    if not args.once:

        class MetricsServer(HTTPServer):
            address_family = socket.AF_INET6

        server = MetricsServer(('::', 9090), Metrics)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    while True:
        clock = dt.datetime.now(dt.UTC)
        try:
            token = (
                credential(args.token_file)
                if args.token_file
                else app_token(args.app_id, args.installation_id, args.app_key_file)
            )
            results = evaluate(
                state,
                get=lambda path, selected=token, **kw: request(
                    'https://api.github.com/' + path, token=selected, **kw
                ),
                persist=lambda value: save(args.state, value),
                clock=clock,
                apply=args.apply,
            )
            blocked = sorted(
                key for key, result in results.items() if result['state'].startswith('blocked')
            )
            summary = {'observed_at': clock.isoformat(), 'results': results, 'blocked': blocked}
        except (RuntimeError, ValueError, OSError, KeyError, subprocess.SubprocessError):
            blocked = ['heartbeat-observation-failed']
            summary = {'observed_at': clock.isoformat(), 'blocked': blocked}
        metrics['lanrith_heartbeat_last_tick_seconds'] = clock.timestamp()
        metrics['lanrith_heartbeat_blocked'] = int(bool(blocked))
        sys.stdout.write(encode(summary).decode())
        sys.stdout.flush()
        if args.notify_file and args.apply:
            notified = notify(args.notify_file, blocked, state, args.state, clock=clock)
            if notified is not None:
                metrics['lanrith_heartbeat_notification_failed'] = int(not notified)
        if args.once:
            return
        time.sleep(POLL_SECONDS)


if __name__ == '__main__':
    main()
