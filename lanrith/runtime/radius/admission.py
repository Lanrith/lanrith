"""FreeRADIUS exec module for authenticated upstream decisions and local receipts."""

import fcntl
import hashlib
import ipaddress
import json
import re
import secrets
import socket
import struct
import sys
import time
from contextlib import suppress
from dataclasses import asdict
from pathlib import Path

from lanrith.runtime.radius import journal
from lanrith.runtime.radius.decision import (
    MAX_SESSION_SECONDS,
    MAX_VLAN,
    Cached,
    Decision,
    PortProof,
    Response,
    decide,
    remember,
)

POLICY = Path('/usr/share/lanrith/radius.json')
PORTS = Path('/run/lanrith-radius-ports.json')
CACHE_LIMIT = 256
MAX_FILE = 256 * 1024
TOKEN_SIZE = 32
REPLIES = '/run/lanrith-radius-replies.sock'
MAX_COUNTER = 4096


def _clock() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000


def _reading() -> str:
    """Read one fixed owner counter from the root-bound local socket."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(0.75)
        channel.connect(REPLIES)
        credentials = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        if struct.unpack('3i', credentials)[1] != 0:
            return ''

        with channel.makefile('rb') as stream:
            data = stream.read(MAX_COUNTER + 1)
            if len(data) > MAX_COUNTER:
                return ''

    (counter,) = (item['counter'] for item in json.loads(data)['nftables'] if 'counter' in item)
    if (
        counter['family'] != 'inet'
        or counter['table'] != 'lanrith'
        or counter['name'] != 'radius_upstream_seen'
    ):
        return ''

    fields = [counter[field] for field in ('handle', 'packets', 'bytes')]
    if any(type(value) is not int or value < 0 for value in fields):
        return ''
    return '_'.join(map(str, fields))


def _counter() -> str:
    try:
        return _reading()
    except (OSError, ValueError, KeyError, TypeError):
        return ''


def upstream_silent(window: str, proxy: dict) -> bool:
    """Require the configured wait and the same counter before and after it."""
    # A failed authenticator can be discarded before post-proxy runs.
    # Any observed upstream datagram during this wait makes the timeout
    # inconclusive. Even a concurrent valid response causes a cache miss.
    stamp, sep, start = window.partition('_')
    if not sep or not stamp.isdecimal() or not start:
        return False
    waited = _clock() - int(stamp)
    return waited >= (proxy['response_window'] - 1) * 1000 and _counter() == start


def _proof(scope: str) -> PortProof | None:
    try:
        info = PORTS.stat()
        if info.st_uid or info.st_mode & 0o022 or info.st_size > MAX_FILE or PORTS.is_symlink():
            return None
        return PortProof(**json.loads(PORTS.read_bytes())[scope])
    except (KeyError, ValueError, TypeError, OSError):
        return None


def _cache(scope: dict, key: str, reply: Response, proof: PortProof | None) -> Decision:
    if not scope['outage_cache']:
        return decide(scope, reply, None, None, _clock())
    with (journal.ROOT / 'cache').open('r+b', buffering=0) as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        data = json.loads(file.read(MAX_FILE))
        file.seek(0)
        file.truncate()
        now = _clock()
        entries = {name: entry for name, entry in data.items() if entry['end_ms'] > now}
        previous = Cached(**entries.pop(key)) if key in entries else None
        result = decide(scope, reply, previous, proof, now)
        candidate = (
            previous
            if result.source == 'outage_cache'
            else remember(scope, reply, result, proof, now)
        )
        if candidate and len(entries) < CACHE_LIMIT:
            entries[key] = asdict(candidate)
        payload = json.dumps(entries, separators=(',', ':')).encode()
        if len(payload) <= MAX_FILE:
            file.write(payload)
        if result.source == 'outage_cache':
            return decide(scope, reply, previous, proof, _clock())
        return result


def _response(result: str, vlan_hex: str, timeout: str) -> Response:
    if result != 'accept':
        return Response(result)
    try:
        value = bytes.fromhex(vlan_hex).decode('ascii')
        vlan = int(value) if value else None
        limit = int(timeout) if timeout else None
    except ValueError:
        return Response('invalid')

    if vlan is not None and (str(vlan) != value or not 1 <= vlan <= MAX_VLAN):
        return Response('invalid')
    if limit is not None and not 1 <= limit <= MAX_SESSION_SECONDS:
        return Response('invalid')
    return Response('accept', vlan, limit)


def _receipt(scope: dict, arguments: list[str], reply: Response, decision: Decision) -> str:
    name, mac, *_ = arguments
    token = secrets.token_hex(TOKEN_SIZE // 2)
    canonical = ':'.join(mac[index : index + 2] for index in range(0, 12, 2)).lower()
    event = {
        'id': token,
        'mac': canonical,
        'device_key': canonical,
        'attachment': name,
        'placement': scope['placement'],
        'upstream': reply.result,
        'reject_action': scope['on_upstream_reject'],
        'accepted': decision.accepted,
    }
    optional = {
        'expected_network': scope.get('expected_network'),
        'supplied_vlan': reply.vlan,
        'sent_vlan': decision.vlan,
        'session_limit_s': reply.session_limit_s,
        'source': decision.source,
    }
    event.update({key: value for key, value in optional.items() if value})
    with suppress(OSError, ValueError):
        journal.append(scope['nas'], {'admission': event}, time.time_ns() // 1_000_000)
    return token


def _login(policy: dict, arguments: list[str]) -> None:
    name, mac, result, vlan, timeout, window = arguments
    scope = policy['scopes'][name]
    reply = _response(result, vlan[1:], timeout[1:])
    if (
        reply.result == 'timeout'
        and scope['outage_cache']
        and not upstream_silent(window[1:], policy['proxy'])
    ):
        reply = Response('invalid')

    proof = _proof(name) if scope['outage_cache'] and scope['placement'] == 'fixed' else None
    key = hashlib.sha256(json.dumps([scope, name, mac], sort_keys=True).encode()).hexdigest()
    try:
        decision = _cache(scope, key, reply, proof)
    except (OSError, ValueError, TypeError, KeyError):
        decision = decide(scope, reply, None, None, _clock())

    token = _receipt(scope, arguments, reply, decision)
    if decision.accepted:
        flags = [
            'Tmp-Integer-3 := 1',
            f'Tmp-Integer-2 := {decision.vlan or 0}',
            f'Tmp-String-4 := "{token}"',
        ]
        if decision.source == 'upstream' and reply.session_limit_s:
            flags.append(f'Tmp-Integer-4 := {reply.session_limit_s}')
        sys.stdout.write(', '.join(flags) + '\n')
    else:
        sys.stdout.write('Tmp-Integer-3 := 0\n')


def _report(fields: list[str]) -> dict:
    name, mac, vlan, event, delay, seconds, ipv4, ipv6 = fields
    mac = bytes.fromhex(mac).decode('ascii')
    if not name or not re.fullmatch(r'(?:[\da-fA-F]{2}[:-]?){5}[\da-fA-F]{2}', mac):
        raise ValueError
    addresses = [str(ipaddress.ip_address(item)) for item in [ipv4, *ipv6.split(',')] if item]
    report = {
        'attachment': name,
        'mac': mac,
        'addresses': addresses,
        'event_s': int(event),
        'delay_s': int(delay),
        'session_s': int(seconds or 0),
    }
    if vlan:
        report['vlan'] = int(bytes.fromhex(vlan).decode('ascii'))
    return report


def _account(arguments: list[str]) -> None:
    nas, status, received, token_hex, session, *values = arguments
    if status in ('Accounting-On', 'Accounting-Off'):
        journal.append(
            nas, 'nas_on' if status == 'Accounting-On' else 'nas_off', int(received) * 1000
        )
        return

    token = bytes.fromhex(token_hex).decode('ascii')
    if len(token) != TOKEN_SIZE or not re.fullmatch('[0-9a-f]+', token) or not session:
        return
    record = {'admission_id': token, 'session_id': session}
    kind = {'Start': 'start', 'Interim-Update': 'interim', 'Alive': 'interim', 'Stop': 'stop'}[
        status
    ]
    if kind != 'stop':
        record.update(_report(values))
    journal.append(nas, {kind: record}, int(received) * 1000)


def main() -> int:
    """Execute only the fixed service-manager and generated FreeRADIUS actions."""
    action, *arguments = sys.argv[1:]
    if action == 'observe':
        counter = _counter()
        stamp = f'{_clock()}_{counter}' if counter else 'unverified'
        sys.stdout.write(f'Tmp-String-7 := "{stamp}"\n')
        return 0

    if action == 'account':
        with suppress(OSError, ValueError, KeyError):
            _account([field[1:] for field in arguments])
        return 0

    policy = json.loads(POLICY.read_bytes())
    if action == 'bootstrap':
        journal.bootstrap(policy)
    elif action == 'login':
        _login(policy, arguments)
    else:
        return 1
    return 0
