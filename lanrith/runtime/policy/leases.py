"""Read current, bounded DHCPv4 ownership through the authenticated Kea control socket."""

import ipaddress
import json
import os
import sys
import time
from pathlib import Path

from lanrith.runtime.dhcp import kea_observer

PAGE = 512
LIMIT = 8192
MAX_BYTES = 1024 * 1024
DIRECTORY = Path('/run/router-policy-leases')


def _page(cursor: str, deadline: float) -> list:
    response = kea_observer.backend(
        {'command': 'lease4-get-page', 'arguments': {'from': cursor, 'limit': PAGE}},
        deadline,
        MAX_BYTES,
    )
    status = response['result']
    rows = response.get('arguments', {}).get('leases', [])
    if (
        type(status) is not int
        or status not in (0, kea_observer.RESULT_EMPTY)
        or not isinstance(rows, list)
        or len(rows) > PAGE
        or bool(rows) != (status == 0)
    ):
        raise ValueError
    return rows


def read(scope: dict, deadline: float) -> dict:
    """Reject truncated pages and retain only exact configured lease identities."""
    result = {}
    previous = ipaddress.IPv4Address(0)
    for _ in range(LIMIT // PAGE + 1):
        rows = _page(str(previous), deadline)
        for row in rows:
            address = ipaddress.IPv4Address(row['ip-address'])
            if address <= previous or len(result) >= LIMIT:
                raise ValueError
            previous = address
            if not all(
                type(row[k]) is int and row[k] >= 0
                for k in ('subnet-id', 'cltt', 'valid-lft', 'state')
            ):
                raise ValueError
            subnet = scope.get(str(row['subnet-id']))
            if subnet is None:
                continue
            mac = row['hw-address'].lower()
            if not kea_observer.MAC.fullmatch(mac):
                raise ValueError
            result[str(address)] = [subnet, mac, row['state'], row['cltt'], row['valid-lft']]
        if len(rows) < PAGE:
            return result
    raise ValueError


def snapshot(scope: dict) -> dict:
    """Only export observations stable across two complete collections."""
    sampled = time.time_ns() // 1_000_000
    deadline = time.monotonic() + 0.65
    first = read(scope, deadline)
    second = read(scope, deadline)
    rows = []
    for address, entry in second.items():
        subnet, mac, state, start, duration = entry
        end = (start + duration) * 1000
        if state or start * 1000 > sampled or sampled >= end or first.get(address) != entry:
            continue
        rows.append(
            {
                'mac': mac,
                'network': subnet,
                'address': address,
                'kind': 'dhcp',
                'state': 'current',
                'observed': {'observed_ms': sampled, 'valid_until_ms': end},
            }
        )
    return {'sampled': sampled, 'addresses': rows}


def serve(scope: dict) -> None:
    """Publish exact read-only observations without exposing the control socket."""
    epochs = {}
    failures = 0
    while True:
        start = time.monotonic()
        try:
            sample = snapshot(scope)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
            # A missing control socket, rejected request or broken page
            # invalidates the whole sample, including episode continuity.
            (DIRECTORY / 'current').unlink(missing_ok=True)
            epochs.clear()
            failures += 1
            if failures & (failures - 1) == 0:
                sys.stderr.write(
                    json.dumps({'reason': 'leases_unavailable', 'count': failures}) + '\n'
                )
            time.sleep(0.4)
            continue
        failures = 0
        current = {}
        for row in sample['addresses']:
            key = row['network'], row['address'], row['mac']
            previous = epochs.get(key)
            generation = (
                previous[0] if previous and previous[1] > sample['sampled'] else sample['sampled']
            )
            current[key] = (generation, row['observed']['valid_until_ms'])
            row['generation'] = generation
        epochs = current

        pending = DIRECTORY / 'pending'
        pending.unlink(missing_ok=True)
        with pending.open('xb') as stream:
            stream.write(json.dumps(sample, separators=(',', ':')).encode())
            os.fchmod(stream.fileno(), 0o640)
        pending.replace(DIRECTORY / 'current')
        time.sleep(max(0.05, start + 0.4 - time.monotonic()))
