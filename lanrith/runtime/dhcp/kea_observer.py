"""Expose bounded observations without forwarding client commands to Kea."""

import ipaddress
import json
import os
import pwd
import re
import socket
import struct
import sys
import time
from contextlib import suppress
from pathlib import Path

RESULT_EMPTY = 3
MAX_LEASES_PER_CLIENT = 16
LEASE_PAGE_SIZE = 128
MAX_SCANNED_LEASES = 8192
ADMIN = '/run/kea/kea4-ctrl-socket'
READER = Path('/run/lanrith-kea-leases/leases.sock')
CONFIG = Path('/etc/kea/kea-dhcp4.conf')
FIELDS = ('ip-address', 'hw-address', 'subnet-id', 'state', 'cltt', 'valid-lft')
MAC = re.compile(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}')
ERROR = {'result': 1}


def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON fields in a Kea request or response."""
    obj = dict(pairs)
    if len(obj) != len(pairs):
        msg = 'Duplicate keys.'
        raise ValueError(msg)
    return obj


def receive(
    stream: socket.socket, maximum: int, deadline: float, *, request: bool = False
) -> object:
    """Read a bounded JSON message before the deadline, including unclosed client requests."""
    data = bytearray()
    while len(data) <= maximum:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        stream.settimeout(remaining)
        chunk = stream.recv(min(65536, maximum + 1 - len(data)))
        if not chunk:
            return json.loads(data, object_pairs_hook=unique)
        data.extend(chunk)
        if request and len(data) <= maximum:
            # The pinned client waits for a reply without closing its write side.
            try:
                return json.loads(data, object_pairs_hook=unique)
            except json.JSONDecodeError:
                pass
    msg = 'Oversized response.'
    raise ValueError(msg)


def backend(message: dict, deadline: float, maximum: int) -> dict:
    """Send a fixed observation command after checking the local Kea peer identity."""
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(max(0.001, deadline - time.monotonic()))
        stream.connect(ADMIN)
        _, uid, _ = struct.unpack(
            '3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if uid != pwd.getpwnam('_kea').pw_uid:
            msg = 'Unexpected Kea peer.'
            raise ValueError(msg)
        stream.sendall(json.dumps(message).encode())
        stream.shutdown(socket.SHUT_WR)
        response = receive(stream, maximum, deadline)
        if not isinstance(response, dict):
            msg = 'Invalid Kea control response.'
            raise TypeError(msg)
        return response


def _lease_mac(request: object) -> str:
    if (
        not isinstance(request, dict)
        or set(request) != {'command', 'arguments'}
        or request['command'] != 'lease4-get-by-hw-address'
        or not isinstance(request['arguments'], dict)
        or set(request['arguments']) != {'hw-address'}
    ):
        msg = 'Unsupported lease request.'
        raise ValueError(msg)
    mac = request['arguments']['hw-address']
    if (
        not isinstance(mac, str)
        or not MAC.fullmatch(mac)
        or int(mac[:2], 16) & 1
        or mac == '00:00:00:00:00:00'
    ):
        msg = 'Invalid client address.'
        raise ValueError(msg)
    return mac


def lease(request: object, subnet_id: int, prefix: ipaddress.IPv4Network, deadline: float) -> dict:
    """Return only the matching client leases within the selected subnet."""
    mac = _lease_mac(request)
    response = backend(
        {'command': 'lease4-get-by-hw-address', 'arguments': {'hw-address': mac}},
        deadline,
        256 * 1024,
    )
    code = response['result']
    rows = response.get('arguments', {}).get('leases', [])
    if type(code) is not int or not isinstance(rows, list) or len(rows) > MAX_LEASES_PER_CLIENT:
        msg = 'Invalid lease response.'
        raise ValueError(msg)
    if code == RESULT_EMPTY and not rows:
        return {'result': RESULT_EMPTY}
    if code != 0 or not rows:
        msg = 'Unavailable lease response.'
        raise ValueError(msg)
    result = []
    for row in rows:
        if type(row['subnet-id']) is not int or row['hw-address'] != mac:
            msg = 'Invalid lease identity.'
            raise ValueError(msg)
        if row['subnet-id'] != subnet_id:
            continue
        if ipaddress.IPv4Address(row['ip-address']) not in prefix:
            msg = 'Invalid lease subnet.'
            raise ValueError(msg)
        if not isinstance(row['ip-address'], str) or any(
            type(row[field]) is not int or not 0 <= row[field] < 2**32
            for field in ('state', 'cltt', 'valid-lft')
        ):
            msg = 'Invalid lease fields.'
            raise ValueError(msg)
        result.append({field: row[field] for field in FIELDS})
    return {'result': 0, 'arguments': {'leases': result}} if result else {'result': RESULT_EMPTY}


def serve(subnet_id: int, prefix: ipaddress.IPv4Network) -> None:
    """Accept scoped lease observations on the private reader socket."""
    READER.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(READER))
        READER.chmod(0o660)
        server.listen(16)
        if address := os.environ.get('NOTIFY_SOCKET'):
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
                notify.sendto(
                    b'READY=1',
                    address.replace('@', '\0', 1) if address.startswith('@') else address,
                )
        while True:
            client, _ = server.accept()
            with client:
                deadline = time.monotonic() + 2
                try:
                    request = receive(client, 384, deadline, request=True)
                    reply = lease(request, subnet_id, prefix, deadline)
                except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                    reply = ERROR
                try:
                    client.settimeout(max(0.001, deadline - time.monotonic()))
                    client.sendall(json.dumps(reply).encode())
                except OSError:
                    pass


def _pool_ranges(
    scopes: list[dict], totals: dict[int, int]
) -> dict[int, list[tuple[int, int, int]]]:
    ranges = {}
    for scope in scopes:
        subnet = scope['id']
        if subnet not in totals:
            continue
        ranges[subnet] = []
        for pool in scope['pools']:
            first, last = (int(ipaddress.IPv4Address(v.strip())) for v in pool['pool'].split('-'))
            ranges[subnet].append((pool['pool-id'], first, last))
    return ranges


def recount(
    scopes: list[dict], totals: dict[int, int], deadline: float
) -> dict[tuple[int, int], int]:
    """Reconstruct occupancy by address when pool counters cannot be trusted."""
    ranges = _pool_ranges(scopes, totals)
    assigned = {(subnet, pool_id): 0 for subnet, pools in ranges.items() for pool_id, _, _ in pools}
    seen, counts = set(), dict.fromkeys(totals, 0)
    cursor = str(ipaddress.IPv4Address(0))
    for _ in range(MAX_SCANNED_LEASES // LEASE_PAGE_SIZE + 1):
        reply = backend(
            {'command': 'lease4-get-page', 'arguments': {'from': cursor, 'limit': LEASE_PAGE_SIZE}},
            deadline,
            256 * 1024,
        )
        rows = reply.get('arguments', {}).get(
            'leases', [] if reply['result'] == RESULT_EMPTY else None
        )
        if (
            type(reply['result']) is not int
            or reply['result'] not in (0, RESULT_EMPTY)
            or not isinstance(rows, list)
            or len(rows) > LEASE_PAGE_SIZE
            or (reply['result'] == RESULT_EMPTY and rows)
        ):
            msg = 'Incomplete lease page.'
            raise ValueError(msg)
        for row in rows:
            address = int(ipaddress.IPv4Address(row['ip-address']))
            if address in seen or len(seen) == MAX_SCANNED_LEASES:
                msg = 'Incomplete DHCP occupancy scan.'
                raise ValueError(msg)
            seen.add(address)
            subnet = row['subnet-id']
            if subnet in totals and row['state'] in (0, 1):
                counts[subnet] += 1
                for pool_id, first, last in ranges[subnet]:
                    if first <= address <= last:
                        assigned[subnet, pool_id] += 1
                        break
        if len(rows) < LEASE_PAGE_SIZE:
            if counts != totals:
                msg = 'Lease counts changed during occupancy scan.'
                raise ValueError(msg)
            return assigned
        cursor = rows[-1]['ip-address']
    msg = 'Incomplete DHCP occupancy scan.'
    raise ValueError(msg)


def _sample(
    data: dict, key: str, *, initial_zero: bool = False, allow_negative: bool = False
) -> int:
    # Kea first creates its allocation failure statistic on failure.
    if initial_zero and key not in data:
        return 0
    value = data[key][0][0]
    if type(value) is not int or (value < 0 and not allow_negative):
        msg = 'Invalid Kea statistic.'
        raise ValueError(msg)
    return value


def capacity(scopes: list[dict], response: dict, deadline: float) -> dict:
    """Report configured pool capacity and reconcile legacy leases with subnet counters."""
    if type(response['result']) is not int or response['result'] != 0:
        msg = 'Statistics unavailable.'
        raise ValueError(msg)
    data = response['arguments']

    pools, subnets, unclassified = [], [], {}
    for scope in scopes:
        number = scope['id']
        prefix = f'subnet[{number}].'
        measured = 0
        needs_recount = False
        for pool in scope['pools']:
            pool_id = pool['pool-id']
            name = prefix + f'pool[{pool_id}].'
            # After a restart Kea can credit a lease to pool 0, then debit
            # its configured pool on reclamation. Even a matching subnet
            # total cannot make a negative pool count usable.
            assigned = _sample(data, name + 'assigned-addresses', allow_negative=True)
            if assigned < 0:
                needs_recount = True
            measured += assigned
            pools.append(
                {
                    'subnet_id': number,
                    'pool': pool_id,
                    'total': _sample(data, name + 'total-addresses'),
                    'assigned': assigned,
                }
            )
        subnet_assigned = _sample(data, prefix + 'assigned-addresses')
        if needs_recount or measured != subnet_assigned:
            unclassified[number] = subnet_assigned
        subnets.append(
            {
                'subnet_id': number,
                'declined': _sample(data, prefix + 'declined-addresses'),
                'allocation_failures': _sample(
                    data, prefix + 'v4-allocation-fail', initial_zero=True
                ),
            }
        )
    if unclassified:
        counted = recount(scopes, unclassified, deadline)
        for pool in pools:
            if pool['subnet_id'] in unclassified:
                pool['assigned'] = counted[pool['subnet_id'], pool['pool']]
    return {'pools': pools, 'subnets': subnets}


def main(argv: list[str]) -> int:
    """Serve the requested lease lookup or publish statistics for the declared Kea scopes."""
    if argv == ['statistics']:
        scopes = json.loads(CONFIG.read_bytes())['Dhcp4']['subnet4']
        deadline = time.monotonic() + 2
        response = backend({'command': 'statistic-get-all'}, deadline, 8 * 1024 * 1024)
        totals = capacity(scopes, response, deadline)

        # Finish the write before interpreter shutdown. A reader that timed
        # out already recorded the missed observation and closed its socket.
        payload = json.dumps(totals, separators=(',', ':')) + '\n'
        with (
            suppress(BrokenPipeError, ConnectionResetError),
            open(sys.stdout.fileno(), 'wb', closefd=False) as stream,
        ):
            stream.write(payload.encode())
        return 0
    match argv:
        case ['leases', subnet_id, prefix]:
            serve(int(subnet_id), ipaddress.IPv4Network(prefix))
            return 0
        case _:
            return 64


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
        sys.exit(1)
