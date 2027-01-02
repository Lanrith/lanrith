"""Publish owner observations atomically. No network discovery or grant input is accepted."""

import grp
import ipaddress
import json
import math
import os
import pwd
import stat
import subprocess
import sys
import time
from pathlib import Path

from lanrith.runtime.dhcp.kea_observer import unique
from lanrith.runtime.policy import leases, paths

ROOT = Path('/run/lanrith-policy')
CLOCK = Path('/run/router-policy-clock/current')
SITE = Path('/usr/share/lanrith/policy-evidence-v1.json')
NAS = Path('/run/lanrith-nas/ownership.json')
MAX_DATA = 16 * 1024 * 1024
MAX_LEASE_AGE = 1000
SNAPSHOT_ATTEMPTS = 3
TRACKING_FIELDS = 14
MAX_STRATUM = 15
FRESH_MS = 2000
LIMIT = 32768
IPV6 = 6
ERRORS = (
    OSError,
    RecursionError,
    KeyError,
    ValueError,
    IndexError,
    TypeError,
    OverflowError,
    subprocess.SubprocessError,
)


def _metadata(fd: int, uid: int) -> os.stat_result:
    meta = os.fstat(fd)
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_uid != uid
        or meta.st_mode & 0o027
        or meta.st_nlink > 1
        or meta.st_size > MAX_DATA
    ):
        raise ValueError
    return meta


def read_snapshot(path: Path, uid: int) -> dict:
    """Reopen a replaced observation without consuming an unlinked or edited file."""
    for attempt in range(SNAPSHOT_ATTEMPTS):
        if attempt:
            time.sleep(0.0001)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            before = _metadata(fd, uid)
            if not before.st_nlink:
                continue
            data = stream.read(MAX_DATA + 1)
            after = _metadata(fd, uid)

        if not after.st_nlink:
            continue
        if (
            len(data) != before.st_size
            or after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns
            or after.st_ctime_ns != before.st_ctime_ns
        ):
            raise ValueError
        return json.loads(data, object_pairs_hook=unique)

    raise ValueError


def publish(target: Path, data: dict, group: str | None = None) -> None:
    """Readers always see a complete old or new observation."""
    pending = target.with_suffix('.new')
    pending.unlink(missing_ok=True)
    with pending.open('xb') as stream:
        stream.write(json.dumps(data, sort_keys=True, separators=(',', ':')).encode())
        if group:
            os.fchown(stream.fileno(), -1, grp.getgrnam(group).gr_gid)
        os.fchmod(stream.fileno(), 0o640 if group else 0o644)
    pending.replace(target)


def uncertainty(line: str) -> int:
    """Include the remaining system correction, dispersion and half the root delay."""
    fields = line.strip().split(',')
    if (
        len(fields) != TRACKING_FIELDS
        or fields[0].upper() in {'00000000', '7F7F0101'}
        or not fields[1]
        or not math.isfinite(float(fields[3]))
        or float(fields[3]) <= 0
        or fields[-1] != 'Normal'
        or not 1 <= int(fields[2]) <= MAX_STRATUM
    ):
        raise ValueError
    correction, delay, dispersion = (float(fields[index]) for index in (4, 10, 11))
    if delay < 0 or dispersion < 0 or not all(map(math.isfinite, [correction, delay, dispersion])):
        raise ValueError
    return math.ceil(1000 * (abs(correction) + delay / 2 + dispersion)) + 1


def _untrusted() -> dict:
    return {
        'schema': 1,
        'boot': paths.boot(),
        'sampled': paths.now(),
        'synchronized': False,
        'uncertainty_ms': 0,
    }


def clock() -> dict:
    """Consult only the local time daemon and measure observation latency."""
    result = _untrusted()
    start = result['sampled']
    try:
        response = subprocess.run(
            ['/usr/bin/chronyc', '-n', '-c', '-h', '/run/chrony/chronyd.sock', 'tracking'],
            capture_output=True,
            text=True,
            timeout=0.3,
            check=True,
        )
        error = uncertainty(response.stdout)
        current = paths.now()
        elapsed = current['boot_ms'] - start['boot_ms']
        result['uncertainty_ms'] = (
            error + elapsed + abs(current['utc_ms'] - start['utc_ms'] - elapsed)
        )
        result['synchronized'] = True
    except ERRORS:
        return result
    return result


def _clock_service() -> None:
    # Only the daemon's own account can use its private command socket.
    if os.getuid() != pwd.getpwnam('_chrony').pw_uid:
        raise ValueError
    while True:
        publish(CLOCK, clock(), '_chrony')
        time.sleep(0.2)


def clock_proof() -> dict:
    """Retain the original sampling time so a lost observer cannot refresh trust."""
    try:
        proof = read_snapshot(CLOCK, pwd.getpwnam('_chrony').pw_uid)
        sampled = proof['sampled']
        if (
            proof['schema'] == 1
            and proof['boot'] == paths.boot()
            and proof['synchronized'] is True
            and all(
                type(n) is int and n >= 0
                for n in (sampled['boot_ms'], sampled['utc_ms'], proof['uncertainty_ms'])
            )
            and 0 <= paths.now()['boot_ms'] - sampled['boot_ms'] <= FRESH_MS
        ):
            return {
                'schema': 1,
                'boot': proof['boot'],
                'sampled': {'boot_ms': sampled['boot_ms'], 'utc_ms': sampled['utc_ms']},
                'synchronized': True,
                'uncertainty_ms': proof['uncertainty_ms'],
            }
    except ERRORS:
        pass
    return _untrusted()


def _assigned() -> dict:
    try:
        data = read_snapshot(NAS, 0)
    except FileNotFoundError:
        return {'assignments': [], 'addresses': []}
    if (
        data['schema'] != 1
        or data['boot'] != paths.boot()
        or len(data['addresses']) > LIMIT
        or any(a['kind'] not in ('static', 'enforced') for a in data['addresses'])
    ):
        raise ValueError
    return data


def dhcp(config: dict) -> list:
    """Measure freshness after reading, preserving each original lease timestamp."""
    if not config['subnets']:
        return []
    try:
        value = read_snapshot(leases.DIRECTORY / 'current', pwd.getpwnam('_kea').pw_uid)
        now = time.time_ns() // 1_000_000
        if (
            type(value['sampled']) is int
            and 0 <= now - value['sampled'] <= MAX_LEASE_AGE
            and isinstance(value['addresses'], list)
            and len(value['addresses']) <= LIMIT
        ):
            return value['addresses']
    except ERRORS:
        return []
    return []


def corroborate(config: dict, rows: list, neighbours: list, sampled: int) -> list:
    """Use NDP only alongside an independently authenticated exact report in Rust."""
    networks = {
        n['link']['interface']: n['link']['network'] for n in config['topology']['networks']
    }
    current = {}
    for item in neighbours:
        if item.get('dev') not in networks or 'REACHABLE' not in item.get('state', []):
            continue
        network = networks[item['dev']]
        address = ipaddress.ip_address(item['dst'])
        mac = item['lladdr'].lower()
        current[network, str(address)] = mac
        if address.version != IPV6 or address.is_link_local or 'confirmed' not in item:
            continue
        confirmed = sampled - (int(item['confirmed']) + 1) * 1000
        if confirmed < 0:
            continue
        rows.append(
            {
                'kind': 'authenticated_ipv6',
                'network': network,
                'mac': mac,
                'address': str(address),
                'generation': config['topology']['generation'],
                'state': 'current',
                'observed': {'observed_ms': confirmed, 'valid_until_ms': sampled + FRESH_MS},
            }
        )

    for row in rows:
        if current.get((row['network'], row['address']), row['mac']) != row['mac']:
            row['state'] = 'disputed'
    if len(rows) > LIMIT:
        raise ValueError
    return rows


def collect(config: dict) -> tuple:
    """Bracket every address collection with current link and authority checks."""
    topology = config['topology']
    first = paths.now()
    before = paths.interfaces()
    assignments = _assigned()
    table = paths.routes()
    observed = paths.now()
    rows = dhcp(config)
    rows.extend(assignments['addresses'])
    addresses = corroborate(config, rows, paths.neighbours(), observed['utc_ms'])
    latest = _assigned()
    after = paths.interfaces()
    last = paths.now()
    if latest['addresses'] != assignments['addresses']:
        raise ValueError
    stable = {
        name: row
        for name, row in before.items()
        if row.get('ifindex') == after.get(name, {}).get('ifindex')
    }
    initial = paths.verified(topology, stable)
    final = paths.verified(topology, after)
    facts = {
        'schema': 2,
        'topology_generation': topology['generation'],
        'before': {
            'sampled': first,
            'verified': initial,
            'assignments': assignments['assignments'],
        },
        'after': {'sampled': last, 'verified': final, 'assignments': latest['assignments']},
        'addresses': addresses,
    }
    projection = paths.projection(config, after, table, set(initial) & set(final), first)
    facts['delegations'] = projection['delegations']
    return facts, projection


def main() -> int:
    """Run one fixed local observation role chosen by the service unit."""
    if sys.argv[1:] == ['clock']:
        _clock_service()
        return 1

    config = json.loads(SITE.read_bytes(), object_pairs_hook=unique)
    if sys.argv[1:] == ['leases']:
        leases.serve(config['subnets'])
        return 1
    if sys.argv[1:] or config['schema'] != 1 or os.getuid():
        return 1

    failures = 0
    while True:
        start = time.monotonic()
        try:
            proof = clock_proof()
            publish(ROOT / 'clock.json', proof)
            if not proof['synchronized']:
                raise ValueError
            facts, projection = collect(config)
            publish(ROOT / 'routes.json', projection, 'router-policy-helper')
            publish(ROOT / 'facts.json', facts, 'router-policy-collector')
            failures = 0
        except ERRORS:
            for filename in ('facts.json', 'routes.json'):
                (ROOT / filename).unlink(missing_ok=True)
            failures += 1
            if failures & (failures - 1) == 0:
                sys.stderr.write(
                    json.dumps({'reason': 'evidence_unavailable', 'count': failures}) + '\n'
                )
        time.sleep(max(0.05, start + 0.2 - time.monotonic()))
