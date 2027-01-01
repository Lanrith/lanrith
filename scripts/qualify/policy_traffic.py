"""Check paired guest packet evidence independently of the guest pass marker."""

from automation.common import document
from lanrith.contracts.release.release import require

WITHDRAWAL_NS = 2_000_000_000
TRANSLATION_LEGS = 4
# Expected access on the original connection and on a new connection.
REUSE_STAGES = {
    'disabled': (None, False),
    'empty': (None, False),
    'before': (True, True),
    'reuse': None,
    'retired': (False, False),
    'replay': (False, False),
    'restart': (False, False),
    'no-proof': (False, False),
    'new-episode': (False, True),
    'delayed-stop': (False, True),
    'final': (False, False),
    'disabled-again': (None, False),
}

MODES = ('stopped', 'enforce')
SCOPES = [f'{kind}-{i}' for kind in ('wired', 'wifi') for i in range(7)]
CASES = 12
RETRY_SECONDS = 5
BILLION = 1_000_000_000
PRIMARY = 9000
VETO = 9002
GUARDS = {'kernel': 2000, 'faults': 1800}
MAX_EARLY_MS = 150
BUSY_MS = 350
UNION_PORTS = (443, 444)
UNION_ORDERS = [(family, order) for family in (4, 6) for order in ('sender', 'receiver')]
UNION_EARLY_MS = 150
UNION_SHORT_MS = 850
MS = 1_000_000
MAX_PORT = 65535
UNION_FINISH_MS = 750
CONTROL_PORT = 9010


def observations(lines: list[bytes]) -> list[dict]:
    """Read structured receipts and leave console text out of reports."""
    records = [document(line) for line in lines if line.startswith(b'{')]
    return [row for row in records if isinstance(row, dict)]


def positive(value: object) -> bool:
    """Require a measured count and reject boolean flags."""
    return type(value) is int and value > 0


def verify_reuse(lines: list[bytes]) -> None:
    """Require continuous independent traffic and bounded retirement on both NAT64 legs."""
    rows = [row for row in observations(lines) if row.get('test') == 'T04']
    require(
        [row.get('stage', row.get('step')) for row in rows] == list(REUSE_STAGES),
        'Missing or repeated session reuse observation.',
    )

    for row, outcome in zip(rows, REUSE_STAGES.values(), strict=True):
        if outcome is None:
            duration = row.get('withdrawal_bound_ns')
            require(
                positive(duration)
                and duration <= WITHDRAWAL_NS
                and positive(row.get('post_cutoff_samples'))
                and positive(row.get('samples'))
                and row['samples'] >= row['post_cutoff_samples'] + 2
                and positive(row.get('static_rounds'))
                and row['static_rounds'] == row['samples'],
                'Unconfirmed session retirement or missing control.',
            )
            continue

        existing, fresh = outcome
        require(
            'existing' in row and row['existing'] is existing and row.get('fresh') is fresh,
            'Unexpected session access.',
        )
        for key, expected in (('static_legs', True), ('policy_legs', fresh)):
            legs = row.get(key)
            require(
                isinstance(legs, list)
                and len(legs) == TRANSLATION_LEGS
                and all(type(n) is int and (n > 0 if expected else n == 0) for n in legs),
                'Incomplete translation path measurements.',
            )


def verify_timings(rows: list[dict]) -> None:
    """Match the response sequence and the declared synthetic NAS retry budget."""
    attempts = [row for row in rows if 'request' in row]
    require(
        all(
            row.get('test') == 'T12'
            and row.get('request') in ('auth', 'acct')
            and positive(row.get('duration_ns'))
            and row.get('budget_s') == RETRY_SECONDS
            and row['duration_ns'] < RETRY_SECONDS * BILLION
            for row in attempts
        ),
        'Invalid admission response timing.',
    )

    answers = [row.get('reply_code') for row in attempts if row['request'] == 'auth']
    # Each mode uses one additional control login and its Start and Stop.
    count = len(SCOPES) * CASES + 1
    require(
        len(answers) == count * len(MODES)
        and all(positive(code) for code in answers)
        and answers[:count] == answers[count:]
        and len(attempts) - len(answers) >= len(MODES) * 2,
        'Missing or changed admission decisions.',
    )


def verify_matrix(lines: list[bytes]) -> None:
    """Require each paired admission scope and its interleaved traffic controls."""
    rows = observations(lines)
    verify_timings(rows)
    groups = [row for row in rows if 'scope' in row]
    watches = [row['continuous_probes'] for row in rows if 'continuous_probes' in row]
    require(
        [(row.get('mode'), row['scope']) for row in groups]
        == [(mode, name) for mode in MODES for name in SCOPES]
        and all(
            row.get('test') == 'T12' and row.get('cases') == CASES and row.get('matched') is True
            for row in groups
        )
        and len(watches) == len(groups)
        and all(positive(count) for count in watches),
        'Incomplete paired admission matrix.',
    )

    checks = [row for row in rows if 'sequence' in row]
    require(
        len(checks) == sum(watches) + 2 * (len(groups) + len(MODES))
        and len({row['sequence'] for row in checks}) == len(checks),
        'Missing or repeated delivery observation.',
    )
    packets = iter(checks)
    sample_counts = iter(watches)
    for mode in MODES:
        for _ in SCOPES:
            for _ in range(next(sample_counts)):
                check_packet(next(packets), PRIMARY, allowed=mode == 'enforce')
            check_packet(next(packets), PRIMARY, allowed=mode == 'enforce')
            check_packet(next(packets), VETO, allowed=False)
        check_packet(next(packets), PRIMARY, allowed=False)
        check_packet(next(packets), VETO, allowed=False)


def check_packet(row: dict, port: int, *, allowed: bool) -> None:
    """Verify actual delivery, reply, independent control and observation order."""
    require(
        row.get('port') == port
        and row.get('control') is True
        and positive(row.get('start_ns'))
        and positive(row.get('finish_ns'))
        and row['start_ns'] <= row['finish_ns']
        and all(
            row.get(key) is allowed
            for key in ('expected', 'delivered', 'expected_reply', 'replied')
        ),
        'Missing control or inconsistent forwarding observation.',
    )


def verify_timers(lines: list[bytes], suite: str) -> None:
    """Check every timing interval and require traffic near the actual cutoff."""
    rows = [row for row in observations(lines) if row.get('test') == 'T05']
    timers = [row for row in rows if row.get('step') == 'timer']
    require(
        [(row.get('side'), row.get('role')) for row in timers]
        == [(side, role) for side in ('from4', 'to6') for role in ('open', 'match')],
        'Missing or repeated kernel expiry measurement.',
    )
    for row in timers:
        earliest = row.get('earliest_ms_before')
        latest = row.get('latest_ms_before')
        duration = row.get('read_ms')
        require(
            all(type(value) is int for value in (earliest, latest, duration))
            and 0 <= latest <= earliest <= MAX_EARLY_MS
            and earliest - latest == duration,
            'Timer bounds include a possible late or premature expiry.',
        )

    finished = [row for row in rows if row.get('step') == 'busy_expiry']
    require(len(finished) == 1, 'Incomplete expiry trial.')
    summary = finished[0]
    require(
        summary.get('withdrawal_ms') == GUARDS[suite]
        and positive(summary.get('controls'))
        and positive(summary.get('updates'))
        and summary['updates'] > 1
        and all(
            positive(summary.get(k)) and summary[k] <= BUSY_MS
            for k in ('tcp_last_before_ms', 'udp_last_before_ms')
        ),
        'Missing renewal or continuous delivery near expiry.',
    )


def union_plan(removed: str) -> list[tuple[str, int, bool]]:
    """Derive expected TCP delivery and stream reuse from the T02 test sequence."""
    # The sender covers both ports. Only port 443 has a second basis.
    both = {443, 444}
    narrow = {443}
    first, survivor = (both, narrow) if removed == 'sender' else (narrow, both)
    stages = [
        (set(), 'fresh'),
        (first, 'fresh'),
        (both, 'open'),
        (both, 'reordered'),
        (survivor, 'withdrawn'),
        (set(), 'closed'),
        (both, 'open-timed'),
        (survivor, 'expired'),
        (survivor, 'renewed'),
        (set(), 'closed-timed'),
    ]
    plan = []
    for allowed, stage in stages:
        plan.append(('control', CONTROL_PORT, True))
        if stage in ('reordered', 'withdrawn', 'closed'):
            plan.extend(('open', port, port in allowed) for port in UNION_PORTS)
        if stage in ('expired', 'renewed', 'closed-timed'):
            plan.extend(('open-timed', port, port in allowed) for port in UNION_PORTS)
        label = stage if stage in ('open', 'open-timed') else 'fresh'
        plan.extend((label, port, port in allowed) for port in UNION_PORTS)
        if stage == 'open':
            plan.append(('reverse', 443, False))
    return plan


def check_union_packets(rows: list[dict], family: int, removed: str) -> None:
    """Distinguish an established connection from a replacement or a fresh attempt."""
    expected = union_plan(removed)
    require(len(rows) == len(expected), 'Missing endpoint union observations.')
    streams = {}
    endpoints = rows[0].get('source'), rows[0].get('target')
    require(
        all(isinstance(address, str) and address for address in endpoints)
        and endpoints[0] != endpoints[1],
        'Missing endpoints for the TCP union check.',
    )
    previous = 0
    for index, (row, (name, port, allowed)) in enumerate(zip(rows, expected, strict=True)):
        check_packet(row, port, allowed=allowed)
        source = row.get('source_port')
        initiator = int(name == 'reverse')
        require(
            row.get('family') == family
            and row.get('initiator') == initiator
            and row.get('destination') == 1 - initiator
            and row.get('source') == endpoints[initiator]
            and row.get('target') == endpoints[1 - initiator]
            and row.get('service') == port
            and row['start_ns'] >= previous
            and positive(source)
            and source <= MAX_PORT,
            'Incorrect endpoint union path or timing.',
        )
        previous = row['finish_ns']
        key = (name, port, index if name == 'fresh' else None)
        require(streams.setdefault(key, source) == source, 'Established TCP stream replaced.')
    require(len(set(streams.values())) == len(streams), 'Fresh TCP attempt reused a stream.')


def verify_union(lines: list[bytes]) -> None:
    """Check both orders, both families and a real expiry window before guard closure."""
    rows = observations(lines)
    marks = [i for i, row in enumerate(rows) if row.get('test') == 'T02']
    labels = [
        (rows[i].get('family'), rows[i].get('removed_first'), rows[i].get('step')) for i in marks
    ]
    require(
        labels
        == [
            (family, order, step)
            for family, order in UNION_ORDERS
            for step in ('union_start', 'endpoint_union')
        ],
        'Missing or repeated endpoint union case.',
    )
    seen = set()
    for (family, order), start, end in zip(UNION_ORDERS, marks[::2], marks[1::2], strict=True):
        result = rows[end]
        require(
            (result.get('controls'), result.get('fresh'), result.get('existing')) == (10, 20, 12)
            and positive(result.get('before_ms'))
            and UNION_EARLY_MS < result['before_ms'] <= UNION_SHORT_MS
            and type(result.get('after_ms')) is int
            and positive(result.get('finish_ms'))
            and 0 <= result['after_ms'] <= result['finish_ms'] < UNION_FINISH_MS,
            'Endpoint union expiry window was not established.',
        )
        probes = [row for row in rows[start + 1 : end] if 'sequence' in row]
        sequences = [row['sequence'] for row in probes]
        require(
            all(isinstance(s, str) and s and s not in seen for s in sequences)
            and len(set(sequences)) == len(probes),
            'Repeated endpoint union sequence.',
        )
        seen.update(sequences)
        check_union_packets(probes, family, order)

        # The eighth control starts the unrenewed check. The ninth follows
        # a new publication. Account for one whole tick of sample rounding.
        controls = [i for i, row in enumerate(probes) if row['port'] == CONTROL_PORT]
        expiry, renewal = controls[7:9]
        pause = probes[expiry]['start_ns'] - probes[expiry - 1]['finish_ns']
        elapsed = probes[renewal - 1]['finish_ns'] - probes[expiry]['start_ns']
        require(
            pause >= (result['before_ms'] + result['after_ms'] - 1) * MS
            and elapsed <= (result['finish_ms'] - result['after_ms'] + 1) * MS,
            'Measured TCP packets do not bracket the reported expiry.',
        )
