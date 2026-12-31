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
        'Missing control or inconsistent forwarding during admission.',
    )
