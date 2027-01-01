"""Check the independent TCP oracle applied to paired VM console data."""

import tempfile
import unittest
from pathlib import Path

from lanrith.contracts.release.release import ReleaseError, canonical
from scripts.qualify import policy_agent as runner
from scripts.qualify import policy_traffic as traffic


def transcript(family: int, first: str) -> list[dict]:
    """Construct independent stream identities and packet timings for one case."""
    trial = {'test': 'T02', 'family': family, 'removed_first': first}
    rows = [trial | {'step': 'union_start'}]
    endpoints = ('left', 'right')
    now = 1_000_000

    def packet(port: int, stream: int, *, ok: bool, reverse: bool = False) -> None:
        nonlocal now
        source = int(reverse)
        rows.append(
            {
                'family': family,
                'port': port,
                'service': port,
                'source_port': stream,
                'initiator': source,
                'destination': 1 - source,
                'source': endpoints[source],
                'target': endpoints[1 - source],
                'sequence': f'{first}-{family}-{len(rows)}',
                'control': True,
                'start_ns': now,
                'finish_ns': now + 100,
                'expected': ok,
                'delivered': ok,
                'expected_reply': ok,
                'replied': ok,
            }
        )
        now += 1_000_000

    initial, remaining = (444, 443) if first == 'sender' else (443, 444)
    latest = (0, initial, 444, 444, remaining, 0, 444, remaining, remaining, 0)
    elapsed_stage = 7
    open_stage = 2
    for stage, highest in enumerate(latest):
        if stage == elapsed_stage:
            now += 310_000_000
        packet(9010, 10000, ok=True)
        if stage in (3, 4, 5, 7, 8, 9):
            for port in (443, 444):
                packet(port, (12000 if stage < elapsed_stage else 13000) + port, ok=port <= highest)
        for port in (443, 444):
            base = {2: 12000, 6: 13000}.get(stage, 20000 + 10 * stage)
            packet(port, base + port, ok=port <= highest)
        if stage == open_stage:
            packet(443, 11000, ok=False, reverse=True)
    rows.append(
        trial
        | {
            'step': 'endpoint_union',
            'controls': 10,
            'fresh': 20,
            'existing': 12,
            'before_ms': 300,
            'after_ms': 10,
            'finish_ms': 30,
        }
    )
    return rows


class UnionReview(unittest.TestCase):
    """Reject a plausible summary whose individual TCP attempts disagree."""

    def setUp(self) -> None:
        """Preserve a full reference sequence for each negative observation."""
        self.rows = [
            row
            for family in (4, 6)
            for role in ('sender', 'receiver')
            for row in transcript(family, role)
        ]

    def test_success_marker_requires_two_families_and_both_orders(self) -> None:
        """The candidate reviewer must inspect each of the four sequences."""
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        log = directory / 'differential.log'
        marker = b'POLICY_VM_PASS differential\n'
        records = b''.join(canonical(row) + b'\n' for row in self.rows)
        log.write_bytes(records + marker)
        runner.verify_console(log, 'differential', {})

        for broken in (b'', records + records, records.split(b'\n', 1)[1]):
            log.write_bytes(broken + marker)
            with self.assertRaises(ReleaseError):
                runner.verify_console(log, 'differential', {})

    def test_missing_or_contradictory_packet(self) -> None:
        """Keep a fresh attempt distinct from resuming the original TCP stream."""
        records = [canonical(r) for r in self.rows]
        with self.assertRaises(ReleaseError):
            traffic.verify_union(records[:4] + records[5:])

        for index, change in [
            (1, {'control': False}),
            (2, {'replied': True}),
            (3, {'sequence': self.rows[2]['sequence']}),
            (4, {'source': 'other'}),
            (5, {'source_port': self.rows[2]['source_port']}),
            (10, {'initiator': 0}),
            (12, {'source_port': 31000}),
            (14, {'delivered': False}),
            (30, {'expected_reply': False}),
            (44, {'existing': 11}),
            (44, {'finish_ms': 750}),
            (44, {'after_ms': -1}),
            (44, {'before_ms': 600}),
            (44, {'finish_ms': 11}),
        ]:
            with self.subTest(index=index, fields=list(change)):
                changed = records.copy()
                changed[index] = canonical(self.rows[index] | change)
                with self.assertRaises(ReleaseError):
                    traffic.verify_union(changed)
