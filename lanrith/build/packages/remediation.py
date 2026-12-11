"""Keep confirmed upstream-unfixed findings visible without blocking independent fixes."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from typing import TYPE_CHECKING

from lanrith.build.https import HTTPSRequest
from lanrith.contracts.release.release import ReleaseError, canonical, require, unique

if TYPE_CHECKING:
    from collections.abc import Callable


POLICY = 'block-available-fixes-and-unknown-coverage'
MAX_ADVISORY_BYTES = 2 * 1024 * 1024


def osv_advisory(identity: str) -> dict:
    """Retrieve complete advisory evidence from the fixed OSV origin."""
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}', identity), 'Invalid advisory ID.')
    try:
        with HTTPSRequest('https://api.osv.dev/v1/vulns/' + identity).open(
            timeout=30, same_origin=True
        ) as response:
            raw = response.read(MAX_ADVISORY_BYTES + 1)
    except (OSError, ValueError) as error:
        message = 'Advisory patch availability could not be retrieved.'
        raise ReleaseError(message) from error
    require(0 < len(raw) <= MAX_ADVISORY_BYTES, 'Advisory evidence exceeds its bound.')
    value = json.loads(raw, object_pairs_hook=unique)
    require(
        value.get('id') == identity and not value.get('withdrawn'), 'Advisory identity changed.'
    )
    return value


def osv_unfixed(value: dict, package: dict) -> bool:
    """Confirm open affected ranges for the exact package, never infer from missing coverage."""
    require(
        isinstance(value.get('id'), str)
        and not value.get('withdrawn')
        and isinstance(value.get('affected'), list)
        and set(package) == {'ecosystem', 'name'},
        'Unfixed advisory evidence is malformed or withdrawn.',
    )
    affected = [
        item
        for item in value['affected']
        if {key: item.get('package', {}).get(key) for key in package} == package
    ]
    require(affected, 'Advisory does not cover the exact affected package.')
    for item in affected:
        ranges = item.get('ranges')
        require(isinstance(ranges, list) and ranges, 'Advisory has unknown affected ranges.')
        for interval in ranges:
            events = interval.get('events')
            require(
                interval.get('type') in ('SEMVER', 'ECOSYSTEM', 'GIT')
                and isinstance(events, list)
                and events
                and all(
                    isinstance(event, dict)
                    and len(event) == 1
                    and next(iter(event)) in ('introduced', 'fixed', 'last_affected', 'limit')
                    and isinstance(next(iter(event.values())), str)
                    and next(iter(event.values()))
                    for event in events
                )
                and 'introduced' in events[0],
                'Advisory range evidence is incomplete.',
            )
            if any(set(event) != {'introduced'} for event in events):
                return False
    return True


def waiting_record(identity: str, query: dict, advisory: dict, source: str) -> dict:
    """Bind the remaining risk to exact upstream evidence and an observation time."""
    return {
        'id': identity,
        'query': query,
        'state': 'awaiting-upstream-fix',
        'reason': 'The authoritative advisory lists no patched version for this package.',
        'source': source,
        'advisory_sha256': hashlib.sha256(canonical(advisory)).hexdigest(),
        'advisory': advisory,
        'observed_at': dt.datetime.now(dt.UTC).isoformat(),
    }


def classify(value: dict, *, read: Callable | None = None) -> dict:
    """Preserve every finding while separately identifying those that block admission."""
    read = read or osv_advisory
    blocking, waiting, records = [], [], {}
    for finding in value['findings']:
        query = finding['query']
        if 'package' not in query:
            blocking.append(finding)
            continue  # Commit-only coverage cannot establish a package's patch availability.
        for identity in finding['advisories']:
            if identity not in records:
                records[identity] = read(identity)
            advisory = records[identity]
            require(advisory.get('id') == identity, 'Unfixed advisory identity differs.')
            if osv_unfixed(advisory, query['package']):
                waiting.append(
                    waiting_record(
                        identity, query, advisory, 'https://api.osv.dev/v1/vulns/' + identity
                    )
                )
            else:
                blocking.append({**finding, 'advisories': [identity]})
    return {
        **value,
        'admission_policy': POLICY,
        'blocking_findings': blocking,
        'awaiting_upstream_fixes': waiting,
        'admission_result': 'fail' if blocking else 'pass',
    }


def source_unfixed(advisory: dict) -> bool:
    """Require an explicit null patched-version field in every affected source record."""
    affected = advisory.get('vulnerabilities')
    return bool(
        re.fullmatch(r'GHSA-[A-Za-z0-9-]+', advisory.get('ghsa_id', ''))
        and not advisory.get('withdrawn_at')
        and isinstance(affected, list)
        and affected
        and all(
            isinstance(item, dict)
            and 'patched_versions' in item
            and item['patched_versions'] is None
            for item in affected
        )
    )
