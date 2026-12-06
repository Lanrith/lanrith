"""Keep unsigned PR qualification available without claiming fresh release security."""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import io
import json
import re
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from lanrith.build.https import HTTPSRequest
from lanrith.build.release import trust
from lanrith.contracts.release.release import ReleaseError, canonical, read, require, unique

if TYPE_CHECKING:
    from collections.abc import Mapping

URL = 'https://security-tracker.debian.org/tracker/data/json'
MAX_JSON = 128 * 1024 * 1024
MAX_SNAPSHOT_AGE = dt.timedelta(days=7)
ASSETS = {
    'selection.json': 65536,
    'selection.json.intoto.jsonl': 4 * 1024 * 1024,
    'security.json': 4 * 1024 * 1024,
    'tracker.json.gz': 32 * 1024 * 1024,
}


def coverage(raw: bytes) -> dict:
    """Reject partial tracker exports before they can represent complete coverage."""
    require(0 < len(raw) <= MAX_JSON, 'Debian tracker exceeds the coverage limit.')
    value = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(value, dict), 'Debian tracker must be an object.')
    for source in ('linux', 'openssl', 'glibc', 'systemd'):
        records = value.get(source)
        require(
            isinstance(records, dict)
            and records
            and all(
                isinstance(item, dict) and isinstance(item.get('releases'), dict)
                for item in records.values()
            )
            and any(isinstance(item['releases'].get('trixie'), dict) for item in records.values()),
            'Debian tracker lacks required trixie coverage: ' + source,
        )
    return value


def allow_pr_snapshot(environment: Mapping[str, str]) -> bool:
    """Restrict the opt-in to the unsigned pull-request qualification workflow."""
    ref = environment.get('GITHUB_REF', '')
    return bool(
        environment.get('GITHUB_ACTIONS') == 'true'
        and environment.get('GITHUB_EVENT_NAME') == 'pull_request'
        and environment.get('GITHUB_REPOSITORY') == trust.REPOSITORY
        and re.fullmatch(r'refs/pull/[1-9][0-9]*/merge', ref)
        and environment.get('GITHUB_WORKFLOW_REF')
        == trust.REPOSITORY + '/.github/workflows/package-check.yml@' + ref
    )


def verified_snapshot(directory: Path, tag: str, now: dt.datetime) -> tuple[bytes, dict]:
    """Authenticate the selection and bind snapshot bytes and age to its provenance."""
    selection = trust.lock(directory / 'selection.json')
    require(selection['version'] == tag, 'Debian snapshot release identity differs.')
    trust.verify_selection(directory, selection)
    data = {
        name: read(directory / name, ASSETS[name]) for name in ('security.json', 'tracker.json.gz')
    }
    require(
        all(
            hashlib.sha256(raw).hexdigest() == selection['files'].get(name)
            for name, raw in data.items()
        ),
        'Debian snapshot bytes differ from their attested selection.',
    )
    security = json.loads(data['security.json'], object_pairs_hook=unique)
    stamp = dt.datetime.fromisoformat(security['assessed_at'])
    require(
        stamp.tzinfo is not None and dt.timedelta(0) <= now - stamp <= MAX_SNAPSHOT_AGE,
        'Verified Debian snapshot is stale or future-dated.',
    )
    require(
        security.get('production_qualified') is True
        and security.get('debian_feed', {}).get('mode', 'current') == 'current',
        'A PR fallback cannot seed another snapshot or a release.',
    )
    with gzip.GzipFile(fileobj=io.BytesIO(data['tracker.json.gz'])) as stream:
        raw = stream.read(MAX_JSON + 1)
    sources = coverage(raw)
    return raw, {
        'release': 'https://github.com/' + trust.REPOSITORY + '/releases/tag/' + tag,
        'assessed_at': stamp.isoformat(),
        'age_seconds': int((now - stamp).total_seconds()),
        'source_count': len(sources),
        'selection_sha256': hashlib.sha256(read(directory / 'selection.json', 65536)).hexdigest(),
        'attestation_sha256': hashlib.sha256(
            read(directory / 'selection.json.intoto.jsonl', ASSETS['selection.json.intoto.jsonl'])
        ).hexdigest(),
        'source_commit': selection['source_commit'],
        'signer_commit': selection['signer_commit'],
        'compressed_sha256': selection['files']['tracker.json.gz'],
    }


def release_snapshot(now: dt.datetime) -> tuple[bytes, dict]:
    """Retrieve only bounded public assets from the latest immutable production release."""
    with tempfile.TemporaryDirectory(prefix='lanrith-debian-feed.') as temporary:
        directory = Path(temporary)
        tag = trust.snapshot_files(directory, ASSETS)
        return verified_snapshot(directory, tag, now)


def prepare(directory: Path, *, pr_snapshot: bool = False) -> dict:
    """Prefer live coverage; use authenticated recent data only for opted-in PR builds."""
    now = dt.datetime.now(dt.UTC)
    record = {'schema': 1, 'url': URL, 'checked_at': now.isoformat(), 'mode': 'current'}
    raw = b''
    try:
        with HTTPSRequest(URL).open(timeout=90, same_origin=True) as response:
            raw = response.read(MAX_JSON + 1)
        coverage(raw)
    except (ValueError, OSError, TypeError) as error:
        record.update(
            mode='unavailable',
            error=str(error)[:500] if isinstance(error, ReleaseError) else type(error).__name__,
            failed_response_sha256=hashlib.sha256(raw).hexdigest() if raw else None,
        )
        (directory / 'debian-feed.json').write_bytes(canonical(record))
        if not pr_snapshot:
            raise
        raw, snapshot = release_snapshot(now)
        record.update(mode='snapshot', snapshot=snapshot)
    record['sha256'] = hashlib.sha256(raw).hexdigest()
    (directory / 'tracker.json.gz').write_bytes(gzip.compress(raw, mtime=0))
    (directory / 'debian-feed.json').write_bytes(canonical(record))
    return record
