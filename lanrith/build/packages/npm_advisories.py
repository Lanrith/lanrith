"""Use the same npm and OSV advisory coverage at every dependency gate."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from typing import TYPE_CHECKING, Protocol

from lanrith.build.https import HTTPSRequest
from lanrith.build.packages import advisories, remediation
from lanrith.contracts.release.release import ReleaseError, canonical, require, unique

if TYPE_CHECKING:
    from pathlib import Path


BULK_URL = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk'
GITHUB_URL = 'https://api.github.com/advisories/'
GHSA = re.compile(
    r'GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}'
)
MAX_IDENTITIES = 1000
MAX_VERSION_BATCHES = 16
MAX_RESPONSE = 16 * 1024 * 1024
MAX_PACKAGE_ADVISORIES = 100
NPM_LOCKFILE_VERSION = 3


class MetadataRequest(Protocol):
    """Retrieve bounded public metadata, optionally archiving the raw response."""

    def __call__(self, url: str, *, data: dict | None = None, maximum: int = MAX_RESPONSE) -> bytes:
        """Return the response bytes from an approved HTTPS metadata origin."""
        ...


def fetch(url: str, *, data: dict | None = None, maximum: int = MAX_RESPONSE) -> bytes:
    """Fetch public advisory metadata without credentials or cross-origin redirects."""
    require(
        url == BULK_URL or (url.startswith(GITHUB_URL) and GHSA.fullmatch(url[len(GITHUB_URL) :])),
        'Unapproved npm advisory origin.',
    )
    request = HTTPSRequest(
        url,
        data=canonical(data) if data is not None else None,
        headers={'Content-Type': 'application/json', 'Accept': 'application/vnd.github+json'},
    )
    with request.open(timeout=90, same_origin=True) as response:
        raw = response.read(maximum + 1)
    require(0 < len(raw) <= maximum, 'npm advisory response exceeds its bound.')
    return raw


def lock_modules(lock: dict) -> list[dict]:
    """Include every locked dependency, including development and optional packages."""
    require(lock.get('lockfileVersion') == NPM_LOCKFILE_VERSION, 'Unsupported npm lockfile.')
    modules = []
    for path, item in lock['packages'].items():
        if path:
            require(path.startswith('node_modules/'), 'Invalid npm lockfile path.')
            modules.append(
                {
                    'name': item.get('name', path.rsplit('node_modules/', 1)[-1]),
                    'version': item['version'],
                }
            )
    return modules


def _batches(modules: list[dict]) -> list[dict]:
    versions = defaultdict(set)
    require(
        isinstance(modules, list) and 0 < len(modules) <= MAX_IDENTITIES,
        'npm dependency coverage is empty or exceeds its bound.',
    )
    for item in modules:
        require(isinstance(item, dict), 'Invalid npm dependency record.')
        name, version = item.get('name'), item.get('version')
        require(
            isinstance(name, str)
            and re.fullmatch(r'(?:@[a-z0-9._-]+/)?[a-z0-9._-]+', name)
            and isinstance(version, str)
            and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?', version),
            'Invalid npm dependency identity.',
        )
        versions[name].add(version)
    count = max(map(len, versions.values()))
    require(count <= MAX_VERSION_BATCHES, 'Too many installed versions of one npm dependency.')
    batches = [{} for _ in range(count)]
    # One version per name binds each returned advisory to an exact installed version.
    # The npm service applies its own semver rules; do not approximate npm ranges here.
    for name, values in sorted(versions.items()):
        for index, version in enumerate(sorted(values)):
            batches[index][name] = [version]
    return batches


def bulk(modules: list[dict], *, request: MetadataRequest = fetch) -> dict:
    """Query npm's audit endpoint with exact version attribution and retained responses."""
    responses, findings = [], []
    total_bytes = 0
    for query in _batches(modules):
        raw = request(BULK_URL, data=query, maximum=MAX_RESPONSE)
        total_bytes += len(raw)
        require(total_bytes <= MAX_RESPONSE, 'Combined npm responses exceed their bound.')
        require(0 < len(raw) <= MAX_RESPONSE, 'npm advisory response exceeds its bound.')
        value = json.loads(raw, object_pairs_hook=unique)
        require(
            isinstance(value, dict) and set(value) <= set(query),
            'npm advisory response contains an unexpected package or error.',
        )
        responses.append(
            {'query': query, 'response': raw.decode(), 'sha256': hashlib.sha256(raw).hexdigest()}
        )
        for name, records in value.items():
            require(
                isinstance(records, list) and len(records) <= MAX_PACKAGE_ADVISORIES,
                'Invalid npm advisory result set.',
            )
            for record in records:
                url = record.get('url') if isinstance(record, dict) else None
                identity = (
                    url.removeprefix('https://github.com/advisories/')
                    if isinstance(url, str)
                    else ''
                )
                require(
                    GHSA.fullmatch(identity)
                    and url == 'https://github.com/advisories/' + identity
                    and record.get('severity') in ('info', 'low', 'moderate', 'high', 'critical')
                    and isinstance(record.get('vulnerable_versions'), str)
                    and record['vulnerable_versions'],
                    'Malformed npm advisory identity, severity or affected range.',
                )
                findings.append(
                    {
                        'query': {
                            'package': {'ecosystem': 'npm', 'name': name},
                            'version': query[name][0],
                        },
                        'advisories': [identity],
                        'source': 'npm',
                    }
                )
    return {'findings': findings, 'responses': responses}


def report(
    modules: list[dict], *, diagnostic: Path | None = None, request: MetadataRequest | None = None
) -> dict:
    """Collect both feeds; a missing feed never becomes a clean security assessment."""
    _batches(modules)
    queries = advisories.npm_queries(modules)
    feeds, errors, findings = {}, {}, []
    for name in ('npm', 'osv'):
        try:
            if name == 'npm':
                value = bulk(modules, request=request or fetch)
            else:
                value = advisories.report(queries, request=request)
            feeds[name] = value
            findings.extend(dict(item, source=name) for item in value['findings'])
        except (ValueError, OSError, KeyError, TypeError) as error:
            errors[name] = (
                str(error)[:500] if isinstance(error, ReleaseError) else type(error).__name__
            )
    result = {
        'schema': 1,
        'queries': queries,
        'feeds': feeds,
        'findings': findings,
        'errors': errors,
        'result': 'error' if errors else 'fail' if findings else 'pass',
    }
    result['feed_sha256'] = hashlib.sha256(canonical(result)).hexdigest()
    if diagnostic is not None:
        require(
            diagnostic.parent.is_dir() and not diagnostic.is_symlink(),
            'Unsafe npm advisory diagnostic path.',
        )
        diagnostic.write_bytes(canonical(result))
    require(not errors, 'npm advisory coverage is incomplete: ' + ', '.join(errors))
    return result


def github_advisory(identity: str, *, request: MetadataRequest = fetch) -> dict:
    """Require a current, reviewed GitHub advisory before selecting a security patch."""
    require(GHSA.fullmatch(identity), 'Invalid GitHub advisory identity.')
    raw = request(GITHUB_URL + identity, maximum=2 * 1024 * 1024)
    require(0 < len(raw) <= 2 * 1024 * 1024, 'GitHub advisory exceeds its bound.')
    value = json.loads(raw, object_pairs_hook=unique)
    require(
        isinstance(value, dict)
        and value.get('ghsa_id') == identity
        and value.get('type') == 'reviewed'
        and value.get('github_reviewed_at')
        and not value.get('withdrawn_at')
        and isinstance(value.get('vulnerabilities'), list),
        'GitHub advisory is unreviewed, withdrawn or malformed.',
    )
    return value


def fixed_versions(advisory: dict, package: str) -> list[str]:
    """Return the stable fix boundaries published for this exact npm package."""
    versions = []
    for item in advisory['vulnerabilities']:
        require(
            isinstance(item, dict) and isinstance(item.get('package'), dict),
            'Malformed GitHub advisory package record.',
        )
        if item.get('package') != {'ecosystem': 'npm', 'name': package}:
            continue
        fixed = item.get('first_patched_version')
        if isinstance(fixed, str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', fixed):
            versions.append(fixed)
    return versions


def admission_report(
    modules: list[dict], *, diagnostic: Path | None = None, request: MetadataRequest | None = None
) -> dict:
    """Retain complete findings and permit only explicit upstream-unfixed package records."""
    value = report(modules, diagnostic=diagnostic, request=request)
    blocking, waiting = [], []
    for finding in value['findings']:
        if finding['source'] == 'osv':
            reader = None
            if request is not None:

                def reader(identity: str) -> dict:
                    raw = request(
                        'https://api.osv.dev/v1/vulns/' + identity,
                        maximum=remediation.MAX_ADVISORY_BYTES,
                    )
                    return json.loads(raw, object_pairs_hook=unique)

            decision = remediation.classify({'findings': [finding]}, read=reader)
            blocking.extend(decision['blocking_findings'])
            waiting.extend(decision['awaiting_upstream_fixes'])
            continue
        for identity in finding['advisories']:
            advisory = github_advisory(identity, request=request or fetch)
            selected = [
                item
                for item in advisory['vulnerabilities']
                if item.get('package') == finding['query']['package']
            ]
            require(
                selected and all('first_patched_version' in item for item in selected),
                'npm advisory lacks explicit patch availability.',
            )
            if all(item['first_patched_version'] is None for item in selected):
                waiting.append(
                    remediation.waiting_record(
                        identity, finding['query'], advisory, GITHUB_URL + identity
                    )
                )
            else:
                blocking.append({**finding, 'advisories': [identity]})
    value.update(
        admission_policy=remediation.POLICY,
        blocking_findings=blocking,
        awaiting_upstream_fixes=waiting,
        admission_result='fail' if blocking else 'pass',
    )
    if diagnostic is not None:
        diagnostic.write_bytes(canonical(value))
    return value
