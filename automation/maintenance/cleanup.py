"""Delete only temporary artifacts from completed, explicitly known workflows."""

from __future__ import annotations

import datetime as dt
import re
from typing import TYPE_CHECKING

from automation.common import api, canonical, digest, now, repository, require, timestamp
from automation.maintenance import audit_archive, cache_cleanup

if TYPE_CHECKING:
    from collections.abc import Callable


TEMPORARY = re.compile(
    r'^(?:unsigned-package-(?:qualification|stage)|qualified-base|attested-base|package-stage|'
    r'unsigned-build-cache|untrusted-build-cache|verified-build-cache|synthetic-inline-cache|'
    r'qualified-release|attested-release|qualified-(?:amd64|arm64)|'
    r'assessed-inventories|signed-assessments|security-proposal|security-decision|'
    r'remediation-completion|runner-capacity-(?:plan|result)|runner-disk-(?:packages|native)|publication-verification|attested-publication|security-proposal-audit|security-proposal-result|'
    r'security-approved-decision|security-admission-decision|package-security-diagnostics|cleanup-plan|cleanup-result|attested-maintenance-(?:proposal|decision|cleanup|cleanup-result|publication|capacity-plan|capacity-result|completion))(?:-[0-9]+)?$'
)
WORKFLOWS = {
    'Package qualification',
    'Release',
    'Retained release security',
    'Check',
    'CI',
    'Propose dependency updates',
    'Security update review',
    'Recover insufficient runner capacity',
}


def _artifact_runs(
    repo: str, get: Callable[..., dict | list], storage: dict
) -> list[tuple[dict, int, dict]]:
    endpoint = 'repos/' + repo + '/actions/artifacts?per_page=100'
    pages = get(endpoint, paginate=True)
    runs = {}
    candidates = []
    for page in pages:
        require(isinstance(page.get('artifacts'), list), 'Incomplete artifact enumeration.')
        for artifact in page['artifacts']:
            if not artifact.get('expired'):
                storage['artifact_count'] += 1
                storage['artifact_bytes'] += artifact['size_in_bytes']
                created = artifact.get('created_at')
                if created and (
                    not storage['oldest_created_at'] or created < storage['oldest_created_at']
                ):
                    storage['oldest_created_at'] = created
            if not TEMPORARY.fullmatch(artifact['name']) or artifact.get('expired'):
                continue
            run_id = artifact.get('workflow_run', {}).get('id')
            if not run_id:
                continue
            if run_id not in runs:
                runs[run_id] = get('repos/' + repo + '/actions/runs/' + str(run_id))
            run = runs[run_id]
            candidates.append((artifact, run_id, run))
    return candidates


def _retained_artifacts(
    repo: str,
    candidates: list[tuple[dict, int, dict]],
    clock: dt.datetime,
    get: Callable[..., dict | list],
) -> list[dict]:
    # Keep one final signed bundle, for at most one day, from the latest failed
    # release. Intermediate stages and older failed releases remain disposable.
    retry_candidates = [
        (a, rid, r)
        for a, rid, r in candidates
        if r['name'] == 'Release'
        and r['status'] == 'completed'
        and r.get('conclusion') == 'failure'
        and re.fullmatch(r'attested-(?:base|release)(?:-[0-9]+)?', a['name'])
        and clock - timestamp(a.get('created_at', r['updated_at'])) < dt.timedelta(days=1)
    ]
    retained = []
    if retry_candidates:
        latest = get(
            'repos/' + repo + '/actions/workflows/release.yml/runs?status=completed&per_page=1'
        )['workflow_runs']
        require(
            isinstance(latest, list) and len(latest) <= 1, 'Incomplete latest release observation.'
        )
        if latest and latest[0]['conclusion'] == 'failure':
            eligible = [a for a, rid, _ in retry_candidates if rid == latest[0]['id']]
            if eligible:
                retained = [max(eligible, key=lambda a: a['id'])]
    return retained


class _AuditArchives:
    """Cache authenticated receipts while examining one cleanup inventory."""

    def __init__(self, repo: str, get: Callable) -> None:
        self.repo = repo
        self.get = get
        self.receipts = {}

    def covers(self, artifact: dict, run_id: int, run: dict) -> bool:
        protected = audit_archive.protected_topic(artifact['name'])
        if protected is None:
            return True

        topic, attempt = protected
        source_id = artifact['id'] if attempt is None else None
        key = run_id, topic, attempt, source_id
        if key not in self.receipts:
            self.receipts[key] = audit_archive.verified(
                self.repo,
                run_id,
                run,
                audit_archive.ArchiveSelection(topic, attempt, source_id),
                get=self.get,
            )
        return bool(self.receipts[key])


def plan(
    repo: str, *, get: Callable[..., dict | list] = api, clock: dt.datetime | None = None
) -> dict:
    """Build a cleanup plan from the current temporary artifact inventory."""
    clock = clock or dt.datetime.now(dt.UTC)
    result = []
    storage = {'artifact_count': 0, 'artifact_bytes': 0, 'oldest_created_at': None}
    candidates = _artifact_runs(repo, get, storage)
    storage['active_handoff_bytes'] = sum(
        a['size_in_bytes'] for a, _run_id, run in candidates if run['status'] != 'completed'
    )
    retained = _retained_artifacts(repo, candidates, clock, get)
    retained_ids = {a['id'] for a in retained}
    archives = _AuditArchives(repo, get)
    retained_audits = []
    for artifact, run_id, run in candidates:
        # Active consumers and the short retry window are always protected.
        if artifact['id'] in retained_ids:
            continue
        if (
            run['status'] != 'completed'
            or run['name'] not in WORKFLOWS
            or clock - timestamp(run['updated_at']) < dt.timedelta(hours=2)
        ):
            continue
        if not archives.covers(artifact, run_id, run):
            retained_audits.append(
                {
                    'id': artifact['id'],
                    'name': artifact['name'],
                    'run_id': run_id,
                    'size_in_bytes': artifact['size_in_bytes'],
                    'reason': 'No authenticated complete immutable audit archive.',
                }
            )
            continue

        result.append(
            {
                'id': artifact['id'],
                'name': artifact['name'],
                'size_in_bytes': artifact['size_in_bytes'],
                'run_id': run_id,
                'completed_at': run['updated_at'],
            }
        )
    return {
        'schema': 1,
        'kind': 'temporary-artifact-cleanup',
        'repository': repo,
        'created_at': clock.isoformat(),
        'reason': 'Completed workflow handoffs and duplicate build outputs; durable release assets '
        'are excluded.',
        'bytes': sum(a['size_in_bytes'] for a in result),
        'storage_observation': storage,
        'artifacts': result,
        'build_caches': cache_cleanup.plan(repo, get=get, clock=clock),
        'retained_audit_artifacts': retained_audits,
        'retained_retry_artifacts': [
            {
                'id': a['id'],
                'name': a['name'],
                'run_id': a['workflow_run']['id'],
                'size_in_bytes': a['size_in_bytes'],
                'reason': 'Latest failed release final attested bundle; maximum one day.',
            }
            for a in retained
        ],
    }


def execute(record: dict, *, progress: Callable[[dict], None] | None = None) -> dict:
    """Apply a temporary artifact cleanup plan and record the results."""
    repository(record['repository'])
    require(
        record['schema'] == 1 and record['kind'] == 'temporary-artifact-cleanup',
        'Invalid cleanup record.',
    )
    result = {
        'schema': 1,
        'kind': 'temporary-artifact-cleanup-result',
        'repository': record['repository'],
        'plan_sha256': digest(canonical(record)),
        'started_at': now(),
        'deleted': [],
        'already_absent': [],
        'result': 'in-progress',
    }

    def save() -> None:
        if progress:
            progress(result)

    save()
    archives = _AuditArchives(record['repository'], api)
    try:
        for artifact in record['artifacts']:
            require(
                TEMPORARY.fullmatch(artifact['name']),
                'Cleanup record contains a durable or unknown artifact.',
            )
            current = api(
                'repos/' + record['repository'] + '/actions/runs/' + str(artifact['run_id'])
            )
            require(
                current['status'] == 'completed'
                and current['name'] in WORKFLOWS
                and current['updated_at'] == artifact['completed_at'],
                'A workflow changed after cleanup planning.',
            )
            require(
                archives.covers(artifact, artifact['run_id'], current),
                'Audit evidence has no authenticated immutable archive; deletion refused.',
            )
            actual = api(
                'repos/' + record['repository'] + '/actions/artifacts/' + str(artifact['id']),
                missing_ok=True,
            )
            if actual is None:
                # GitHub may expire an artifact between planning and deletion.
                # This is an absence observation, never a claimed successful delete.
                result['already_absent'].append(artifact['id'])
                save()
                continue
            require(
                actual['name'] == artifact['name']
                and actual['workflow_run']['id'] == artifact['run_id']
                and actual['size_in_bytes'] == artifact['size_in_bytes'],
                'Artifact differs from the archived cleanup record.',
            )
            api(
                'repos/' + record['repository'] + '/actions/artifacts/' + str(artifact['id']),
                method='DELETE',
            )
            result['deleted'].append(artifact['id'])
            save()
        if record.get('build_caches'):

            def cache_progress(value: dict) -> None:
                result['build_caches'] = value
                save()

            result['build_caches'] = cache_cleanup.execute(
                record['build_caches'], request=api, progress=cache_progress
            )
        result['result'] = 'pass'
    except Exception as error:
        result['result'] = 'blocked'
        result['error'] = str(error)[-2000:]
        raise
    finally:
        result['completed_at'] = now()
        save()
    return result
