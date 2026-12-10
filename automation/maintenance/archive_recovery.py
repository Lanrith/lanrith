"""Retry only failed audit publishers with retained signed evidence and a budget."""

import datetime as dt
import re
import urllib.parse
from collections.abc import Callable

from automation.common import GITHUB_PAGE_SIZE, api, require, timestamp
from automation.maintenance import audit_archive

PUBLISHERS = {
    '.github/workflows/security-review.yml': {'archive': 'decision'},
    '.github/workflows/update-inputs.yml': {'archive': 'proposal'},
    '.github/workflows/cleanup-artifacts.yml': {
        'archive': 'cleanup',
        'archive-result': 'cleanup-result',
    },
    '.github/workflows/release.yml': {
        'archive': 'publication',
        'archive-publication': 'publication',
        'archive-completion': 'completion',
    },
    '.github/workflows/retry-runner-capacity.yml': {
        'archive-plan': 'capacity-plan',
        'archive-result': 'capacity-result',
    },
}
JOB_PATH_LENGTH = 2
MAX_ATTEMPTS = 3
MAX_DISPATCHES = 5
MAX_FAILED_RUNS = 1000
EVENTS = frozenset(('workflow_run', 'workflow_dispatch', 'schedule', 'push'))


def supported_event(producer: dict) -> bool:
    """Recognize component notifications only for the protected dependency proposer."""
    return producer['event'] in EVENTS or (
        producer['event'] == 'repository_dispatch'
        and producer['path'] == '.github/workflows/update-inputs.yml'
    )


def _failed_publishers(repo: str, run_id: int, path: str, get: Callable) -> tuple[bool, list]:
    jobs = get(
        'repos/' + repo + '/actions/runs/' + str(run_id) + '/jobs?filter=latest&per_page=100'
    )
    require(
        jobs['total_count'] == len(jobs['jobs']) <= GITHUB_PAGE_SIZE,
        'Archive recovery job inventory is incomplete or exceeds its bound.',
    )
    failed = [j for j in jobs['jobs'] if j['conclusion'] == 'failure']
    publishers = []
    for job in failed:
        parts = job['name'].split(' / ')
        if (
            len(parts) >= JOB_PATH_LENGTH
            and parts[-1] == 'publish'
            and parts[-2] in PUBLISHERS[path]
        ):
            publishers.append((job, PUBLISHERS[path][parts[-2]]))
    other_failures = len(publishers) != len(failed)
    return other_failures, [
        (job, topic) for job, topic in publishers if not archived(repo, run_id, topic, get=get)
    ]


def _failed_runs(repo: str, clock: dt.datetime, get: Callable) -> list[dict]:
    query = urllib.parse.urlencode(
        {
            'branch': 'main',
            'status': 'failure',
            'per_page': 100,
            'created': '>=' + (clock - dt.timedelta(days=7)).isoformat(),
        }
    )
    responses = get('repos/' + repo + '/actions/runs?' + query, paginate=True)
    require(isinstance(responses, list) and responses, 'Failed-run recovery inventory is missing.')
    runs = [run for page in responses for run in page['workflow_runs']]
    require(
        all(page['total_count'] == len(runs) for page in responses)
        and len({run['id'] for run in runs}) == len(runs) <= MAX_FAILED_RUNS,
        'Failed-run recovery inventory is incomplete or exceeds its bound.',
    )
    return runs


def decisions(
    repo: str, reservations: dict, *, get: Callable = api, clock: dt.datetime | None = None
) -> tuple[list, list, set]:
    """Find failed publishers with signed evidence and an available recovery attempt."""
    clock = clock or dt.datetime.now(dt.UTC)
    actions, blockers, subjects = [], [], set()
    for producer in _failed_runs(repo, clock, get):
        path = producer['path']
        if (
            path not in PUBLISHERS
            or producer['head_branch'] != 'main'
            or not supported_event(producer)
            or producer.get('head_repository', {}).get('full_name') != repo
            or producer['status'] != 'completed'
            or producer['conclusion'] != 'failure'
        ):
            continue
        # A caller may still be settling its final artifact/job state.
        if clock - timestamp(producer['updated_at']) < dt.timedelta(minutes=5):
            continue
        run_id, attempt = producer['id'], producer['run_attempt']
        other_failures, publishers = _failed_publishers(repo, run_id, path, get)
        if not publishers:
            continue
        if other_failures:
            blockers.append(
                'Run '
                + str(run_id)
                + ': archive recovery also has non-publication failures; human repair required.'
            )
            continue
        artifacts = get(
            'repos/' + repo + '/actions/runs/' + str(run_id) + '/artifacts?per_page=100'
        )
        require(
            artifacts['total_count'] == len(artifacts['artifacts']) <= GITHUB_PAGE_SIZE,
            'Archive recovery artifact inventory is incomplete or exceeds its bound.',
        )
        for job, topic in publishers:
            subject = 'archive:' + str(run_id) + ':' + str(attempt) + ':' + str(job['id'])
            subjects.add(subject)
            evidence = [
                a
                for a in artifacts['artifacts']
                if not a['expired']
                and re.fullmatch('attested-maintenance-' + topic + r'-[1-9][0-9]*', a['name'])
            ]
            if not evidence:
                blockers.append(
                    'Run '
                    + str(run_id)
                    + ': signed '
                    + topic
                    + ' evidence is no longer available; do not recreate the lost decision.'
                )
            elif attempt >= MAX_ATTEMPTS or reservations.get(subject):
                blockers.append(
                    'Run '
                    + str(run_id)
                    + ': archive publication retry budget exhausted or dispatch already reserved.'
                )
            elif len(actions) < MAX_DISPATCHES:
                actions.append(
                    {
                        'kind': 'archive',
                        'subject': subject,
                        'run': run_id,
                        'attempt': attempt,
                        'job': job['id'],
                        'path': path,
                        'head': producer['head_sha'],
                        'topic': topic,
                        'evidence': [a['id'] for a in evidence],
                    }
                )
    return actions, blockers, subjects


def archived(repo: str, run_id: int, topic: str, *, get: Callable = api) -> bool:
    """Check for an already authenticated archive before retrying its publisher."""
    producer = get(f'repos/{repo}/actions/runs/{run_id}')
    selection = audit_archive.ArchiveSelection(topic)
    return audit_archive.verified(repo, run_id, producer, selection, get=get) is not None


def dispatch(repo: str, action: dict, *, request: Callable = api) -> None:
    """Recheck the selected job and request a retry for that publisher."""
    producer = request('repos/' + repo + '/actions/runs/' + str(action['run']))
    require(
        producer['run_attempt'] == action['attempt']
        and producer['head_sha'] == action['head']
        and producer['path'] == action['path']
        and producer['head_branch'] == 'main'
        and supported_event(producer)
        and producer.get('head_repository', {}).get('full_name') == repo
        and producer['status'] == 'completed'
        and producer['conclusion'] == 'failure',
        'Archive producer changed before recovery dispatch.',
    )
    job = request('repos/' + repo + '/actions/jobs/' + str(action['job']))
    require(
        job['run_id'] == action['run']
        and job['conclusion'] == 'failure'
        and job['status'] == 'completed'
        and len(job['name'].split(' / ')) >= JOB_PATH_LENGTH
        and job['name'].split(' / ')[-1] == 'publish'
        and PUBLISHERS[action['path']].get(job['name'].split(' / ')[-2]) == action['topic'],
        'Archive job changed before recovery dispatch.',
    )
    request('repos/' + repo + '/actions/jobs/' + str(action['job']) + '/rerun', method='POST')
