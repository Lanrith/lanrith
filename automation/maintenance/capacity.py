"""Retry only proven hosted-runner capacity failures, after durable intent archival."""

from __future__ import annotations

import io
import os
import re
import stat
import subprocess
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Never

from automation.common import (
    GITHUB_PAGE_SIZE,
    api,
    canonical,
    contents,
    digest,
    document,
    now,
    require,
    run,
    sha,
)
from automation.maintenance import audit_archive

if TYPE_CHECKING:
    from collections.abc import Callable


MAX_CAPACITY_REPORT_BYTES = 16 * 1024


GITHUB_ACTIONS_APP_ID = 15368
REPO = 'Lanrith/lanrith'
MINIMUM = 60 * 1024**3
MAX_ATTEMPTS = 3
MACOS_LABELS = frozenset({'macos-15', 'macos-15-intel'})
WORKFLOWS = {
    '.github/workflows/release.yml': 'Release',
    '.github/workflows/package-check.yml': 'Package qualification',
    '.github/workflows/check.yml': 'Check',
}
ROLES = {
    'build / packages': 'packages',
    'build / build': 'native',
    'Unsigned package compilation': 'packages',
    'Verify published packages and build TAYGA': 'packages',
    'Assemble filesystem and qualify services': 'native',
}


def artifact_report(repo: str, identity: int) -> dict:
    """Read the bounded capacity report from its GitHub artifact archive."""
    require(
        repo == REPO and type(identity) is int and identity > 0, 'Invalid capacity-report subject.'
    )
    raw = run(
        'gh', 'api', f'repos/{repo}/actions/artifacts/{identity}/zip', capture_output=True
    ).stdout
    require(0 < len(raw) <= MAX_CAPACITY_REPORT_BYTES, 'Capacity report archive exceeds its bound.')
    with zipfile.ZipFile(io.BytesIO(raw)) as packed:
        members = packed.infolist()
        require(len(members) == 1, 'Capacity report must have one member.')
        member = members[0]
        require(
            member.filename == 'runner-disk.json'
            and not stat.S_ISLNK(member.external_attr >> 16)
            and 0 < member.file_size <= MAX_CAPACITY_REPORT_BYTES,
            'Invalid capacity-report envelope.',
        )
        return document(packed.read(member), maximum=MAX_CAPACITY_REPORT_BYTES)


@dataclass(frozen=True)
class CapacitySources:
    """Read the run, reviewed preparation script and bounded disk report for one assessment."""

    get: Callable = api
    read_source: Callable[[str, str, str], bytes] = contents
    load_report: Callable[[str, int], dict] = artifact_report


class _IneligibleRunError(Exception):
    """A completed run falls outside automatic capacity recovery."""


def _ineligible(reason: str) -> Never:
    raise _IneligibleRunError(reason)


def _failed_run(repo: str, event: dict, get: Callable) -> dict:
    trigger = event.get('workflow_run') or {}
    if (
        event.get('action') != 'completed'
        or event.get('repository', {}).get('full_name') != repo
        or type(trigger.get('id')) is not int
        or trigger['id'] <= 0
    ):
        _ineligible('Unsupported workflow event.')
    current = get(f'repos/{repo}/actions/runs/{trigger["id"]}')
    require(current['id'] == trigger['id'], 'Run identity differs from the requested resource.')
    if any(
        current.get(key) != trigger.get(key) for key in ('head_sha', 'run_attempt', 'path', 'event')
    ):
        _ineligible('A newer run attempt or source superseded this event.')
    if (
        current['status'] != 'completed'
        or current['conclusion'] not in ('failure', 'cancelled')
        or current.get('path') not in WORKFLOWS
        or current.get('name') != WORKFLOWS[current['path']]
        or current.get('head_repository', {}).get('full_name') != repo
    ):
        _ineligible('The run is not a failed, supported same-repository build.')
    if type(current['run_attempt']) is not int or current['run_attempt'] <= 0:
        _ineligible('Invalid run-attempt identity.')
    return current


def _pull_request(repo: str, current: dict, main: str, get: Callable) -> int | None:
    number = None
    if current['path'].endswith('/release.yml'):
        if (
            current['event'] not in ('push', 'workflow_dispatch')
            or current['head_branch'] != 'main'
            or current['head_sha'] != main
        ):
            _ineligible('The release does not build current protected Main.')
    else:
        if current['event'] != 'pull_request':
            _ineligible('Only pull-request qualification can be recovered automatically.')
        associated = current.get('pull_requests', [])
        if len(associated) != 1 or type(associated[0].get('number')) is not int:
            _ineligible('Qualification does not identify one PR.')
        number = associated[0]['number']
        pr = get(f'repos/{repo}/pulls/{number}')
        if (
            pr['state'] != 'open'
            or pr['draft']
            or pr['head']['repo']['full_name'] != repo
            or pr['head']['sha'] != current['head_sha']
            or pr['base']['sha'] != main
            or pr['base']['ref'] != 'main'
            or associated[0].get('head', {}).get('sha') != pr['head']['sha']
            or associated[0].get('base', {}).get('sha') != main
        ):
            _ineligible('The PR, tested head or protected base changed.')
    return number


def _failed_preparation(repo: str, current: dict, get: Callable) -> dict:
    jobs = get(f'repos/{repo}/actions/runs/{current["id"]}/jobs?filter=latest&per_page=100')
    require(
        jobs['total_count'] <= GITHUB_PAGE_SIZE and len(jobs['jobs']) == jobs['total_count'],
        'Incomplete capacity job enumeration.',
    )
    failed = [job for job in jobs['jobs'] if job['conclusion'] == 'failure']
    if len(failed) != 1 or failed[0]['name'] not in ROLES:
        _ineligible('Failure is not confined to one compiler/native job.')
    job = failed[0]
    wrong_workflow = (current['path'].endswith('/release.yml')) != job['name'].startswith(
        'build / '
    )
    if (
        wrong_workflow
        or job['status'] != 'completed'
        or [s['name'] for s in job['steps'] if s['conclusion'] == 'failure']
        != ['Prepare hosted runner disk']
    ):
        _ineligible('A build, test, scanner or other preparation step failed.')
    build_steps = (
        'Compile and assess packages without privileged containers',
        'Assemble and qualify the exact package stage on a separate VM',
    )
    if any(s['name'] in build_steps and s['conclusion'] != 'skipped' for s in job['steps']):
        _ineligible('Compilation or native qualification has already executed.')
    return job


def _unacquired_runner(
    repo: str, current: dict, source: str, sources: CapacitySources
) -> dict | None:
    """Recognize GitHub's own capacity annotation before any workstation code ran."""
    jobs = sources.get(f'repos/{repo}/actions/runs/{current["id"]}/jobs?filter=latest&per_page=100')
    require(
        jobs['total_count'] <= GITHUB_PAGE_SIZE and len(jobs['jobs']) == jobs['total_count'],
        'Incomplete hosted-runner job enumeration.',
    )
    prefix = 'preflight / ' if current['path'].endswith('/package-check.yml') else ''
    names = {prefix + f'workstation ({label}, python3.12)': label for label in MACOS_LABELS}
    selected = [
        job
        for job in jobs['jobs']
        if job['name'] in names
        and job['status'] == 'completed'
        and job['conclusion'] == 'cancelled'
        and job.get('steps') == []
        and job.get('labels') == [names[job['name']]]
        and job.get('runner_id') == 0
        and job.get('runner_name') == ''
    ]
    if len(selected) != 1 or current['path'].endswith('/release.yml'):
        return None
    job = selected[0]
    # The aggregate gate fails when its prerequisite is abandoned. Any other
    # failed/cancelled job is a separate cause and cannot be retried by this rule.
    if any(
        other['status'] != 'completed'
        or (
            other['id'] != job['id']
            and other['conclusion'] not in ('success', 'skipped')
            and not (
                other['name'] == prefix + 'Required checks' and other['conclusion'] == 'failure'
            )
        )
        for other in jobs['jobs']
    ):
        return None
    check = sources.get(f'repos/{repo}/check-runs/{job["id"]}')
    if (
        check.get('id') != job['id']
        or check.get('head_sha') != current['head_sha']
        or check.get('app', {}).get('id') != GITHUB_ACTIONS_APP_ID
        or check.get('conclusion') != 'cancelled'
        or not 0 < check.get('output', {}).get('annotations_count', 0) <= GITHUB_PAGE_SIZE
    ):
        return None
    annotations = sources.get(f'repos/{repo}/check-runs/{job["id"]}/annotations?per_page=100')
    require(
        len(annotations) == check['output']['annotations_count'], 'Incomplete runner annotations.'
    )
    failures = [a for a in annotations if a.get('annotation_level') == 'failure']
    if (
        len(failures) != 1
        or failures[0].get('message')
        != ('The job was not acquired by Runner of type hosted even after multiple attempts')
        or failures[0].get('path') != '.github'
    ):
        return None
    reviewed = {}
    for path in sorted({current['path'], '.github/workflows/check.yml'}):
        raw = sources.read_source(repo, path, source)
        if raw != sources.read_source(repo, path, current['head_sha']):
            return None
        reviewed[path] = digest(raw)
    return {
        'reason': 'GitHub confirmed that the hosted macOS runner was never acquired; '
        'no job steps ran.',
        'failed_job': {'id': job['id'], 'name': job['name']},
        'runner_evidence': {
            'check_run': job['id'],
            'app_id': 15368,
            'requested_label': names[job['name']],
            'annotations_sha256': digest(canonical(annotations)),
            'reviewed_workflows': reviewed,
        },
        'package_handoffs': [],
    }


def _disk_report(
    repo: str, current: dict, role: str, sources: CapacitySources
) -> tuple[dict, dict, dict]:
    artifacts = sources.get(f'repos/{repo}/actions/runs/{current["id"]}/artifacts?per_page=100')
    require(
        artifacts['total_count'] <= GITHUB_PAGE_SIZE
        and len(artifacts['artifacts']) == artifacts['total_count'],
        'Incomplete capacity artifact enumeration.',
    )
    expected = f'runner-disk-{role}-{current["run_attempt"]}'
    matching = [a for a in artifacts['artifacts'] if a['name'] == expected and not a['expired']]
    if len(matching) != 1:
        _ineligible('The exact failed-attempt capacity report is unavailable.')
    artifact = matching[0]
    require(
        artifact['workflow_run']['id'] == current['id']
        and type(artifact['size_in_bytes']) is int
        and 0 < artifact['size_in_bytes'] <= MAX_CAPACITY_REPORT_BYTES,
        'Capacity report has a different run or exceeds its bound.',
    )
    report = sources.load_report(repo, artifact['id'])
    return artifacts, artifact, report


def _check_shortage(current: dict, report: dict) -> None:
    if (
        type(report.get('schema')) is not int
        or report['schema'] != 1
        or report.get('kind') != 'hosted-runner-disk-preparation'
        or report.get('result') != 'fail'
        or report.get('minimum_free_bytes') != MINIMUM
        or not isinstance(report.get('error'), str)
        or not report['error'].startswith('Insufficient runner disk:')
    ):
        _ineligible('The report is not the unchanged insufficient-disk guard.')
    for phase in ('before', 'after'):
        usage = report.get(phase, {})
        require(
            all(
                type(usage.get(key)) is int and 0 <= usage[key] < 2**63
                for key in ('total_bytes', 'used_bytes', 'free_bytes')
            )
            and usage['total_bytes'] > 0
            and usage['used_bytes'] + usage['free_bytes'] <= usage['total_bytes'],
            'Malformed capacity measurements.',
        )
    if (
        report['after']['free_bytes'] >= MINIMUM
        or report['before']['total_bytes'] != report['after']['total_bytes']
        or report.get('runner', {}).get('GITHUB_RUN_ID') != str(current['id'])
        or report['runner'].get('GITHUB_RUN_ATTEMPT') != str(current['run_attempt'])
        or report['runner'].get('RUNNER_ENVIRONMENT') != 'github-hosted'
        or report['runner'].get('RUNNER_OS') != 'Linux'
    ):
        _ineligible('The reported shortage or hosted run identity is inconsistent.')


def _package_handoffs(current: dict, role: str, artifacts: dict) -> list:
    handoffs = []
    if role == 'native':
        prefix = (
            'package-stage-'
            if current['path'].endswith('/release.yml')
            else 'unsigned-package-stage-'
        )
        handoffs = [
            {'id': a['id'], 'name': a['name'], 'digest': a.get('digest')}
            for a in artifacts['artifacts']
            if re.fullmatch(re.escape(prefix) + r'[1-9][0-9]*', a['name'])
            and not a['expired']
            and a['workflow_run']['id'] == current['id']
        ]
        if not handoffs:
            _ineligible(
                'The successful package handoff is unavailable; do not retry native work blindly.'
            )
    return handoffs


def _assess_run(repo: str, event: dict, source: str, sources: CapacitySources) -> dict:
    get = sources.get
    current = _failed_run(repo, event, get)
    main = get(f'repos/{repo}/git/ref/heads/main')['object']['sha']
    if main != source:
        _ineligible('The trusted controller source was superseded.')
    number = _pull_request(repo, current, main, get)

    hosted = _unacquired_runner(repo, current, source, sources)
    if hosted is not None:
        return {
            **hosted,
            'archive': True,
            'state': 'ready' if current['run_attempt'] < MAX_ATTEMPTS else 'budget-exhausted',
            'eligible': current['run_attempt'] < MAX_ATTEMPTS,
            'target': {
                key: current[key] for key in ('id', 'head_sha', 'run_attempt', 'path', 'event')
            },
            'target_updated_at': current['updated_at'],
            'base_sha': main,
            'pull_request': number,
            'scope': 'Only the unstarted job and its dependants may rerun, on unchanged source; '
            'maximum three total attempts. All security and test gates remain required.',
        }

    if current['conclusion'] != 'failure':
        _ineligible('Cancellation has no proven hosted-capacity cause.')
    job = _failed_preparation(repo, current, get)
    prepared = sources.read_source(
        repo, 'scripts/maintenance/prepare_runner.py', current['head_sha']
    )
    if prepared != sources.read_source(repo, 'scripts/maintenance/prepare_runner.py', source):
        _ineligible('The failed run changed the reviewed disk-preparation code.')
    role = ROLES[job['name']]
    artifacts, artifact, report = _disk_report(repo, current, role, sources)
    _check_shortage(current, report)
    handoffs = _package_handoffs(current, role, artifacts)

    return {
        'archive': True,
        'state': 'ready' if current['run_attempt'] < MAX_ATTEMPTS else 'budget-exhausted',
        'eligible': current['run_attempt'] < MAX_ATTEMPTS,
        'reason': 'Hosted runner free space stayed below the unchanged 60 GiB minimum before build '
        'execution.',
        'target': {
            'id': current['id'],
            'head_sha': current['head_sha'],
            'run_attempt': current['run_attempt'],
            'path': current['path'],
            'event': current['event'],
        },
        'target_updated_at': current['updated_at'],
        'base_sha': main,
        'pull_request': number,
        'failed_job': {'id': job['id'], 'name': job['name']},
        'preparation_source_sha256': digest(prepared),
        'report_artifact': artifact['id'],
        'report_sha256': digest(canonical(report)),
        'capacity': {
            phase: {key: report[phase][key] for key in ('total_bytes', 'used_bytes', 'free_bytes')}
            for phase in ('before', 'after')
        },
        'package_handoffs': sorted(handoffs, key=lambda a: a['id']),
        'scope': 'No source changes, approval or waived qualification. Only this failed job '
        'and its dependants may rerun; maximum three total attempts.',
    }


def inspect(
    repo: str,
    event: dict,
    source: str,
    *,
    sources: CapacitySources = CapacitySources(),
) -> dict:
    """Assess a workflow run and record whether it qualifies for a capacity retry."""
    require(repo == REPO, 'Capacity recovery is limited to the root repository.')
    sha(source)
    result = {
        'schema': 1,
        'kind': 'runner-capacity-retry-plan',
        'created_at': now(),
        'repository': repo,
        'controller_source': source,
        'eligible': False,
        'archive': False,
        'state': 'ignored',
        'maximum_attempts': MAX_ATTEMPTS,
    }

    try:
        assessment = _assess_run(repo, event, source, sources)
    except _IneligibleRunError as error:
        result['reason'] = str(error)
    else:
        result.update(assessment)
    return result


def verify_archive(plan: dict, tag: str, source: str, *, get: Callable[..., dict] = api) -> str:
    """Verify the published plan archive and return its release URL."""
    require(
        re.fullmatch(
            'audit-capacity-plan-' + re.escape(os.environ['GITHUB_RUN_ID']) + r'-[1-9][0-9]*',
            tag or '',
        ),
        'Retry archive belongs to another controller run.',
    )
    archived = get(f'repos/{REPO}/releases/tags/{tag}')
    require(
        archived.get('immutable') is True
        and not archived['draft']
        and any(
            a['name'] == 'capacity-record.json'
            and a['digest'] == 'sha256:' + digest(canonical(plan))
            for a in archived['assets']
        ),
        'Exact retry intent is not durably archived.',
    )
    if any(a['name'] == audit_archive.MANIFEST for a in archived['assets']):
        attempt = int(tag.rsplit('-', 1)[1])
        require(
            audit_archive.verified(
                REPO,
                int(os.environ['GITHUB_RUN_ID']),
                {'head_sha': source, 'run_attempt': attempt},
                audit_archive.ArchiveSelection('capacity-plan', attempt),
                get=get,
            )
            == tag,
            'Retry archive lacks authenticated original-source provenance.',
        )
    else:
        # Older archives predate the signed inventory and used the source as
        # their tag anchor. Both formats still verify the exact intent below.
        require(
            archived['target_commitish'] == source,
            'Legacy retry archive identifies another source.',
        )
    with tempfile.TemporaryDirectory(prefix='capacity-intent.') as temporary:
        directory = Path(temporary)
        run(
            'gh',
            'release',
            'download',
            tag,
            '--repo',
            REPO,
            '--pattern',
            'capacity-record.json',
            '--pattern',
            'evidence.intoto.jsonl',
            '--dir',
            temporary,
            capture_output=True,
        )
        require(
            (directory / 'capacity-record.json').read_bytes() == canonical(plan),
            'Archived intent bytes differ.',
        )
        run(
            'gh',
            'attestation',
            'verify',
            str(directory / 'capacity-record.json'),
            '--bundle',
            str(directory / 'evidence.intoto.jsonl'),
            '--repo',
            REPO,
            '--signer-workflow',
            REPO + '/.github/workflows/archive-evidence.yml',
            '--source-digest',
            source,
            '--signer-digest',
            source,
            '--source-ref',
            'refs/heads/main',
            '--cert-oidc-issuer',
            'https://token.actions.githubusercontent.com',
            '--deny-self-hosted-runners',
            capture_output=True,
        )
    return archived['html_url']


@dataclass(frozen=True)
class CapacityRunner:
    """Read retry evidence, verify the archived plan and wait for GitHub to observe the retry."""

    sources: CapacitySources = CapacitySources()
    verify: Callable[..., str] = verify_archive
    pause: Callable[[float], None] = time.sleep


def execute(
    plan: dict,
    source: str,
    tag: str,
    *,
    runner: CapacityRunner = CapacityRunner(),
    progress: Callable[[dict], None] | None = None,
) -> dict:
    """Recheck the archived capacity plan before retrying a workflow run."""
    result = {
        'schema': 1,
        'kind': 'runner-capacity-retry-result',
        'repository': REPO,
        'created_at': now(),
        'plan_sha256': digest(canonical(plan)),
        'state': 'blocked',
        'security_validation_bypassed': False,
    }

    get = runner.sources.get

    def save() -> None:
        if progress:
            progress(result)

    try:
        require(
            plan.get('kind') == 'runner-capacity-retry-plan'
            and plan.get('repository') == REPO
            and plan.get('eligible') is True
            and plan.get('controller_source') == source
            and plan.get('maximum_attempts') == MAX_ATTEMPTS,
            'Retry intent is not eligible for this reviewed controller.',
        )
        result['intent_archive'] = runner.verify(plan, tag, source, get=get)
        target = plan['target']
        fresh = inspect(
            REPO,
            {'action': 'completed', 'repository': {'full_name': REPO}, 'workflow_run': target},
            source,
            sources=runner.sources,
        )
        keys = (
            'eligible',
            'maximum_attempts',
            'controller_source',
            'target',
            'target_updated_at',
            'base_sha',
            'pull_request',
            'failed_job',
            'preparation_source_sha256',
            'report_artifact',
            'report_sha256',
            'package_handoffs',
            'runner_evidence',
        )
        require(
            all(fresh.get(key) == plan.get(key) for key in keys),
            'Capacity intent became stale or its evidence changed.',
        )
        result.update(
            target=target,
            failed_job=plan['failed_job'],
            state='retry-requesting',
            retry_accepted=False,
        )
        save()
        # One mutation only. A transport error is never retried: GitHub may have accepted it.
        get(f'repos/{REPO}/actions/jobs/{plan["failed_job"]["id"]}/rerun', method='POST')
        result.update(state='retry-requested', retry_accepted=True, requested_at=now())
        save()
        observed = None
        for _ in range(5):
            observed = get(f'repos/{REPO}/actions/runs/{target["id"]}')
            require(
                observed['head_sha'] == target['head_sha']
                and target['run_attempt'] <= observed['run_attempt'] <= target['run_attempt'] + 1,
                'Retry source or attempt changed unexpectedly; inspect before any further action.',
            )
            if observed['run_attempt'] > target['run_attempt']:
                break
            runner.pause(1)
        result['observed_target'] = {
            key: observed[key] for key in ('id', 'head_sha', 'run_attempt', 'status', 'conclusion')
        }
        if plan['pull_request'] is not None and observed['run_attempt'] > target['run_attempt']:
            try:
                get(
                    f'repos/{REPO}/actions/workflows/security-review.yml/dispatches',
                    method='POST',
                    payload={'ref': 'main', 'inputs': {'pr': str(plan['pull_request'])}},
                )
                result['admission_refresh'] = 'requested-through-normal-trusted-reviewer'
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                result['admission_refresh'] = 'failed; actual qualification remains mandatory'
                result['refresh_error'] = str(error)[:1000]
    except Exception as error:
        if result['state'] == 'retry-requesting':
            result['state'] = 'retry-outcome-unknown'
        result['error'] = str(error)[:2000]
        raise
    else:
        return result
    finally:
        result['completed_at'] = now()
        save()
