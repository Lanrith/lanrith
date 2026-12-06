"""Recover missed maintenance events with bounded retries and an assigned blocker."""

from __future__ import annotations

import datetime as dt
import json
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

from automation import common
from automation.common import (
    GITHUB_PAGE_SIZE,
    MaintenanceError,
    api,
    canonical,
    contents,
    document,
    now,
    pages,
    require,
    sha,
    timestamp,
)
from automation.maintenance import archive_recovery, controller_recovery
from automation.review import notifications
from automation.review.controller import (
    ValidationPendingError,
    manual_validation_policy,
    validation_runs,
)
from lanrith.build.packages import debian_feed

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


MAX_REVIEW_REQUESTS = 2
MAX_RECOVERY_ACTIONS = 30
MAX_OPEN_PULLS = 100
MAX_RECOVERY_RESERVATIONS = 1000


TITLE = 'Security automation reconciliation'


def _stale_validation_actions(pr: dict, policy: dict, subject: str) -> list[dict]:
    repo, number = policy['repository'], pr['number']
    actions = []
    for path in policy['required_workflows']:
        response = api(
            'repos/'
            + repo
            + '/actions/workflows/'
            + path.rsplit('/', 1)[1]
            + '/runs?event=pull_request&head_sha='
            + pr['head']['sha']
            + '&per_page=100'
        )
        runs = [
            r
            for r in response['workflow_runs']
            if r['head_sha'] == pr['head']['sha']
            and r['path'] == path
            and r['event'] == 'pull_request'
            and any(
                p['number'] == number and p['base']['sha'] == pr['base']['sha']
                for p in r.get('pull_requests', [])
            )
        ]
        latest_run = max(runs, key=lambda r: r['id']) if runs else None
        if (
            latest_run
            and latest_run['status'] == 'completed'
            and latest_run['conclusion'] == 'success'
        ):
            actions.append(
                {
                    'kind': 'validation',
                    'pr': number,
                    'head': pr['head']['sha'],
                    'run': latest_run['id'],
                    'subject': subject,
                }
            )
    return actions


def _latest_admission_check(pr: dict, policy: dict) -> dict | None:
    repo = policy['repository']
    response = api(
        'repos/'
        + repo
        + '/commits/'
        + pr['head']['sha']
        + '/check-runs?check_name=Security%20update%20admission&filter=latest&per_page=100'
    )
    require(
        response['total_count'] <= GITHUB_PAGE_SIZE,
        'Reconciliation check enumeration is incomplete.',
    )
    owned = [
        c
        for c in response['check_runs']
        if c['name'] == 'Security update admission'
        and c['app']['id'] == policy['reviewer_app_id']
        and c['head_sha'] == pr['head']['sha']
    ]
    return max(owned, key=lambda c: c['id'], default=None)


@dataclass(frozen=True)
class _RetryBudget:
    subject: str
    used: list[str]


def _branch_refresh(pr: dict, kind: str | None, budget: _RetryBudget) -> tuple:
    number = pr['number']
    if kind is None:
        return [], [
            f'#{number}: manual repair branch needs a reviewed rebase; it was not rewritten.'
        ]
    if kind in budget.used:
        return [], [f'#{number}: branch refresh did not complete; inspect its update conflict.']

    return [{'kind': kind, 'pr': number, 'head': pr['head']['sha'], 'subject': budget.subject}], []


def _validation_recovery(
    pr: dict, policy: dict, budget: _RetryBudget, clock: dt.datetime, *, automatic: bool = False
) -> tuple | None:
    repo, number = policy['repository'], pr['number']
    actions, blockers = [], []
    try:
        validation_runs(
            repo,
            pr,
            policy if automatic else manual_validation_policy(repo, number, policy),
            manual=not automatic,
        )
    except ValidationPendingError as waiting:
        if pr.get('updated_at') and clock - timestamp(pr['updated_at']) > dt.timedelta(hours=24):
            return [], [
                '#'
                + str(number)
                + ': required qualification has remained incomplete for more than 24 hours: '
                + str(waiting)
            ]
        return [], []
    except MaintenanceError as failure:
        blockers.append('#' + str(number) + ': ' + str(failure))
        stale = str(failure).startswith('Validation is stale')
        if (
            automatic
            and repo == 'Lanrith/lanrith'
            and (
                stale
                or str(failure) == 'A mandatory validation job did not pass: Current security feeds'
            )
        ):
            actions.extend(_feed_validation_recovery(pr, policy, budget, stale=stale))
        # A previous successful run can expire before review. Refresh it once per
        # subject; failed/cancelled runs always require a real fix instead.
        elif stale and 'validation' not in budget.used:
            actions.extend(_stale_validation_actions(pr, policy, budget.subject))
        return actions, blockers
    return None


def _feed_validation_recovery(
    pr: dict, policy: dict, budget: _RetryBudget, *, stale: bool
) -> list[dict]:
    if policy['repository'] != 'Lanrith/lanrith' or 'feed-validation' in budget.used:
        return []
    try:
        raw = common.fetch(debian_feed.URL, maximum=debian_feed.MAX_JSON)
        debian_feed.coverage(raw)
    except (ValueError, OSError, TypeError):
        return []
    selected = dict(
        policy,
        required_workflows={
            path: jobs
            for path, jobs in policy['required_workflows'].items()
            if stale or path.endswith('/package-check.yml')
        },
    )
    actions = _stale_validation_actions(pr, selected, budget.subject)
    for action in actions:
        action.update(kind='feed-validation', feed_sha256=common.digest(raw), feed_checked_at=now())
    return actions


def _review_recovery(
    pr: dict, latest: dict | None, budget: _RetryBudget, clock: dt.datetime, *, automatic: bool
) -> tuple:
    actions, blockers = [], []
    number = pr['number']
    if latest and latest.get('conclusion') == 'success':
        if automatic and not pr.get('auto_merge') and 'merge' not in budget.used:
            actions.append(
                {
                    'kind': 'merge',
                    'pr': number,
                    'head': pr['head']['sha'],
                    'subject': budget.subject,
                }
            )
        elif not automatic and not pr.get('requested_reviewers') and 'notify' not in budget.used:
            actions.append(
                {
                    'kind': 'notify',
                    'pr': number,
                    'head': pr['head']['sha'],
                    'subject': budget.subject,
                }
            )
        return actions, []
    if latest and clock - timestamp(latest['started_at']) < dt.timedelta(hours=1):
        return [], []
    if budget.used.count('review') < MAX_REVIEW_REQUESTS:
        actions.append(
            {'kind': 'review', 'pr': number, 'head': pr['head']['sha'], 'subject': budget.subject}
        )
    else:
        blockers.append(
            '#' + str(number) + ': admission still incomplete after two recovery attempts.'
        )
    return actions, blockers


def maintenance_decisions(
    repo: str, main: str, attempts: dict, *, get: Callable = api, clock: dt.datetime | None = None
) -> tuple[list, list, set]:
    """Recover missed cron evaluations once per observed run, never a PR build."""
    if repo != 'Lanrith/lanrith':
        return controller_recovery.decisions(repo, main, attempts, get=get, clock=clock)
    actions, blockers, subjects = [], [], set()
    for workflow, hours in (
        ('security-audit.yml', 12),
        ('update-inputs.yml', 6),
        ('automation-canary.yml', 24),
    ):
        rows = get(
            'repos/' + repo + '/actions/workflows/' + workflow + '/runs?branch=main&per_page=100'
        )['workflow_runs']
        observed = clock or dt.datetime.now(dt.UTC)
        if any(r['status'] != 'completed' for r in rows):
            continue
        completed = [
            r
            for r in rows
            if not (r.get('event') == 'workflow_run' and r['conclusion'] == 'skipped')
        ]
        latest = max(completed, key=lambda r: r['id']) if completed else None
        age = observed - timestamp(latest['updated_at']) if latest else dt.timedelta(days=1)
        if age < dt.timedelta(0):
            blockers.append(workflow + ': evaluation completion is future-dated.')
            continue
        if age < dt.timedelta(hours=hours):
            continue
        subject = 'maintenance:' + workflow + ':' + main + ':' + str(latest['id'] if latest else 0)
        subjects.add(subject)
        if attempts.get(subject):
            blockers.append(
                workflow + ': stale evaluation recovery is already reserved; inspect its dispatch.'
            )
        else:
            actions.append(
                {
                    'kind': 'maintenance',
                    'subject': subject,
                    'workflow': workflow,
                    'previous_run': latest['id'] if latest else None,
                    'head': main,
                    'reason': 'No completed evaluation within ' + str(hours) + ' hours.',
                }
            )
    return actions, blockers, subjects


def build_failure_decisions(
    repo: str, main: str, attempts: dict, *, get: Callable = api, clock: dt.datetime | None = None
) -> tuple[list, set]:
    """Use build failures only as a bounded signal to rescan trusted main."""
    if repo != 'Lanrith/lanrith':
        return [], set()
    subject = 'maintenance:build-security:' + main
    subjects = {subject}
    if attempts.get(subject):
        return [], subjects
    observed = clock or dt.datetime.now(dt.UTC)
    failed = []
    for workflow in ('release.yml', 'package-check.yml'):
        rows = get(
            'repos/' + repo + '/actions/workflows/' + workflow + '/runs?status=failure&per_page=100'
        )['workflow_runs']
        for row in rows:
            current = row.get('head_sha') == main or any(
                p.get('base', {}).get('sha') == main for p in row.get('pull_requests', [])
            )
            if (
                current
                and row.get('path') == '.github/workflows/' + workflow
                and row.get('status') == 'completed'
                and row.get('conclusion') == 'failure'
                and dt.timedelta(0)
                <= observed - timestamp(row['updated_at'])
                <= dt.timedelta(days=1)
            ):
                failed.append(row)
    if not failed:
        return [], subjects
    latest = max(failed, key=lambda row: timestamp(row['updated_at']))
    proposals = get(
        'repos/' + repo + '/actions/workflows/update-inputs.yml/runs?branch=main&per_page=100'
    )['workflow_runs']
    actual = [r for r in proposals if r.get('conclusion') != 'skipped']
    if any(
        r['status'] != 'completed' or timestamp(r['created_at']) >= timestamp(latest['updated_at'])
        for r in actual
    ):
        return [], subjects
    return [
        {
            'kind': 'security-scan',
            'subject': subject,
            'head': main,
            'workflow': 'update-inputs.yml',
            'previous_run': latest['id'],
            'reason': 'Reassess trusted main after failed build https://github.com/'
            + repo
            + '/actions/runs/'
            + str(latest['id']),
        }
    ], subjects


def decision(
    pr: dict, policy: dict, attempts: dict, *, main: str, clock: dt.datetime | None = None
) -> tuple:
    """Return only safe recovery actions; a failed build is never blindly rerun."""
    clock = clock or dt.datetime.now(dt.UTC)
    repo, number = policy['repository'], pr['number']
    if (
        pr['draft']
        or (pr['head']['repo'] or {}).get('full_name') != repo
        or pr['base']['ref'] != 'main'
    ):
        return [], []
    proposer = (
        pr['user']['login'] == policy['proposer_login']
        and pr['user']['type'] == 'Bot'
        and pr['user'].get('id') == policy['proposer_user_id']
    )
    automatic = pr['head']['ref'] == policy['proposal_branch'] and proposer
    control = pr['head']['ref'] == 'automation/workflow-updates' and proposer
    dependabot = pr['user']['login'] == 'dependabot[bot]' and pr['user']['type'] == 'Bot'
    bot = proposer or dependabot
    if not bot:
        return [], []
    # GitHub can retain the PR's historical base SHA after main advances.
    # Recovery and its retry budget must bind to the actual protected branch.
    main = sha(main)
    subject = str(number) + ':' + pr['head']['sha'] + ':' + main
    budget = _RetryBudget(subject, attempts.get(subject, []))
    comparison = api('repos/' + repo + '/compare/' + main + '...' + pr['head']['sha'])
    if comparison['merge_base_commit']['sha'] != main:
        kind = (
            'proposal'
            if automatic
            else 'controls'
            if control
            else 'refresh'
            if dependabot
            else None
        )
        return _branch_refresh(pr, kind, budget)
    if pr['base']['sha'] != main:
        return [], [
            '#'
            + str(number)
            + ': PR base metadata is stale; current-main validation is not established.'
        ]
    validation = _validation_recovery(pr, policy, budget, clock, automatic=automatic)
    if validation is not None:
        return validation
    latest = _latest_admission_check(pr, policy)
    return _review_recovery(pr, latest, budget, clock, automatic=automatic)


def _update_branch(repo: str, action: dict) -> None:
    previous = os.environ.get('GH_TOKEN')
    require(
        os.environ.get('LANRITH_BRANCH_TOKEN'),
        'Branch refresh needs the scoped updater authority.',
    )
    try:
        os.environ['GH_TOKEN'] = os.environ['LANRITH_BRANCH_TOKEN']
        if action['kind'] == 'refresh':
            api(
                'repos/' + repo + '/pulls/' + str(action['pr']) + '/update-branch',
                method='PUT',
                payload={'expected_head_sha': action['head']},
            )
        else:
            common.run(
                'gh',
                'pr',
                'merge',
                str(action['pr']),
                '--repo',
                repo,
                '--auto',
                '--squash',
                '--match-head-commit',
                action['head'],
                capture_output=True,
            )
    finally:
        if previous is None:
            os.environ.pop('GH_TOKEN', None)
        else:
            os.environ['GH_TOKEN'] = previous


def _dispatch_recovery(repo: str, main: str, action: dict) -> None:
    require(
        api('repos/' + repo + '/commits/main')['sha'] == main,
        'Protected main advanced before recovery dispatch.',
    )
    if action['kind'] in ('maintenance', 'security-scan'):
        if action['kind'] == 'maintenance':
            current, _, _ = maintenance_decisions(repo, main, {}, get=api)
        else:
            current, _ = build_failure_decisions(repo, main, {}, get=api)
        if any(item['subject'] == action['subject'] for item in current):
            api(
                'repos/' + repo + '/actions/workflows/' + action['workflow'] + '/dispatches',
                method='POST',
                payload={'ref': 'main'},
            )
        return
    current = api('repos/' + repo + '/pulls/' + str(action['pr']))
    require(
        current['state'] == 'open'
        and current['head']['sha'] == action['head']
        and current['base']['ref'] == 'main'
        and current['base']['sha'] == action['pr_base_sha'],
        'PR changed before recovery dispatch.',
    )
    if action['kind'] in ('refresh', 'merge'):
        # This API operation uses the updater App, so subsequent PR CI runs.
        _update_branch(repo, action)
    elif action['kind'] in ('validation', 'feed-validation'):
        if action['kind'] == 'feed-validation':
            debian_feed.coverage(common.fetch(debian_feed.URL, maximum=debian_feed.MAX_JSON))
        api('repos/' + repo + '/actions/runs/' + str(action['run']) + '/rerun', method='POST')
    else:
        workflow = {
            'review': 'security-review.yml',
            'notify': 'request-human-review.yml',
            'proposal': 'update-inputs.yml',
            'controls': 'prepare-workflow-updates.yml',
        }[action['kind']]
        payload = {'ref': 'main'}
        if action['kind'] in ('review', 'notify'):
            payload['inputs'] = {'pr': str(action['pr'])}
        api(
            'repos/' + repo + '/actions/workflows/' + workflow + '/dispatches',
            method='POST',
            payload=payload,
        )


def _recovery_state(repo: str) -> tuple[list[dict], dict]:
    issues = pages(
        'repos/' + repo + '/issues?state=all&creator=github-actions%5Bbot%5D&per_page=100'
    )
    matches = [i for i in issues if i['title'] == TITLE and 'pull_request' not in i]
    require(len(matches) <= 1, 'Reconciliation state is ambiguous.')
    attempts = {}
    if matches:
        body = matches[0].get('body') or ''
        require(
            '<!-- recovery-state\n' in body and '\n-->' in body, 'Reconciliation state is missing.'
        )
        attempts = document(body.split('<!-- recovery-state\n', 1)[1].split('\n-->', 1)[0])
    return matches, attempts


def reconcile(repo: str, output: Path, *, apply: bool = False) -> dict:
    """Inspect outstanding maintenance work and record the reconciliation actions."""
    main = sha(api('repos/' + repo + '/commits/main')['sha'])
    policy = document(contents(repo, 'security/update-policy.json', main))
    matches, attempts = _recovery_state(repo)
    pulls = pages('repos/' + repo + '/pulls?state=open&per_page=100')
    require(
        len(pulls) <= MAX_OPEN_PULLS, 'Too many open PRs for bounded maintenance reconciliation.'
    )
    subjects = {str(p['number']) + ':' + p['head']['sha'] + ':' + main for p in pulls}
    attempts = {
        k: v
        for k, v in attempts.items()
        if k in subjects or k.startswith(('archive:', 'maintenance:'))
    }
    actions, blockers, archives = archive_recovery.decisions(repo, attempts, get=api)
    maintenance, stale, evaluations = maintenance_decisions(repo, main, attempts, get=api)
    security_scans, scan_subjects = build_failure_decisions(repo, main, attempts, get=api)
    evaluations.update(scan_subjects)
    if not any(a.get('workflow') == 'update-inputs.yml' for a in maintenance):
        actions.extend(security_scans)
    actions.extend(maintenance)
    blockers.extend(stale)
    attempts = {
        k: v for k, v in attempts.items() if k in subjects or k in archives or k in evaluations
    }
    require(
        len(attempts) <= MAX_RECOVERY_RESERVATIONS,
        'Recovery reservation history exceeds its bound.',
    )
    for pr in pulls:
        proposed, failed = decision(pr, policy, attempts, main=main)
        for action in proposed:
            action['pr_base_sha'] = pr['base']['sha']
        actions.extend(proposed)
        blockers.extend(failed)
    require(len(actions) <= MAX_RECOVERY_ACTIONS, 'Recovery action budget exceeded.')
    record = {
        'schema': 1,
        'repository': repo,
        'source_commit': main,
        'created_at': now(),
        'actions': actions,
        'blockers': blockers,
    }
    output.write_bytes(canonical(record))
    if not apply:
        return record
    # Persist reservations before dispatch. A crash cannot create an infinite
    # retry loop; a reserved but interrupted attempt remains visible to operators.
    for action in actions:
        attempts.setdefault(action['subject'], []).append(action['kind'])
    body = (
        'State: **'
        + ('attention required' if blockers else 'reconciled')
        + '**.\n\n'
        + '\n'.join('- ' + b for b in blockers)
        + '\n\nLatest run: https://github.com/'
        + repo
        + '/actions/runs/'
        + os.environ['GITHUB_RUN_ID']
        + '\n\n<!-- recovery-state\n'
        + json.dumps(attempts, sort_keys=True)
        + '\n-->'
    )
    payload = {'title': TITLE, 'body': body}
    if matches:
        payload['state'] = 'open' if actions or blockers else 'closed'
    issue = api(
        'repos/' + repo + '/issues' + ('/' + str(matches[0]['number']) if matches else ''),
        method='PATCH' if matches else 'POST',
        payload=payload,
    )
    if blockers:
        notifications.assign_attention(repo, issue['number'])
    for action in actions:
        if action['kind'] == 'archive':
            archive_recovery.dispatch(repo, action, request=api)
        else:
            _dispatch_recovery(repo, main, action)
    return record
