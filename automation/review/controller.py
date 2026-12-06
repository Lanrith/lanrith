"""Independent review of source bytes and GitHub-controlled validation results."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from typing import TYPE_CHECKING, NamedTuple

from automation import common
from automation.common import (
    GITHUB_PAGE_SIZE,
    MaintenanceError,
    api,
    canonical,
    contents,
    digest,
    document,
    fetch_json,
    now,
    pages,
    repository,
    require,
    sha,
    timestamp,
)
from automation.dependencies import inputs
from automation.release import evidence
from automation.release.release_authorization import maintainers
from automation.review import notifications, proposal

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


MAX_VALIDATION_AGE_HOURS = 24
CHECK_WRITE_ATTEMPTS = 3


class ValidationPendingError(MaintenanceError):
    """Required runs are unfinished; none of these observations grants approval."""

    def __init__(self, workflows: list[dict], completed: list[dict]) -> None:
        """Retain outstanding runs and completed validation records for the next review attempt."""
        self.workflows = workflows
        self.completed = completed
        super().__init__(
            'Waiting for required validation: ' + ', '.join(w['workflow'] for w in workflows)
        )


def policy_document(raw: bytes, repo: str) -> dict:
    """Validate the update policy for the selected repository."""
    policy = document(raw)
    require(
        set(policy) - {'automatic_minor_security_updates', 'release_authorization'}
        == {
            'schema',
            'repository',
            'mode',
            'proposal_branch',
            'proposer_login',
            'proposer_app_id',
            'proposer_user_id',
            'reviewer_app_id',
            'required_workflows',
            'maximum_validation_age_hours',
            'go_branches',
            'node_branches',
            'npm_packages',
            'component_repositories',
            'maximum_changes',
            'large_artifact_retention_days',
            'paid_ai',
        },
        'Maintenance policy schema differs.',
    )
    require(
        type(policy.get('automatic_minor_security_updates', False)) is bool,
        'Minor security update policy must be an explicit boolean.',
    )
    require(
        policy['schema'] == 1
        and policy['repository'] == repo
        and policy['mode'] in ('report-only', 'enforce')
        and policy['paid_ai'] is False
        and 0 < policy['maximum_validation_age_hours'] <= MAX_VALIDATION_AGE_HOURS
        and 0 < policy['maximum_changes'] <= evidence.MAX_CHANGES
        and policy['required_workflows'],
        'Invalid maintenance policy.',
    )
    require(
        policy['mode'] != 'enforce'
        or (
            type(policy['reviewer_app_id']) is int
            and policy['reviewer_app_id'] > 0
            and policy['reviewer_app_id'] != policy['proposer_app_id']
        ),
        'Enforcement needs the independent reviewer App identity.',
    )
    maintainers(policy)
    return policy


def manual_validation_policy(
    repo: str, number: int, policy: dict, *, files: list[dict] | None = None
) -> dict:
    """Use the same build-path requirements for admission and review readiness."""
    result = dict(policy)
    if repo == 'Lanrith/lanrith':
        # A human-reviewed PR may qualify against an attested recent snapshot.
        # Automatic approval still requires the unmodified policy's live-feed job.
        result['required_workflows'] = {
            path: [name for name in jobs if name != 'Current security feeds']
            for path, jobs in policy['required_workflows'].items()
        }
        files = (
            pages('repos/' + repo + '/pulls/' + str(number) + '/files?per_page=100')
            if files is None
            else files
        )
        build_paths = (
            'builders/',
            'scripts/',
            'security/',
            'mkosi/',
            'lanrith/',
            'tests/',
            'automation/',
            'schemas/',
            '.github/workflows/',
        )
        needs_image = any(
            f['filename'].startswith(build_paths)
            or f['filename'] in ('build-inputs.json', 'VERSION', '.go-version')
            for f in files
        )
        if not needs_image:
            result['required_workflows'] = {
                p: j for p, j in result['required_workflows'].items() if p.endswith('/check.yml')
            }
    return result


class ValidationSource(NamedTuple):
    """Workflow lookup and reference time used to assess validation freshness."""

    get: Callable[[str], dict] = api
    clock: dt.datetime | None = None


_VALIDATION_SOURCE_DEFAULTS = ValidationSource()


def validation_runs(
    repo: str,
    pr: dict,
    policy: dict,
    *,
    source: ValidationSource = _VALIDATION_SOURCE_DEFAULTS,
    manual: bool = False,
) -> list[dict]:
    """Collect the required validation results for the pull request revision."""
    results, pending = [], []
    for path, required_jobs in policy['required_workflows'].items():
        filename = path.rsplit('/', 1)[-1]
        value = source.get(
            'repos/'
            + repo
            + '/actions/workflows/'
            + filename
            + '/runs?event=pull_request&head_sha='
            + pr['head']['sha']
            + '&per_page=100'
        )
        observed_at = source.clock or dt.datetime.now(dt.UTC)
        runs = [
            r
            for r in value['workflow_runs']
            if r['head_sha'] == pr['head']['sha']
            and r['event'] == 'pull_request'
            and r['path'] == path
            and r.get('head_repository', {}).get('full_name')
            == (pr['head']['repo']['full_name'] if manual else repo)
        ]
        if not value['workflow_runs']:
            pending.append(
                {
                    'workflow': path,
                    'status': 'not_started',
                    'url': 'https://github.com/' + repo + '/actions/workflows/' + filename,
                }
            )
            continue
        require(runs, 'Required validation has no run for this source and repository: ' + path)
        run = max(runs, key=lambda r: r['id'])
        require(
            dt.timedelta(0)
            <= observed_at - timestamp(run['updated_at'])
            <= dt.timedelta(hours=policy['maximum_validation_age_hours']),
            'Validation is stale or future-dated: ' + path,
        )
        # GitHub's PR association must identify this PR and the tested head/base pair.
        associations = run.get('pull_requests', [])
        require(
            any(
                p['number'] == pr['number']
                and p.get('head', {}).get('sha') == pr['head']['sha']
                and p.get('base', {}).get('sha') == pr['base']['sha']
                for p in associations
            ),
            'Validation belongs to another PR or base commit: ' + path,
        )
        if run['status'] in ('queued', 'in_progress', 'requested', 'waiting', 'pending'):
            require(
                run['conclusion'] is None,
                'Unfinished validation has a terminal conclusion: ' + path,
            )
            pending.append(
                {
                    'workflow': path,
                    'status': run['status'],
                    'run_id': run['id'],
                    'run_attempt': run['run_attempt'],
                    'url': run['html_url'],
                }
            )
            continue
        require(
            run['status'] == 'completed' and run['conclusion'] == 'success',
            'Required validation did not succeed: ' + path + ' (' + str(run['conclusion']) + ')',
        )
        response = source.get(
            'repos/' + repo + '/actions/runs/' + str(run['id']) + '/jobs?filter=latest&per_page=100'
        )
        require(
            response['total_count'] <= GITHUB_PAGE_SIZE, 'Validation job enumeration is incomplete.'
        )
        jobs = response['jobs']
        for name in required_jobs:
            matching = [job for job in jobs if job['name'] == name]
            require(
                len(matching) == 1
                and matching[0]['status'] == 'completed'
                and matching[0]['conclusion'] == 'success',
                'A mandatory validation job did not pass: ' + name,
            )
        results.append(
            {
                'workflow': path,
                'run_id': run['id'],
                'run_attempt': run['run_attempt'],
                'head_sha': run['head_sha'],
                'base_sha': pr['base']['sha'],
                'url': run['html_url'],
                'completed_at': run['updated_at'],
                'conclusion': 'success',
                'jobs': [
                    {'id': job['id'], 'name': job['name'], 'conclusion': job['conclusion']}
                    for job in jobs
                    if job['name'] in required_jobs
                ],
            }
        )
    # Check every workflow so a running prerequisite never hides a finished failure.
    if pending:
        raise ValidationPendingError(pending, results)
    return results


def validate_reasons(reasons: list[dict]) -> None:
    """Check each proposed update against its upstream or release evidence."""
    tracker = None
    for record in reasons:
        if record['type'] == 'security-fix':
            inputs.validate_reason(record)
        elif record['type'] == 'npm-security-dependency':
            inputs.validate_npm_dependency_reason(record, reasons)
        elif record['type'] == 'node-security-release':
            require(
                record['package'] == 'node'
                and record['ecosystem'] == 'Node.js'
                and record['source'] == 'https://nodejs.org/dist/index.json',
                'Unapproved Node advisory source.',
            )
            rows = fetch_json(record['source'])
            selected = next((r for r in rows if r['version'] == 'v' + record['fixed']), None)
            require(
                selected
                and selected.get('security') is True
                and selected.get('lts')
                and digest(canonical(selected)) == record['evidence_sha256'],
                'Node security-release metadata changed.',
            )
        elif record['type'] == 'debian-security-fix':
            require(
                record['ecosystem'] == 'Debian'
                and record['source'] == 'https://security-tracker.debian.org/tracker/data/json',
                'Unapproved Debian advisory source.',
            )
            # The relevant record's digest is stable when unrelated tracker entries change.
            if tracker is None:
                tracker = json.loads(common.fetch(record['source'], maximum=128 * 1024 * 1024))
            current = tracker.get(record['package'], {}).get(record['id'])
            require(
                current
                and digest(canonical(current)) == record['evidence_sha256']
                and current['releases']['trixie'].get('fixed_version') == record['fixed'],
                'Debian advisory or its fixed version changed.',
            )
        elif record['type'] == 'qualified-component-update':
            repo = 'Lanrith/' + record['package']
            selected = proposal.component_selection(repo, record['fixed'])
            require(
                record['source']
                == 'https://github.com/' + repo + '/releases/tag/' + record['fixed']
                and record['id'] == repo + '@' + record['fixed']
                and digest(canonical(selected)) == record['evidence_sha256'],
                'Component reason does not match qualified provenance.',
            )
        else:
            message = 'Unknown update reason; human review is required.'
            raise MaintenanceError(message)


def inspect(repo: str, number: int, reviewer_source: str, output: Path) -> tuple:
    """Rebuild the review decision from the pull request and write its evidence."""
    repository(repo)
    sha(reviewer_source)
    require(type(number) is int and number > 0, 'Invalid pull request number.')
    pr = api('repos/' + repo + '/pulls/' + str(number))
    base, head = sha(pr['base']['sha']), sha(pr['head']['sha'])
    policy_raw = contents(repo, 'security/update-policy.json', base)
    policy = policy_document(policy_raw, repo)
    record, checks, findings, inspected, pending = {}, [], [], [], []
    try:
        require(
            pr['state'] == 'open'
            and not pr['draft']
            and pr['base']['ref'] == 'main'
            and pr['head']['ref'] == policy['proposal_branch']
            and pr['head']['repo']['full_name'] == repo,
            'PR is outside the automatic security-update lane.',
        )
        require(
            pr['user']['login'] == policy['proposer_login']
            and pr['user']['type'] == 'Bot'
            and pr['user']['id'] == policy['proposer_user_id'],
            'PR author is not the installed updater identity.',
        )
        require(
            api('repos/' + repo + '/commits/main')['sha'] == base,
            'The base branch advanced; update and requalify this candidate.',
        )
        comparison = api('repos/' + repo + '/compare/' + base + '...' + head)
        require(
            comparison['merge_base_commit']['sha'] == base,
            'Candidate is not based on current main.',
        )
        files = pages('repos/' + repo + '/pulls/' + str(number) + '/files?per_page=100')
        require(
            len(files) <= policy['maximum_changes'] + 1
            and all(
                f['status'] == 'modified'
                or (f['filename'] == evidence.CANDIDATE and f['status'] == 'added')
                for f in files
            ),
            'Automatic source additions, deletions or renames are forbidden.',
        )
        record = evidence.validate_candidate(document(contents(repo, evidence.CANDIDATE, head)))
        require(
            record['repository'] == repo
            and record['base_sha'] == base
            and record['policy_sha256'] == digest(policy_raw)
            and record['producer_sha'] == reviewer_source,
            'Candidate does not bind this base, policy and trusted producer implementation.',
        )
        require(
            {f['filename'] for f in files} == set(record['changes']) | {evidence.CANDIDATE},
            'PR files differ from the recorded change set.',
        )
        old_cache, new_cache = {}, {}

        def old(path: str) -> bytes:
            if path not in old_cache:
                old_cache[path] = contents(repo, path, base)
            return old_cache[path]

        def new(path: str) -> bytes:
            if path not in new_cache:
                new_cache[path] = contents(repo, path, head)
            return new_cache[path]

        before, after = {}, {}
        for path, change in record['changes'].items():
            before[path], after[path] = old(path), new(path)
            require(
                digest(before[path]) == change['before_sha256']
                and digest(after[path]) == change['after_sha256'],
                'PR source bytes differ from the recorded update: ' + path,
            )
        validate_reasons(record['reasons'])
        manual_findings = inputs.validate_changes(
            inputs.DependencyRevision(before, old),
            inputs.DependencyRevision(after, new),
            record['reasons'],
            policy,
        )
        inspected = [
            {
                'path': path,
                **record['changes'][path],
                'result': 'pass',
                'method': 'Authenticated advisory, permitted semantic change and upstream input '
                'validation',
            }
            for path in sorted(record['changes'])
        ]
        require(
            record['requires_human'] is bool(manual_findings),
            'Candidate misclassified a dependency update as an automatic change.',
        )
        findings.extend(manual_findings)
        checks = validation_runs(repo, pr, policy)
    except ValidationPendingError as waiting:
        pending, checks = waiting.workflows, waiting.completed
    except (
        MaintenanceError,
        KeyError,
        TypeError,
        ValueError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        findings.append(str(error))
    decision = evidence.decision(
        record,
        head=head,
        base=base,
        policy=policy_raw,
        assessment=evidence.ReviewAssessment(
            checks=checks,
            eligible=not findings and not pending,
            findings=findings,
            reviewer_source=reviewer_source,
        ),
    )
    decision['validation_pending'] = pending
    decision['input_validation'] = inspected
    decision['repository'] = repo
    decision['pull_request'] = {
        'number': number,
        'url': pr['html_url'],
        'author': pr['user']['login'],
    }
    evidence.write(output, decision)
    sys.stdout.write(
        (
            str(
                'Security update '
                + ('eligible' if decision['eligible'] else 'blocked')
                + ': '
                + str(number)
            )
        )
        + '\n'
    )
    for finding in findings:
        sys.stdout.write(str(finding) + '\n')
    for workflow in pending:
        sys.stdout.write(
            str('Waiting for ' + workflow['workflow'] + ': ' + workflow['status']) + '\n'
        )
    return decision, policy


def approval_authority(repo: str, number: int, head: str, base: str, approval: dict) -> bool:
    """Check that the submitted review satisfies the repository approval requirements."""
    repository(repo)
    owner, name = repo.split('/')
    response = api(
        'graphql',
        method='POST',
        payload={
            'query': """query($owner:String!,$name:String!,$number:Int!){
          repository(owner:$owner,name:$name){nameWithOwner pullRequest(number:$number){
            number headRefOid baseRefOid reviews(last:100){nodes{
              databaseId state authorCanPushToRepository
              author{__typename login} commit{oid}
            }}
          }}
        }""",
            'variables': {'owner': owner, 'name': name, 'number': number},
        },
    )
    require(
        isinstance(response, dict) and not response.get('errors'),
        'GitHub could not establish the approving review authority.',
    )
    observed = (response.get('data') or {}).get('repository') or {}
    pull = observed.get('pullRequest') or {}
    require(
        observed.get('nameWithOwner') == repo
        and pull.get('number') == number
        and pull.get('headRefOid') == head
        and pull.get('baseRefOid') == base,
        'Approval authority belongs to another repository, PR or source.',
    )
    matches = [
        r
        for r in (pull.get('reviews') or {}).get('nodes', [])
        if r and r.get('databaseId') == approval['review_id']
    ]
    require(len(matches) == 1, 'The exact approving review authority is missing or ambiguous.')
    actual = matches[0]
    actor = actual.get('author') or {}
    require(
        actual.get('state') == 'APPROVED'
        and (actual.get('commit') or {}).get('oid') == approval['commit_id'] == head
        and actor.get('__typename') == 'Bot'
        and actor.get('login') == approval['reviewer_login'].removesuffix('[bot]'),
        'Approval authority differs from the independent commit-bound App review.',
    )
    require(
        actual.get('authorCanPushToRepository') is True,
        'The approving App lacks repository write access required by GitHub review protection.',
    )
    return True


def approve(
    repo: str, number: int, decision_path: Path, reviewer_source: str, enabled: str
) -> dict:
    """Re-evaluate at the credential boundary; never approve a downloaded decision blindly."""
    previous = evidence.read(decision_path)
    fresh_path = decision_path.with_name('approval-recheck.json')
    fresh, policy = inspect(repo, number, reviewer_source, fresh_path)
    require(
        fresh['eligible']
        and previous['eligible']
        and fresh['candidate_id'] == previous['candidate_id']
        and fresh['head_sha'] == previous['head_sha']
        and fresh['base_sha'] == previous['base_sha']
        and fresh['policy_sha256'] == previous['policy_sha256']
        and fresh['validation'] == previous['validation'],
        'Approval inputs changed after independent inspection.',
    )
    require(
        policy['mode'] == 'enforce' and enabled == 'true',
        'Approval is disabled during the report-only pilot.',
    )
    # A second App is required: its identity must differ from the author installation.
    claimed = previous.get('admission_check', {})
    require(
        type(claimed.get('id')) is int and claimed.get('app_id') == policy['reviewer_app_id'],
        'Approval needs the independently published qualification check.',
    )
    check = api('repos/' + repo + '/check-runs/' + str(claimed['id']))
    require(
        check['name'] == 'Security update admission'
        and check['head_sha'] == fresh['head_sha']
        and check['app']['id'] == policy['reviewer_app_id']
        and check['app']['id'] != policy['proposer_app_id'],
        'Approval did not use the reviewed independent App identity.',
    )
    # Recheck the PR immediately before a commit-bound review. Branch protection also rejects stale
    # reviews.
    current = api('repos/' + repo + '/pulls/' + str(number))
    require(
        current['head']['sha'] == fresh['head_sha'] and current['base']['sha'] == fresh['base_sha'],
        'PR changed before approval.',
    )
    review = api(
        'repos/' + repo + '/pulls/' + str(number) + '/reviews',
        method='POST',
        payload={
            'commit_id': fresh['head_sha'],
            'event': 'APPROVE',
            'body': 'Automated security approval for candidate `' + fresh['candidate_id'] + '`.\n\n'
            'Policy: `'
            + fresh['policy_sha256']
            + '`. Reviewer implementation: `'
            + reviewer_source
            + '`.\n\n'
            'The durable decision record contains the advisory reasons, changed input digests '
            'and exact validation runs.',
        },
    )
    require(
        review['state'] == 'APPROVED' and review['commit_id'] == fresh['head_sha'],
        'GitHub did not accept the commit-bound approval.',
    )
    fresh['approval'] = {
        'review_id': review['id'],
        'reviewer_login': review['user']['login'],
        'reviewer_app_id': check['app']['id'],
        'check_run_id': check['id'],
        'submitted_at': review['submitted_at'],
        'commit_id': review['commit_id'],
        'state': review['state'],
        'url': review['html_url'],
    }
    # The separately archived approval must exist before this check can permit merge.
    fresh['admission_check'] = {**claimed, 'conclusion': None, 'manual_review_required': False}
    fresh['approval']['repository_write_access_verified'] = False
    evidence.write(decision_path, fresh)
    try:
        fresh['approval']['repository_write_access_verified'] = approval_authority(
            repo, number, fresh['head_sha'], fresh['base_sha'], fresh['approval']
        )
    except MaintenanceError as error:
        fresh['eligible'] = False
        fresh['findings'].append(str(error))
        evidence.write(decision_path, fresh)
        raise
    evidence.write(decision_path, fresh)
    return fresh


class PullRequest(NamedTuple):
    """Repository and number of the pull request under review."""

    repo: str
    number: int


def finalize(
    pull_request: PullRequest,
    decision_path: Path,
    reviewer_source: str,
    enabled: str,
    audit_tag: str,
) -> dict:
    """Release the merge gate only after immutable approval evidence is verified."""
    previous = evidence.read(decision_path)
    require(
        isinstance(audit_tag, str)
        and re.fullmatch(
            'audit-decision-' + re.escape(os.environ['GITHUB_RUN_ID']) + r'-[1-9][0-9]*', audit_tag
        ),
        'Approval archive does not belong to this trusted run.',
    )
    archived = api('repos/' + pull_request.repo + '/releases/tags/' + audit_tag)
    require(
        archived.get('immutable') is True
        and not archived['draft']
        and any(
            a['name'] == 'update-record.json'
            and a['digest'] == 'sha256:' + digest(decision_path.read_bytes())
            for a in archived['assets']
        ),
        'Exact approval evidence has not been archived immutably.',
    )
    fresh, policy = inspect(
        pull_request.repo,
        pull_request.number,
        reviewer_source,
        decision_path.with_name('final-recheck.json'),
    )
    require(
        enabled == 'true'
        and policy['mode'] == 'enforce'
        and fresh['eligible']
        and previous['eligible']
        and all(
            fresh[k] == previous[k]
            for k in ('candidate_id', 'head_sha', 'base_sha', 'policy_sha256', 'validation')
        ),
        'Approval subject or validation changed before the durable merge gate.',
    )
    approval = previous.get('approval') or {}
    claimed = previous.get('admission_check') or {}
    require(
        type(claimed.get('id')) is int
        and type(approval.get('review_id')) is int
        and approval.get('reviewer_app_id') == policy['reviewer_app_id']
        and claimed.get('app_id') == policy['reviewer_app_id'],
        'Approval or check identity is missing.',
    )
    check = api('repos/' + pull_request.repo + '/check-runs/' + str(claimed['id']))
    require(
        check['name'] == 'Security update admission'
        and check['head_sha'] == fresh['head_sha']
        and check['app']['id'] == policy['reviewer_app_id'] != policy['proposer_app_id'],
        'Final merge gate is not owned by the independent reviewer.',
    )
    reviews = pages(
        'repos/'
        + pull_request.repo
        + '/pulls/'
        + str(pull_request.number)
        + '/reviews?per_page=100'
    )
    actor = check['app']['slug'] + '[bot]'
    latest = [
        r
        for r in reviews
        if r['user']['login'] == actor
        and r['state'] in ('APPROVED', 'CHANGES_REQUESTED', 'DISMISSED')
    ]
    require(latest, 'Independent approval is missing.')
    observed = max(latest, key=lambda r: r['id'])
    require(
        observed['id'] == approval['review_id']
        and observed['state'] == approval.get('state') == 'APPROVED'
        and observed['commit_id'] == approval.get('commit_id') == fresh['head_sha']
        and approval.get('reviewer_login') == actor,
        'Independent approval was superseded or dismissed.',
    )
    require(
        approval.get('repository_write_access_verified') is True,
        'Archived approval does not establish the reviewer repository write access.',
    )
    approval_authority(
        pull_request.repo, pull_request.number, fresh['head_sha'], fresh['base_sha'], approval
    )
    current = api('repos/' + pull_request.repo + '/pulls/' + str(pull_request.number))
    require(
        current['head']['sha'] == fresh['head_sha'] and current['base']['sha'] == fresh['base_sha'],
        'PR changed before the final merge gate.',
    )
    update_check(
        PullRequestRevision(
            repo=pull_request.repo,
            number=pull_request.number,
            head=fresh['head_sha'],
            base=fresh['base_sha'],
        ),
        check_id=check['id'],
        app_id=policy['reviewer_app_id'],
        payload={
            'status': 'completed',
            'conclusion': 'success',
            'completed_at': now(),
            'output': {
                'title': 'Qualified, independently approved and durably archived',
                'summary': 'Exact decision and approval evidence: ' + archived['html_url'],
            },
        },
    )
    return previous


def event_target(repo: str, event: dict) -> int | None:
    """Extract the pull request targeted by a supported review event."""
    if 'workflow_run' in event:
        run = event['workflow_run']
        require(
            event.get('repository', {}).get('full_name') == repo
            and run.get('event') == 'pull_request',
            'Review trigger is not a validation for this repository.',
        )
        candidates = pages('repos/' + repo + '/pulls?state=open&per_page=100')
        matches = [
            p['number']
            for p in candidates
            if p['head']['sha'] == run['head_sha'] and p['base']['repo']['full_name'] == repo
        ]
        require(len(matches) <= 1, 'Review trigger has ambiguous PR association.')
        return matches[0] if matches else None
    return None


class PullRequestRevision(NamedTuple):
    """Exact repository, pull request and revisions that own this check."""

    repo: str
    number: int
    head: str
    base: str


def update_check(
    revision: PullRequestRevision,
    check_id: int,
    app_id: int,
    payload: dict,
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> dict | None:
    """Retry only an idempotent update of the same independently owned check."""
    endpoint = 'repos/' + revision.repo + '/check-runs/' + str(check_id)
    for attempt in range(CHECK_WRITE_ATTEMPTS - 1):
        try:
            return api(endpoint, method='PATCH', payload=payload)
        except MaintenanceError as failure:
            if not re.search(r'HTTP (?:404|429|500|502|503|504)\b', str(failure)):
                raise
            sleep(2**attempt)
            current = api('repos/' + revision.repo + '/pulls/' + str(revision.number))
            require(
                current['state'] == 'open'
                and current['head']['sha'] == revision.head
                and current['base']['sha'] == revision.base,
                'PR changed during check publication recovery.',
            )
            response = api(
                'repos/'
                + revision.repo
                + '/commits/'
                + revision.head
                + '/check-runs?check_name=Security%20update%20admission&filter=latest&per_page=100'
            )
            require(
                response['total_count'] <= GITHUB_PAGE_SIZE,
                'Recovery check enumeration is incomplete.',
            )
            owned = [
                c
                for c in response['check_runs']
                if c['id'] == check_id
                and c['name'] == 'Security update admission'
                and c['head_sha'] == revision.head
                and c['app']['id'] == app_id
            ]
            require(
                len(owned) == 1,
                'Cannot recover an admission check without exact App and source ownership.',
            )

    # A lost response may follow a successful write. Only retry the same owned check.
    return api(endpoint, method='PATCH', payload=payload)


def _record_stacked_admission(record: dict, *, stacked: bool) -> None:
    if stacked:
        record['eligible'] = False
        record['validation_pending'] = []
        record['admission_state'] = 'awaiting-main-base'


def admission(
    pull_request: PullRequest,
    decision_path: Path,
    reviewer_source: str,
    app_id: int,
    *,
    notify: bool = False,
) -> dict:
    """Publish qualification status for manual PRs without granting them App approval."""
    record, policy = inspect(pull_request.repo, pull_request.number, reviewer_source, decision_path)
    pr = api('repos/' + pull_request.repo + '/pulls/' + str(pull_request.number))
    stacked = pr['base']['ref'] != 'main'
    qualified_manual = (
        record.get('candidate', {}).get('requires_human') is True
        and bool(record['findings'])
        and set(record['findings']) <= inputs.HUMAN_REVIEW_FINDINGS
    )
    snapshot_manual = pull_request.repo == 'Lanrith/lanrith' and record['findings'] == [
        'A mandatory validation job did not pass: Current security feeds'
    ]
    automatic = (
        pr['head']['ref'] == policy['proposal_branch']
        and pr['head']['repo']['full_name'] == pull_request.repo
        and not qualified_manual
        and not snapshot_manual
        and not stacked
    )
    error, pending = None, [] if stacked else record.get('validation_pending', [])
    if not automatic and not stacked:
        pending = []
        try:
            manual_policy = manual_validation_policy(pull_request.repo, pull_request.number, policy)
            record['validation'] = validation_runs(
                pull_request.repo, pr, manual_policy, manual=True
            )
        except ValidationPendingError as waiting:
            pending = waiting.workflows
            record['validation'] = waiting.completed
        except (MaintenanceError, KeyError, OSError, ValueError) as failure:
            error = str(failure)
    elif automatic and not record['eligible'] and (record['findings'] or not pending):
        error = '; '.join(record['findings'])
        require(error, 'Ineligible decision has no failure or pending validation.')
    record['validation_pending'] = pending
    _record_stacked_admission(record, stacked=stacked)
    if notify and (not automatic or policy['mode'] == 'report-only' or error):
        record['human_review_request'] = notifications.request_review(
            pull_request.repo,
            pull_request.number,
            record['head_sha'],
            error
            or 'The change is outside automatic approval and requires independent human review.',
        )
    require(
        type(app_id) is int and app_id > 0 and app_id != policy['proposer_app_id'],
        'Independent check App identity is invalid.',
    )
    payload = {
        'name': 'Security update admission',
        'head_sha': record['head_sha'],
        'status': 'in_progress',
        'output': {
            'title': 'Independent qualification review',
            'summary': 'Human review remains required for changes outside the automatic security '
            'policy.',
        },
    }
    if pending and not error:
        payload['details_url'] = pending[0]['url']
        payload['output'] = {
            'title': 'Waiting for required qualification',
            'summary': '\n'.join(
                '- [' + w['workflow'] + '](' + w['url'] + '): ' + w['status'] for w in pending
            )
            + '\n\nAdmission reruns when validation completes. Merge and automated approval '
            'remain blocked.',
        }
    response = api(
        'repos/'
        + pull_request.repo
        + '/commits/'
        + record['head_sha']
        + '/check-runs?check_name=Security%20update%20admission&filter=latest&per_page=100'
    )
    require(
        response['total_count'] <= GITHUB_PAGE_SIZE, 'Admission check enumeration is incomplete.'
    )
    unfinished = [
        c
        for c in response['check_runs']
        if c['name'] == payload['name']
        and c['head_sha'] == record['head_sha']
        and c['app']['id'] == app_id
        and c['status'] == 'in_progress'
    ]
    if unfinished:
        # Complete the existing waiting check rather than leave an orphaned spinner.
        previous = max(unfinished, key=lambda c: c['id'])
        check = update_check(
            PullRequestRevision(
                repo=pull_request.repo,
                number=pull_request.number,
                head=record['head_sha'],
                base=record['base_sha'],
            ),
            check_id=previous['id'],
            app_id=app_id,
            payload={k: v for k, v in payload.items() if k != 'head_sha'},
        )
    else:
        check = api('repos/' + pull_request.repo + '/check-runs', method='POST', payload=payload)
    require(check['app']['id'] == app_id, 'Check did not come from the configured reviewer App.')
    conclusion = 'action_required' if stacked else 'failure' if error else 'success'
    # In enforcement mode an automatic candidate needs the separately submitted approval too.
    if not error and (pending or (automatic and policy['mode'] == 'enforce')):
        conclusion = None
    if conclusion:
        update_check(
            PullRequestRevision(
                repo=pull_request.repo,
                number=pull_request.number,
                head=record['head_sha'],
                base=record['base_sha'],
            ),
            check_id=check['id'],
            app_id=app_id,
            payload={
                'status': 'completed',
                'conclusion': conclusion,
                'completed_at': now(),
                'output': {
                    'title': 'Qualification ' + conclusion,
                    'summary': (
                        'This stacked PR must target main and pass fresh qualification before '
                        'admission or a human review request. No automatic approval was granted.'
                    )
                    if stacked
                    else error
                    or (
                        'Policy-eligible pilot; human approval required.'
                        if automatic
                        else 'Required qualification passed. An independent human review is '
                        'required.'
                    ),
                },
            },
        )
    record['admission_check'] = {
        'id': check['id'],
        'app_id': app_id,
        'conclusion': conclusion,
        'manual_review_required': not automatic or policy['mode'] == 'report-only',
    }
    evidence.write(decision_path, record)
    return record
