"""Collect the review history that accompanies an independently attested release."""

import os
import re
import tarfile
import tempfile
from pathlib import Path

from automation import common
from automation.common import (
    api,
    contents,
    digest,
    document,
    metadata_bundle,
    now,
    pages,
    repository,
    require,
    sha,
)
from automation.dependencies import inputs
from automation.maintenance import audit_archive
from automation.release import completion, evidence
from automation.release.release_authorization import authorize_merge
from automation.review import notifications

MAX_REASON_LIST_BYTES = 24_000
MAX_GROUPED_REASON_BYTES = 20_000


def stage(owner: Path, destination: Path) -> None:
    """Copy the declared proposal files into a new staging directory."""
    record = evidence.validate_candidate(evidence.read(owner / evidence.CANDIDATE))
    require(not destination.exists(), 'Proposal staging directory must be new.')
    destination.mkdir(parents=True)
    for name in [*record['changes'], evidence.CANDIDATE]:
        source, target = owner / name, destination / name
        require(
            source.is_file()
            and not source.is_symlink()
            and source.stat().st_size <= 4 * 1024 * 1024,
            'A proposed input is not a bounded regular file.',
        )
        raw = source.read_bytes()
        if name != evidence.CANDIDATE:
            require(
                digest(raw) == record['changes'][name]['after_sha256'],
                'Staged proposal changed after resolution.',
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)


def apply_proposal(owner: Path, staged: Path) -> None:
    """Verify staged proposal data before applying it to the owner checkout."""
    record = evidence.validate_candidate(evidence.read(staged / evidence.CANDIDATE))

    head = common.run(
        'git', 'rev-parse', 'HEAD', cwd=owner, capture_output=True, text=True
    ).stdout.strip()
    require(head == record['base_sha'], 'Main changed during proposal generation; resolve again.')
    policy = (owner / 'security/update-policy.json').read_bytes()
    require(
        digest(policy) == record['policy_sha256']
        and document(policy)['repository'] == record['repository'],
        'Proposal policy or repository changed.',
    )
    files = [p for p in staged.rglob('*') if p.is_file() or p.is_symlink()]
    require(
        {p.relative_to(staged).as_posix() for p in files}
        == set(record['changes']) | {evidence.CANDIDATE}
        and all(not p.is_symlink() and p.stat().st_size <= 4 * 1024 * 1024 for p in files),
        'Unexpected staged proposal files.',
    )
    # The publishing credential cannot turn an extra artifact member into a source change.

    before = {n: (owner / n).read_bytes() for n in record['changes']}
    after = {n: (staged / n).read_bytes() for n in record['changes']}
    for name, change in record['changes'].items():
        require(
            digest(before[name]) == change['before_sha256']
            and digest(after[name]) == change['after_sha256'],
            'Staged input does not match its recorded before/after digests.',
        )
    inputs.validate_changes(
        inputs.DependencyRevision(before, lambda n: (owner / n).read_bytes()),
        inputs.DependencyRevision(
            after, lambda n: (staged / n).read_bytes() if n in after else (owner / n).read_bytes()
        ),
        record['reasons'],
        document(policy),
    )
    for name in [*record['changes'], evidence.CANDIDATE]:
        target = owner / name
        require(not target.is_symlink(), 'Proposal cannot replace a source symlink.')
        target.write_bytes((staged / name).read_bytes())


def bundle(report: Path, destination: Path, proposed: Path | None = None) -> None:
    """Assemble an audit bundle from a report and its optional proposed changes."""
    value = evidence.read(report)
    require(not destination.exists(), 'Audit bundle directory must be new.')
    destination.mkdir(parents=True)
    evidence.write(destination / 'update-record.json', value)
    metadata_bundle(destination)
    if proposed and proposed.exists():
        record = evidence.validate_candidate(evidence.read(proposed / evidence.CANDIDATE))
        with tarfile.open(destination / 'proposed-inputs.tar.gz', 'w:gz') as archive:
            for name in sorted([*record['changes'], evidence.CANDIDATE]):
                path = proposed / name
                require(
                    path.is_file() and not path.is_symlink(),
                    'Audit input is not regular source data.',
                )
                archive.add(path, arcname=name, recursive=False)


def collect(repo: str, source: str, output: Path, version: str) -> dict:
    """Collect the release evidence associated with a source commit."""
    repository(repo)
    sha(source)
    associated = pages('repos/' + repo + '/commits/' + source + '/pulls?per_page=100')
    pulls = []
    for item in associated:
        if not item.get('merged_at') or item.get('merge_commit_sha') != source:
            continue
        pr = api('repos/' + repo + '/pulls/' + str(item['number']))
        reviews = pages('repos/' + repo + '/pulls/' + str(pr['number']) + '/reviews?per_page=100')
        latest = {
            r['user']['id']: r
            for r in sorted(reviews, key=lambda r: r['id'])
            if r['state'] in ('APPROVED', 'CHANGES_REQUESTED', 'DISMISSED')
        }
        approvals = [
            r
            for r in latest.values()
            if r['state'] == 'APPROVED' and r['commit_id'] == pr['head']['sha']
        ]
        policy_raw = contents(repo, 'security/update-policy.json', source)
        policy = document(policy_raw)
        authorization = (
            None if approvals else authorize_merge(repo, source, pr, policy_raw, latest.values())
        )
        latest_runs = []
        for path in policy['required_workflows']:
            result = api(
                'repos/'
                + repo
                + '/actions/workflows/'
                + path.rsplit('/', 1)[-1]
                + '/runs?event=pull_request&head_sha='
                + pr['head']['sha']
                + '&per_page=100'
            )
            candidates = [
                r
                for r in result['workflow_runs']
                if r['head_sha'] == pr['head']['sha'] and r['event'] == 'pull_request'
            ]
            require(candidates, 'Release change has no successful required validation: ' + path)
            run = max(candidates, key=lambda r: r['id'])
            require(
                run['status'] == 'completed' and run['conclusion'] == 'success',
                'Latest required validation did not pass: ' + path,
            )
            latest_runs.append(
                {
                    'workflow': path,
                    'id': run['id'],
                    'attempt': run['run_attempt'],
                    'url': run['html_url'],
                    'head_sha': run['head_sha'],
                    'conclusion': run['conclusion'],
                }
            )
        candidate = None
        if pr['head']['ref'] == policy['proposal_branch']:
            candidate = evidence.validate_candidate(
                document(contents(repo, evidence.CANDIDATE, pr['head']['sha']))
            )
        pulls.append(
            {
                'number': pr['number'],
                'url': pr['html_url'],
                'author': pr['user']['login'],
                'head_sha': pr['head']['sha'],
                'merge_commit_sha': source,
                'merged_at': pr['merged_at'],
                'candidate': candidate,
                'validation': latest_runs,
                'approvals': [
                    {
                        'id': r['id'],
                        'actor': r['user']['login'],
                        'actor_id': r['user']['id'],
                        'commit_id': r['commit_id'],
                        'submitted_at': r['submitted_at'],
                        'url': r['html_url'],
                    }
                    for r in approvals
                ],
            }
        )
        if authorization is not None:
            pulls[-1]['maintainer_authorization'] = authorization
    require(
        pulls,
        'Release source is not a reviewed merged pull request; direct-push releases are blocked.',
    )
    record = {
        'schema': 1,
        'kind': 'release-update-record',
        'created_at': now(),
        'repository': repo,
        'source_commit': source,
        'version': version,
        'state': 'qualified-awaiting-publication',
        'pull_requests': pulls,
        'release_run': {
            'id': os.environ['GITHUB_RUN_ID'],
            'attempt': os.environ['GITHUB_RUN_ATTEMPT'],
            'url': 'https://github.com/' + repo + '/actions/runs/' + os.environ['GITHUB_RUN_ID'],
        },
    }
    evidence.write(output, record)
    return record


def reason_lines(record: dict) -> list[str]:
    """Keep GitHub descriptions bounded while retaining the full signed catalog."""
    lines = [
        '- '
        + r['id']
        + ': '
        + r['package']
        + ' '
        + r['installed']
        + ' → '
        + r['fixed']
        + ' ('
        + r['source']
        + ').'
        for r in record['reasons']
    ]
    if len('\n'.join(lines).encode()) <= MAX_REASON_LIST_BYTES:
        return lines
    groups = {}
    for r in record['reasons']:
        key = (r['package'], r['installed'], r['fixed'], r['source'])
        groups[key] = groups.get(key, 0) + 1
    lines = [
        str(len(record['reasons']))
        + ' advisory records across '
        + str(len(groups))
        + ' package/version groups:',
        '',
    ]
    displayed = 0
    for (package, installed, fixed, source), count in sorted(groups.items()):
        row = (
            '- '
            + package[:120]
            + ' '
            + installed[:120]
            + ' → '
            + fixed[:120]
            + ': '
            + str(count)
            + ' advisory records ('
            + source[:300]
            + ').'
        )
        if len(('\n'.join(lines) + '\n' + row).encode()) > MAX_GROUPED_REASON_BYTES:
            break
        lines.append(row)
        displayed += 1
    if displayed < len(groups):
        lines.append(
            str(len(groups) - displayed) + ' additional groups are listed in the full catalog.'
        )
    lines += [
        '',
        'Complete advisory IDs, evidence hashes and file changes are retained in `'
        + evidence.CANDIDATE
        + '` for candidate `'
        + record['candidate_id']
        + '` and in its signed proposal archive.',
    ]
    return lines


def proposal_state(repo: str, candidate_path: Path, body_path: Path) -> bool:
    """Check open proposals and prepare the pull request description."""
    record = evidence.validate_candidate(evidence.read(candidate_path))
    policy = document(contents(repo, 'security/update-policy.json', record['base_sha']))
    pulls = pages(
        'repos/'
        + repo
        + '/pulls?state=open&head='
        + repo.split('/', maxsplit=1)[0]
        + ':'
        + policy['proposal_branch']
        + '&per_page=100'
    )
    if pulls:
        require(
            len(pulls) == 1 and pulls[0]['user']['login'] == policy['proposer_login'],
            'Proposal branch is owned by an unexpected PR.',
        )
        current = document(contents(repo, evidence.CANDIDATE, pulls[0]['head']['sha']))
        if current.get('candidate_id') == record['candidate_id']:
            return False
    lines = [
        'Security remediation `' + record['remediation_id'] + '`.',
        '',
        'Candidate: `' + record['candidate_id'] + '`',
        'Base: `' + record['base_sha'] + '`',
        'Policy: `' + record['policy_sha256'] + '`',
        '',
        'Reasons:',
        '',
    ]
    lines += reason_lines(record)
    lines += [
        '',
        'Approval: **'
        + (
            'independent human review required'
            if record['requires_human']
            else 'eligible for independent App review after qualification'
        )
        + '**.',
    ]
    lines += [
        '',
        (
            'This proposal needs full qualification and independent approval. The candidate record '
            'binds the reasons to every changed file digest.'
        ),
    ]
    body_path.write_text('\n'.join(lines) + '\n')
    return True


def blocked_issue(repo: str, report: Path) -> None:
    """Update the tracking issue for a blocked security update."""
    value = evidence.read(report)
    title = 'Security update automation needs attention'
    existing = pages(
        'repos/' + repo + '/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100'
    )
    matches = [i for i in existing if i['title'] == title and 'pull_request' not in i]
    state = (
        'waiting for upstream publication'
        if value.get('state') == 'waiting-for-upstream'
        else 'blocked'
    )
    body = (
        'The trusted security proposal resolver could not complete.\n\n'
        'State: **' + state + '**. This is not a successful security assessment.\n\n'
        'Reason: '
        + value.get(
            'error',
            'The proposal could not be published; inspect its durable evidence and workflow log.',
        )
        + '\n\nRun: '
        + value.get(
            'run_url', 'https://github.com/' + repo + '/actions/runs/' + os.environ['GITHUB_RUN_ID']
        )
        + '\n\n'
        'Resolve the recorded source, compatibility or infrastructure problem. Do not bypass '
        'the security gate.'
    )
    if not matches:
        issue = api(
            'repos/' + repo + '/issues', method='POST', payload={'title': title, 'body': body}
        )
    else:
        issue = api(
            'repos/' + repo + '/issues/' + str(matches[0]['number']),
            method='PATCH',
            payload={'body': body},
        )

    notifications.assign_attention(repo, issue['number'])


def track(repo: str, candidate_path: Path, pr: int | None = None) -> None:
    """Associate the proposed remediation with its issue and optional pull request."""
    record = evidence.validate_candidate(evidence.read(candidate_path))
    title = '[' + record['remediation_id'] + '] Apply verified security fixes'
    existing = pages('repos/' + repo + '/issues?state=all&per_page=100')
    matches = [i for i in existing if i['title'] == title and 'pull_request' not in i]
    lines = [
        'Security remediation `' + record['remediation_id'] + '`.',
        '',
        'State: **proposed; not yet released**.',
        '',
        'Candidate: `' + record['candidate_id'] + '`',
        'Base: `' + record['base_sha'] + '`',
        '',
        'Reasons:',
        '',
    ]
    lines += reason_lines(record)
    lines += [
        '',
        (
            'Validation and approval must cover the exact candidate before merge. Completion '
            'requires verified publication.'
        ),
        'Audit run: https://github.com/' + repo + '/actions/runs/' + os.environ['GITHUB_RUN_ID'],
    ]
    if pr:
        require(type(pr) is int and pr > 0, 'Invalid tracked PR identity.')
        lines += ['Pull request: https://github.com/' + repo + '/pull/' + str(pr)]
    value = {'title': title, 'body': '\n'.join(lines) + '\n', 'state': 'open'}
    if matches:
        previous = matches[0].get('body') or ''
        if record['candidate_id'] not in previous:
            api(
                'repos/' + repo + '/issues/' + str(matches[0]['number']) + '/comments',
                method='POST',
                payload={
                    'body': 'Previous proposal record (superseded, not proof of a fix):\n\n'
                    + previous
                },
            )
        api('repos/' + repo + '/issues/' + str(matches[0]['number']), method='PATCH', payload=value)
    else:
        api(
            'repos/' + repo + '/issues',
            method='POST',
            payload={k: v for k, v in value.items() if k != 'state'},
        )
    if pr:
        # The PR is a mutable proposal slot. Keep prior candidate records, but
        # never describe their advisories as fixed merely because the slot moved.
        marker = 'Pull request: https://github.com/' + repo + '/pull/' + str(pr)
        for issue in existing:
            body = issue.get('body') or ''
            if (
                issue.get('state') == 'open'
                and issue.get('user', {}).get('login') == 'github-actions[bot]'
                and re.fullmatch(
                    r'\[security-[0-9a-f]{20}\] Apply verified security fixes', issue['title']
                )
                and issue['title'] != title
                and marker in body.splitlines()
                and 'pull_request' not in issue
            ):
                api(
                    'repos/' + repo + '/issues/' + str(issue['number']),
                    method='PATCH',
                    payload={
                        'body': body + '\n\nState: **superseded; remediation not yet proven**.\n\n'
                        'Replacement: `'
                        + record['remediation_id']
                        + '`, candidate `'
                        + record['candidate_id']
                        + '` on '
                        + 'https://github.com/'
                        + repo
                        + '/pull/'
                        + str(pr)
                        + '.\n'
                        'Follow the replacement through validation, approval, publication and '
                        'retained scanning.\n',
                        'state': 'closed',
                        'state_reason': 'not_planned',
                    },
                )


def resolver_recovered(repo: str, report: Path) -> None:
    """Close only the resolver incident, never the security findings themselves."""
    value = evidence.read(report)
    if value.get('kind') == 'proposal-result' and value.get('state') in (
        'proposed-with-blockers',
        'waiting-for-upstream',
    ):
        require(
            (value.get('candidate') or value['state'] == 'waiting-for-upstream')
            and value.get('blocked_scans')
            and value.get('error'),
            'Partial proposal must retain its candidate and blocked scan evidence.',
        )
        blocked_issue(repo, report)
        return
    require(
        value.get('kind') == 'proposal-result' and value.get('state') in ('current', 'proposed'),
        'Resolver recovery needs a successful complete evaluation.',
    )
    for issue in pages(
        'repos/' + repo + '/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100'
    ):
        if (
            issue['title'] == 'Security update automation needs attention'
            and 'pull_request' not in issue
        ):
            api(
                'repos/' + repo + '/issues/' + str(issue['number']),
                method='PATCH',
                payload={
                    'state': 'closed',
                    'state_reason': 'completed',
                    'body': (issue.get('body') or '') + '\n\nState: **resolver recovered**.\n\n'
                    'Successful evaluation: https://github.com/'
                    + repo
                    + '/actions/runs/'
                    + os.environ['GITHUB_RUN_ID']
                    + '\n\nThis confirms proposal resolution only; it does not claim a fix '
                    'was merged, released or scan-passed.\n',
                },
            )


def _older_completions(repo: str, source: str, issues: list, publication: dict) -> list:
    """Recheck older reviewed candidates against the exact later publication."""
    found = []
    for issue in issues:
        carried = completion.carried_candidate(repo, source, issue, get=api, read=contents)
        if carried is None:
            continue
        pr, candidate = carried
        witness = completion.unchanged_witness(repo, source, candidate, read=contents)
        with tempfile.TemporaryDirectory(prefix='lanrith-carried-remediation.') as temporary:
            root = Path(temporary)
            if witness is None and repo == 'Lanrith/lanrith':
                for name in ('inputs.json', 'inventory.json'):
                    expected = publication['assets'].get(name)
                    require(
                        expected and re.fullmatch(r'sha256:[0-9a-f]{64}', expected),
                        'Later publication lacks the released input/inventory digest.',
                    )
                    common.run(
                        'gh',
                        'release',
                        'download',
                        publication['tag'],
                        '--repo',
                        repo,
                        '--dir',
                        temporary,
                        '--pattern',
                        name,
                        capture_output=True,
                    )
                    require(
                        'sha256:' + digest((root / name).read_bytes()) == expected,
                        'Later remediation inventory differs from verified publication.',
                    )
                witness = completion.component_witness(
                    candidate,
                    document((root / 'inputs.json').read_bytes()),
                    document((root / 'inventory.json').read_bytes()),
                )
            if witness is None:
                continue
            # Collect the exact old head's approval and successful required runs.
            # A merge or a greater version number alone never proves completion.
            history = collect(
                repo, pr['merge_commit_sha'], root / 'history.json', publication['tag']
            )
            approvals = [
                p
                for p in history['pull_requests']
                if p['number'] == pr['number']
                and p.get('candidate', {}).get('candidate_id') == candidate['candidate_id']
            ]
            require(
                len(approvals) == 1 and approvals[0]['approvals'],
                'Older automatic remediation lacks its original approval and CI evidence.',
            )
            found.append(
                {
                    'issue': issue['number'],
                    'candidate': candidate,
                    'original_review': approvals[0],
                    'released_evidence': witness,
                }
            )
    return found


def complete(
    repo: str,
    source: str,
    verification: Path,
    audit_tag: str | None = None,
    *,
    plan_only: bool = False,
) -> dict:
    """Close only the exact remediation after its publication audit is durable."""
    repository(repo)
    sha(source)
    value = evidence.read(verification)
    require(
        value['repository'] == repo
        and value['source_commit'] == source
        and value['result'] == 'pass'
        and value['immutable'] is True
        and value['run_id'] == os.environ['GITHUB_RUN_ID']
        and str(value['run_attempt']).isdigit()
        and 1 <= int(value['run_attempt']) <= int(os.environ['GITHUB_RUN_ATTEMPT']),
        'Publication verification belongs to another subject.',
    )
    audit_tag = audit_tag or 'audit-publication-' + value['run_id'] + '-' + value['run_attempt']
    require(
        re.fullmatch(
            'audit-publication-' + re.escape(value['run_id']) + r'-[1-9][0-9]*', audit_tag
        ),
        'Publication archive belongs to another run.',
    )
    audit = api('repos/' + repo + '/releases/tags/' + audit_tag)
    require(
        audit.get('immutable') is True
        and not audit['draft']
        and any(
            a['name'] == 'publication-verification.json'
            and a['digest'] == 'sha256:' + digest(verification.read_bytes())
            for a in audit['assets']
        ),
        'Publication verification has not been archived immutably.',
    )
    release = api('repos/' + repo + '/releases/tags/' + value['tag'])
    require(
        release['id'] == value['release_id']
        and release.get('immutable') is True
        and not release['draft']
        and not release['prerelease']
        and {a['name']: a['digest'] for a in release['assets']} == value['assets'],
        'Published release changed after verification.',
    )
    with tempfile.TemporaryDirectory(prefix='lanrith-completion.') as temporary:
        common.run(
            'gh',
            'release',
            'download',
            value['tag'],
            '--repo',
            repo,
            '--dir',
            temporary,
            '--pattern',
            'update-record.json',
            capture_output=True,
        )
        raw = (Path(temporary) / 'update-record.json').read_bytes()
        require(
            digest(raw) == value['update_record_sha256'],
            'Release audit record differs from verified publication.',
        )
        record = document(raw)
    require(
        record['repository'] == repo and record['source_commit'] == source,
        'Release audit subject differs.',
    )
    issues = pages(
        'repos/' + repo + '/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100'
    )
    closed, closures = [], []
    carried = _older_completions(repo, source, issues, value)
    for pull in [*record['pull_requests'], *carried]:
        candidate = pull.get('candidate')
        if not candidate:
            continue
        evidence.validate_candidate(candidate)
        title = '[' + candidate['remediation_id'] + '] Apply verified security fixes'
        for issue in issues:
            if (
                issue['title'] != title
                or 'pull_request' in issue
                or candidate['candidate_id'] not in (issue.get('body') or '')
            ):
                continue
            body = (
                issue['body'] + '\n\nState: **fixed in verified immutable release**.\n\n'
                'Release: '
                + release['html_url']
                + '\n\nPublication verification: '
                + audit['html_url']
                + '\n\n'
                'Release update record SHA-256: `' + value['update_record_sha256'] + '`.\n'
            )
            closures.append(
                {
                    'issue': issue['number'],
                    'before_sha256': digest(issue['body'].encode()),
                    'body': body,
                    'candidate_id': candidate['candidate_id'],
                }
            )
            if not plan_only:
                api(
                    'repos/' + repo + '/issues/' + str(issue['number']),
                    method='PATCH',
                    payload={'body': body, 'state': 'closed', 'state_reason': 'completed'},
                )
                closed.append(issue['number'])
    return {
        'schema': 1,
        'kind': 'remediation-completion-plan' if plan_only else 'remediation-completion',
        'source_commit': source,
        'publication': value,
        'run_id': int(os.environ['GITHUB_RUN_ID']),
        'run_attempt': int(os.environ['GITHUB_RUN_ATTEMPT']),
        'closures': closures,
        'repository': repo,
        'closed_issues': closed,
        'release_url': release['html_url'],
        'verification_url': audit['html_url'],
        'carried_remediations': carried,
    }


def apply_completion(repo: str, source: str, plan_path: Path, tag: str) -> dict:
    """Close issues only after their complete reason, review and publication proof is archived."""
    raw = plan_path.read_bytes()
    plan = document(raw)
    require(
        plan['kind'] == 'remediation-completion-plan'
        and plan['repository'] == repo
        and plan['source_commit'] == sha(source)
        and plan['run_id'] == int(os.environ['GITHUB_RUN_ID'])
        and plan['run_attempt'] <= int(os.environ['GITHUB_RUN_ATTEMPT']),
        'Completion plan belongs to another run.',
    )
    require(
        tag == f'audit-completion-{plan["run_id"]}-{plan["run_attempt"]}',
        'Completion archive differs.',
    )
    archived = api(f'repos/{repo}/releases/tags/{tag}')
    require(
        archived.get('immutable') is True
        and not archived['draft']
        and any(
            a['name'] == 'completion.json' and a['digest'] == 'sha256:' + digest(raw)
            for a in archived['assets']
        ),
        'Completion intent is not durably archived.',
    )
    require(
        audit_archive.verified(
            repo,
            plan['run_id'],
            {'head_sha': source, 'run_attempt': plan['run_attempt']},
            audit_archive.ArchiveSelection('completion', plan['run_attempt']),
            get=api,
        )
        == tag,
        'Completion archive lacks authenticated original-source provenance.',
    )
    published = api(f'repos/{repo}/releases/tags/{plan["publication"]["tag"]}')
    require(
        published.get('immutable') is True
        and not published['draft']
        and not published['prerelease']
        and published['id'] == plan['publication']['release_id']
        and {a['name']: a['digest'] for a in published['assets']} == plan['publication']['assets'],
        'Completion publication changed.',
    )
    closed = []
    marker = (
        '\n\nCompletion proof: ' + archived['html_url'] + '\nPlan SHA-256: `' + digest(raw) + '`.\n'
    )
    for closure in plan['closures']:
        number = closure['issue']
        require(type(number) is int and number > 0, 'Invalid completion issue.')
        issue = api(f'repos/{repo}/issues/{number}')
        if issue['state'] == 'closed' and (issue.get('body') or '').endswith(marker):
            closed.append(number)
            continue
        require(
            issue['state'] == 'open'
            and 'pull_request' not in issue
            and digest((issue.get('body') or '').encode()) == closure['before_sha256'],
            'Remediation issue changed after completion planning.',
        )
        api(
            f'repos/{repo}/issues/{number}',
            method='PATCH',
            payload={
                'body': closure['body'] + marker,
                'state': 'closed',
                'state_reason': 'completed',
            },
        )
        closed.append(number)
    return {
        'schema': 1,
        'kind': 'remediation-completion',
        'closed_issues': closed,
        'proof': archived['html_url'],
        'plan_sha256': digest(raw),
    }
