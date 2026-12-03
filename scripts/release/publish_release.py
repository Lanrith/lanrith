#!/usr/bin/env python3
"""Verify review and qualification, resume matching drafts, then seal immutable bytes."""

import base64
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import time
from os import PathLike

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from automation.release.release_authorization import LiveMergeEvidence, verify_publication
from lanrith.build.executables import build_tool

GITHUB_CLI = build_tool('gh')
MAX_UPLOAD_ATTEMPTS = 3
MAX_RELEASE_ASSETS = 200
REQUIRED_SLSA_BUILD_LEVEL = 3


def run(*args: str | bytes | PathLike) -> str:
    """Run a publication tool and return the text used to verify the release."""
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def authorized_human(review: dict, head: str, author: str) -> bool:
    """Verify that the review covers the selected head and comes from an authorized human."""
    user = review['user']
    if (
        review['state'] != 'APPROVED'
        or review['commit_id'] != head
        or user['type'] != 'User'
        or user['login'] == author
    ):
        return False
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}', user['login']):
        raise AssertionError
    permission = json.loads(
        run(GITHUB_CLI, 'api', f'repos/{repo}/collaborators/{user["login"]}/permission')
    )
    if not (
        permission['user']['id'] == user['id'] and permission['user']['login'] == user['login']
    ):
        raise AssertionError
    return permission['permission'] in ('admin', 'write')


repo = os.environ['GITHUB_REPOSITORY']
source = os.environ['GITHUB_SHA']
version = os.environ['RELEASE_VERSION'].removeprefix('v')
if repo not in ('Lanrith/lanrith', 'Lanrith/discovery-bridge', 'Lanrith/router-policy-agent'):
    raise AssertionError
if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', version):
    raise AssertionError
if not re.fullmatch('[0-9a-f]{40}', source):
    raise AssertionError
root = pathlib.Path('release')
files = sorted(root.iterdir())
if not (
    files
    and len(files) <= MAX_RELEASE_ASSETS
    and all(
        p.is_file()
        and not p.is_symlink()
        and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,191}', p.name)
        and 0 < p.stat().st_size < 2 * 1024**3
        for p in files
    )
):
    raise AssertionError
update = json.loads((root / 'update-record.json').read_text())
if not (
    update['repository'] == repo and update['source_commit'] == source and update['pull_requests']
):
    raise AssertionError
if update['version'].removeprefix('v') != version:
    raise AssertionError
policy_file = json.loads(
    run(GITHUB_CLI, 'api', f'repos/{repo}/contents/security/update-policy.json?ref={source}')
)
policy_raw = base64.b64decode(policy_file['content'])
policy = json.loads(policy_raw)
# Independently confirm the claimed review identities before publishing their record.
for pr in update['pull_requests']:
    current = json.loads(run(GITHUB_CLI, 'api', f'repos/{repo}/pulls/{pr["number"]}'))
    if not (
        current['merged']
        and current['merge_commit_sha'] == source
        and current['head']['sha'] == pr['head_sha']
    ):
        raise AssertionError
    review_pages = json.loads(
        run(
            GITHUB_CLI,
            'api',
            f'repos/{repo}/pulls/{pr["number"]}/reviews?per_page=100',
            '--paginate',
            '--slurp',
        )
    )
    if not (isinstance(review_pages, list) and all(isinstance(p, list) for p in review_pages)):
        raise AssertionError
    actual = [r for page in review_pages for r in page]
    latest = {
        r['user']['id']: r
        for r in sorted(actual, key=lambda r: r['id'])
        if r['state'] in ('APPROVED', 'CHANGES_REQUESTED', 'DISMISSED')
    }
    if not (pr['approvals'] or pr.get('maintainer_authorization')):
        raise AssertionError
    if pr['approvals']:
        if not (
            all(
                any(
                    r['id'] == a['id']
                    and r['state'] == 'APPROVED'
                    and r['commit_id'] == pr['head_sha']
                    and r['user']['id'] == a['actor_id']
                    for r in latest.values()
                )
                for a in pr['approvals']
            )
        ):
            raise AssertionError
    else:
        actor = pr['maintainer_authorization']['actor']
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}', actor):
            raise AssertionError
        permission = json.loads(
            run(GITHUB_CLI, 'api', f'repos/{repo}/collaborators/{actor}/permission')
        )
        verify_publication(
            repo, source, pr, policy_raw, LiveMergeEvidence(current, latest.values(), permission)
        )
    if {v['workflow'] for v in pr['validation']} != set(policy['required_workflows']):
        raise AssertionError
    for validation in pr['validation']:
        workflow = validation['workflow'].rsplit('/', 1)[-1]
        current_runs = json.loads(
            run(
                GITHUB_CLI,
                'api',
                f'repos/{repo}/actions/workflows/{workflow}/runs'
                f'?event=pull_request&head_sha={pr["head_sha"]}&per_page=100',
            )
        )['workflow_runs']
        if not (
            current_runs and max(current_runs, key=lambda r: r['id'])['id'] == validation['id']
        ):
            raise AssertionError
        observed = json.loads(
            run(GITHUB_CLI, 'api', f'repos/{repo}/actions/runs/{validation["id"]}')
        )
        if not (
            observed['event'] == 'pull_request'
            and observed['head_sha'] == pr['head_sha']
            and observed['path'] == validation['workflow']
            and observed['status'] == 'completed'
            and observed['conclusion'] == 'success'
            and observed['run_attempt'] == validation['attempt']
        ):
            raise AssertionError
    automated_branch = (
        current['head']['ref'] == policy['proposal_branch']
        and current['head']['repo']['full_name'] == repo
    )
    if automated_branch:
        if not pr['candidate']:
            raise AssertionError
        candidate_file = json.loads(
            run(
                GITHUB_CLI,
                'api',
                f'repos/{repo}/contents/security/update-candidate.json?ref={pr["head_sha"]}',
            )
        )
        if pr['candidate'] != json.loads(base64.b64decode(candidate_file['content'])):
            raise AssertionError
    if automated_branch and not pr['candidate']['requires_human'] and policy['mode'] == 'enforce':
        checks = json.loads(
            run(
                GITHUB_CLI,
                'api',
                f'repos/{repo}/commits/{pr["head_sha"]}/check-runs?check_name=Security%20update%20admission&filter=latest',
            )
        )['check_runs']
        admitted = [
            c
            for c in checks
            if c['name'] == 'Security update admission'
            and c['app']['id'] == policy['reviewer_app_id']
            and c['status'] == 'completed'
            and c['conclusion'] == 'success'
        ]
        if not admitted:
            raise AssertionError
        reviewer = admitted[-1]['app']['slug'] + '[bot]'
        if not (
            any(
                r['state'] == 'APPROVED'
                and r['commit_id'] == pr['head_sha']
                and r['user']['login'] == reviewer
                for r in latest.values()
            )
        ):
            raise AssertionError
    # Private organisation membership can appear as CONTRIBUTOR to
    # installation tokens. Verify effective write access directly.
    elif (pr['approvals']) and (
        not (
            any(
                authorized_human(r, pr['head_sha'], current['user']['login'])
                for r in latest.values()
            )
        )
    ):
        raise AssertionError
if repo == 'Lanrith/lanrith':
    security = json.loads((root / 'security.json').read_text())
    if not (
        security.get('production_qualified') is True
        and security.get('slsa_spec') == '1.2'
        and security.get('slsa_build_level') == REQUIRED_SLSA_BUILD_LEVEL
        and security.get('qualification', {}).get('result') == 'pass'
    ):
        raise AssertionError
expected = {}
for p in files:
    with p.open('rb') as stream:
        expected[p.name] = 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest()
tag = 'v' + version


# No overwrite or --clobber path is available, including on retries.
def release() -> dict | None:
    """Read the current release and validate the identity returned by GitHub."""
    # A draft has no published Git tag. The tag REST endpoint returns
    # 404 for it; the CLI resolves drafts and exposes their stable API ID.
    lookup = subprocess.run(
        [GITHUB_CLI, 'release', 'view', tag, '--repo', repo, '--json', 'apiUrl'],
        check=False,
        capture_output=True,
        text=True,
    )
    if lookup.returncode:
        if not ('release not found' in lookup.stderr.lower() or 'HTTP 404' in lookup.stderr):
            raise AssertionError
        return None
    url = json.loads(lookup.stdout)['apiUrl']
    if not (
        re.fullmatch(
            r'https://api[.]github[.]com/repos/' + re.escape(repo) + r'/releases/[0-9]+', url
        )
    ):
        raise AssertionError
    return json.loads(run(GITHUB_CLI, 'api', url.removeprefix('https://api.github.com/')))


def tag_source() -> str | None:
    """Resolve the publication tag and verify the Git object that backs it."""
    lookup = subprocess.run(
        [GITHUB_CLI, 'api', f'repos/{repo}/git/ref/tags/{tag}'],
        check=False,
        capture_output=True,
        text=True,
    )
    if lookup.returncode:
        if 'HTTP 404' not in lookup.stderr:
            raise AssertionError
        return None
    ref = json.loads(lookup.stdout)['object']
    for _ in range(4):
        if ref['type'] == 'commit':
            break
        if ref['type'] != 'tag':
            raise AssertionError
        ref = json.loads(run(GITHUB_CLI, 'api', f'repos/{repo}/git/tags/{ref["sha"]}'))['object']
    if not (ref['type'] == 'commit' and ref['sha'] == source):
        msg = 'The existing tag names another source.'
        raise AssertionError(msg)
    return ref['sha']


def validate_assets(value: dict, *, complete: bool = False) -> set:
    """Validate the release identity and check the sizes and digests of its assets."""
    if not (value['tag_name'] == tag and value['target_commitish'] == source):
        msg = 'Release source differs.'
        raise AssertionError(msg)
    assets = value['assets']
    if len({a['name'] for a in assets}) != len(assets):
        msg = 'Duplicate release asset names.'
        raise AssertionError(msg)
    if not all(a['name'] in expected and a['digest'] == expected[a['name']] for a in assets):
        msg = 'Unexpected or conflicting release asset.'
        raise AssertionError(msg)
    if complete and len(assets) != len(expected):
        msg = 'The release asset set is incomplete.'
        raise AssertionError(msg)
    return {a['name'] for a in assets}


def transient_upload(error: str) -> bool:
    """Recognize retryable transport errors from a release asset upload."""
    return bool(
        re.search(
            r'HTTP 5[0-9]{2}|timed? out|timeout|unexpected EOF|connection reset|broken '
            r'pipe|context deadline exceeded|TLS handshake timeout',
            error,
            re.IGNORECASE,
        )
    )


# Reject a conflicting pre-existing tag before creating or sealing anything.
tag_source()
draft = release()
if draft is None:
    # Create the draft without bulk uploads. Each missing asset is independently
    # resumable, and an existing asset is never overwritten or deleted.
    run(
        GITHUB_CLI,
        'release',
        'create',
        tag,
        '--repo',
        repo,
        '--target',
        source,
        '--draft',
        '--prerelease',
        '--latest=false',
        '--title',
        'Lanrith ' + version,
        '--generate-notes',
    )
    draft = release()
if draft is None:
    raise AssertionError
present = validate_assets(draft, complete=not draft['draft'])
if draft['draft']:
    if not (draft['prerelease'] and not draft.get('immutable')):
        raise AssertionError
    for path in files:
        if path.name in present:
            continue
        for attempt in range(1, MAX_UPLOAD_ATTEMPTS + 1):
            uploaded = subprocess.run(
                [GITHUB_CLI, 'release', 'upload', tag, str(path), '--repo', repo],
                check=False,
                capture_output=True,
                text=True,
            )
            observed = release()
            if not (
                observed is not None
                and observed['id'] == draft['id']
                and observed['draft']
                and observed['prerelease']
            ):
                raise AssertionError
            present = validate_assets(observed)
            if path.name in present:
                break  # A disconnected response can follow a successful upload.
            if not uploaded.returncode:
                msg = 'Upload reported success without the expected asset.'
                raise AssertionError(msg)
            if attempt == MAX_UPLOAD_ATTEMPTS or not transient_upload(uploaded.stderr):
                msg = (
                    f'Upload of {path.name} failed after {attempt} '
                    'attempt(s); the matching draft is preserved for retry.'
                )
                raise RuntimeError(msg)
            sys.stdout.write(
                f'Transient upload failure for {path.name}; '
                f'retry {attempt + 1}/{MAX_UPLOAD_ATTEMPTS}.\n'
            )
            time.sleep(attempt)
    draft = release()
    if draft is None:
        raise AssertionError
    if not (draft['draft'] and draft['prerelease']):
        raise AssertionError
    validate_assets(draft, complete=True)
    tag_source()
    run(GITHUB_CLI, 'release', 'edit', tag, '--repo', repo, '--draft=false')
published = release()
if not (published is not None and published['id'] == draft['id']):
    raise AssertionError
if not (published.get('immutable') is True and not published['draft']):
    raise AssertionError
validate_assets(published, complete=True)
if tag_source() != source:
    raise AssertionError
# Stable/latest is promoted only after immutable bytes and tag have passed verification.
if published['prerelease']:
    run(GITHUB_CLI, 'release', 'edit', tag, '--repo', repo, '--prerelease=false', '--latest')
promoted = release()
if not (
    promoted['id'] == published['id']
    and promoted['immutable']
    and not promoted['draft']
    and not promoted['prerelease']
):
    raise AssertionError
validate_assets(promoted, complete=True)
if tag_source() != source:
    raise AssertionError
record = {
    'schema': 1,
    'kind': 'publication-verification',
    'result': 'pass',
    'repository': repo,
    'source_commit': source,
    'tag': tag,
    'release_id': published['id'],
    'release_url': published['html_url'],
    'immutable': True,
    'verified_at': dt.datetime.now(dt.UTC).isoformat(),
    'assets': expected,
    'update_record_sha256': expected['update-record.json'][7:],
    'run_id': os.environ['GITHUB_RUN_ID'],
    'run_attempt': os.environ['GITHUB_RUN_ATTEMPT'],
}
pathlib.Path('verification').mkdir()
pathlib.Path('verification/publication-verification.json').write_text(
    json.dumps(record, sort_keys=True, indent=2) + '\n'
)
sys.stdout.write(str(published['html_url']) + '\n')
