"""Prove that an older reviewed remediation is present in a later immutable release."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from automation.common import canonical, digest, document, require, sha
from automation.release import evidence

if TYPE_CHECKING:
    from collections.abc import Callable

COMPONENT_PACKAGES = {
    'discovery-bridge': ('discovery-bridge',),
    'router-policy-agent': (
        'router-policy-reader',
        'router-policy-helper',
        'router-policy-collector',
    ),
}


def issue_subject(repo: str, issue: dict) -> tuple[int, str] | None:
    """Select only bot-created remediation issues with one explicit PR and candidate."""
    if (
        'pull_request' in issue
        or issue.get('user', {}).get('login') != 'github-actions[bot]'
        or not re.fullmatch(
            r'\[security-[0-9a-f]{20}\] Apply verified security fixes', issue['title']
        )
    ):
        return None
    body = issue.get('body') or ''
    pulls = re.findall(
        r'Pull request: https://github\.com/' + re.escape(repo) + r'/pull/([1-9][0-9]*)\b', body
    )
    candidates = re.findall(r'Candidate: `([0-9a-f]{64})`', body)
    if len(pulls) != 1 or len(candidates) != 1:
        return None
    return int(pulls[0]), candidates[0]


def carried_candidate(
    repo: str, source: str, issue: dict, *, get: Callable, read: Callable
) -> tuple[dict, dict] | None:
    """Authenticate the merged PR, its candidate and ancestry before testing released inputs."""
    subject = issue_subject(repo, issue)
    if subject is None:
        return None
    number, identity = subject
    pr = get(f'repos/{repo}/pulls/{number}')
    if not (
        pr.get('merged') is True
        and pr['base']['ref'] == 'main'
        and pr['base']['repo']['full_name'] == repo
        and pr['head']['repo']['full_name'] == repo
    ):
        return None
    merge = sha(pr['merge_commit_sha'])
    if merge == source:
        return None
    comparison = get(f'repos/{repo}/compare/{merge}...{sha(source)}')
    if (
        comparison.get('status') != 'ahead'
        or comparison.get('merge_base_commit', {}).get('sha') != merge
    ):
        return None
    candidate = evidence.validate_candidate(
        document(read(repo, evidence.CANDIDATE, sha(pr['head']['sha'])))
    )
    require(
        candidate['repository'] == repo
        and candidate['candidate_id'] == identity
        and issue['title'] == '[' + candidate['remediation_id'] + '] Apply verified security fixes',
        'Older remediation issue differs from its authenticated candidate.',
    )
    return pr, candidate


def component_witness(candidate: dict, published_inputs: dict, inventory: dict) -> dict | None:
    """Require the exact qualified component identities and their installed package versions."""
    if not candidate['reasons'] or not set(candidate['changes']) <= {
        'build-inputs.json',
        'security/policy.json',
    }:
        return None
    selected = published_inputs.get('component_releases', {})
    witness = {}
    for reason in candidate['reasons']:
        name = reason['package']
        if reason['type'] != 'qualified-component-update' or name not in COMPONENT_PACKAGES:
            return None
        component = selected.get(name)
        if (
            not component
            or component.get('tag') != reason['fixed']
            or digest(canonical(component)) != reason['evidence_sha256']
        ):
            return None
        for package in COMPONENT_PACKAGES[name]:
            installed = [p for p in inventory['packages'] if p['name'] == package]
            if len(installed) != 1 or installed[0]['version'] != reason['fixed'].removeprefix('v'):
                return None
        witness[name] = component
    return {'kind': 'exact-qualified-components-in-released-inventory', 'components': witness}


def source_files(repo: str, source: str, *, get: Callable) -> set[str]:
    """Distinguish retired inputs from read failures using the complete published tree."""
    listing = get(f'repos/{repo}/git/trees/{sha(source)}?recursive=1')
    require(
        isinstance(listing, dict)
        and listing.get('truncated') is False
        and isinstance(listing.get('tree'), list)
        and listing['tree'],
        'Published source tree is unavailable or incomplete.',
    )
    return {
        entry['path']
        for entry in listing['tree']
        if entry['type'] == 'blob' and entry['mode'] in ('100644', '100755')
    }


def unchanged_witness(repo: str, source: str, candidate: dict, *, read: Callable) -> dict | None:
    """Close other old candidates only while every intended changed byte remains in source."""
    hashes = {name: digest(read(repo, name, source)) for name in candidate['changes']}
    if any(hashes[name] != change['after_sha256'] for name, change in candidate['changes'].items()):
        return None
    return {'kind': 'all-candidate-inputs-preserved', 'source_commit': source, 'files': hashes}
