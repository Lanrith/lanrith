"""Content-bound maintenance records, shared by proposal, review and release."""

from __future__ import annotations

from typing import TYPE_CHECKING, NamedTuple

from automation.common import canonical, digest, document, now, require, safe_path, sha, timestamp

if TYPE_CHECKING:
    from pathlib import Path


SHA256_HEX_LENGTH = 64


CANDIDATE = 'security/update-candidate.json'
MAX_CHANGES = 30
MAX_REASONS = 2048
MAX_CANDIDATE_BYTES = 2 * 1024 * 1024


class ProposalSource(NamedTuple):
    """Repository, base commit and policy used to evaluate a proposal."""

    repo: str
    base: str
    policy: bytes


class ChangedInputs(NamedTuple):
    """Original and proposed bytes of the dependency files under review."""

    before: dict[str, bytes]
    after: dict[str, bytes]


def candidate(
    source: ProposalSource,
    inputs: ChangedInputs,
    reasons: list,
    producer: str,
    *,
    requires_human: bool = False,
) -> dict:
    """Build and validate the evidence record for a proposed security update."""
    require(
        isinstance(reasons, list) and 0 < len(reasons) <= MAX_REASONS,
        'Candidate advisory count exceeds the bounded reason budget or is empty.',
    )
    changes = {}
    for path in sorted(set(inputs.before) | set(inputs.after)):
        safe_path(path)
        require(
            path != CANDIDATE and path in inputs.before and path in inputs.after,
            'Automatic updates cannot add, remove or rename source files.',
        )
        if inputs.before[path] != inputs.after[path]:
            changes[path] = {
                'before_sha256': digest(inputs.before[path]),
                'after_sha256': digest(inputs.after[path]),
            }
    require(changes, 'There are no changed security inputs to propose.')
    subject = {
        'repository': source.repo,
        'base_sha': sha(source.base),
        'changes': changes,
        'reasons': reasons,
        'policy_sha256': digest(source.policy),
        'producer_sha': sha(producer),
        'requires_human': requires_human,
    }
    return validate_candidate(
        {
            'schema': 1,
            'kind': 'security-update-candidate',
            'created_at': now(),
            'candidate_id': digest(canonical(subject)),
            'remediation_id': 'security-'
            + digest(canonical(sorted({r['id'] for r in reasons})))[:20],
            **subject,
        }
    )


def validate_candidate(record: dict) -> dict:
    """Check the identities, paths and reasons bound into a candidate record."""
    require(
        isinstance(record, dict)
        and set(record)
        == {
            'schema',
            'kind',
            'created_at',
            'candidate_id',
            'remediation_id',
            'repository',
            'base_sha',
            'changes',
            'reasons',
            'policy_sha256',
            'producer_sha',
            'requires_human',
        },
        'Candidate record schema differs.',
    )
    require(
        record['schema'] == 1 and record['kind'] == 'security-update-candidate',
        'Unknown candidate record.',
    )
    require(
        len(canonical(record)) <= MAX_CANDIDATE_BYTES,
        'Candidate record exceeds its bounded byte budget.',
    )
    sha(record['base_sha'])
    sha(record['producer_sha'])
    timestamp(record['created_at'])
    require(
        type(record['requires_human']) is bool, 'Candidate review requirement must be explicit.'
    )
    require(
        isinstance(record['changes'], dict)
        and 0 < len(record['changes']) <= MAX_CHANGES
        and isinstance(record['reasons'], list)
        and 0 < len(record['reasons']) <= MAX_REASONS,
        'Candidate change or reason coverage is invalid.',
    )
    for path, change in record['changes'].items():
        safe_path(path)
        require(
            set(change) == {'before_sha256', 'after_sha256'}
            and all(
                isinstance(x, str)
                and len(x) == SHA256_HEX_LENGTH
                and set(x) <= set('0123456789abcdef')
                for x in change.values()
            ),
            'Candidate file digest is malformed.',
        )
    for reason in record['reasons']:
        require(
            isinstance(reason, dict)
            and set(reason)
            == {
                'id',
                'type',
                'package',
                'ecosystem',
                'installed',
                'fixed',
                'source',
                'evidence_sha256',
            },
            'Candidate reason schema differs.',
        )
        require(
            all(isinstance(value, str) and value for value in reason.values()),
            'Incomplete candidate reason.',
        )
    subject = {
        k: record[k]
        for k in (
            'repository',
            'base_sha',
            'changes',
            'reasons',
            'policy_sha256',
            'producer_sha',
            'requires_human',
        )
    }
    require(
        record['candidate_id'] == digest(canonical(subject))
        and record['remediation_id']
        == 'security-' + digest(canonical(sorted({r['id'] for r in record['reasons']})))[:20],
        'Candidate identity does not cover its recorded inputs.',
    )
    return record


class ReviewAssessment(NamedTuple):
    """Checks, findings and outcome issued by the identified reviewer revision."""

    checks: list[dict]
    eligible: bool
    findings: list[str]
    reviewer_source: str


def decision(
    record: dict, *, assessment: ReviewAssessment, head: str, base: str, policy: bytes
) -> dict:
    """Build the review decision associated with a candidate."""
    return {
        'schema': 1,
        'kind': 'security-update-decision',
        'created_at': now(),
        'candidate_id': record.get('candidate_id'),
        'remediation_id': record.get('remediation_id'),
        'repository': record.get('repository'),
        'candidate': record,
        'head_sha': sha(head),
        'base_sha': sha(base),
        'policy_sha256': digest(policy),
        'reviewer_source_sha': sha(assessment.reviewer_source),
        'validation': assessment.checks,
        'eligible': assessment.eligible,
        'findings': assessment.findings,
        'approval': None,
    }


def write(path: Path, value: object) -> None:
    """Write a maintenance evidence record using its canonical JSON encoding."""
    require(not path.is_symlink(), 'Evidence destination cannot be a symlink.')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical(value))


def read(path: Path) -> dict:
    """Decode a maintenance evidence record from disk."""
    require(path.is_file() and not path.is_symlink(), 'Evidence must be a regular file.')
    return document(path.read_bytes())
