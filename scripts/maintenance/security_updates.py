#!/usr/bin/env python3
"""Trusted maintenance entry point; PR inputs are data, never executable review code."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(TOOLS := Path(__file__).resolve().parents[2]))

from automation.common import MaintenanceError, document, metadata_bundle, now, repository
from automation.maintenance import cleanup, reconcile
from automation.release import evidence, releases
from automation.review import controller as review
from automation.review import notifications, proposal


def _propose(args: argparse.Namespace) -> None:
    repo = args.repository
    blocked = []
    try:
        record = proposal.propose(args.owner.resolve(), TOOLS, repo, args.source, blocked=blocked)
        evidence.write(
            args.output,
            {
                'schema': 1,
                'kind': 'proposal-result',
                'created_at': now(),
                'state': 'proposed-with-blockers'
                if blocked and record
                else 'waiting-for-upstream'
                if blocked
                else 'proposed'
                if record
                else 'current',
                'candidate': record,
                'blocked_scans': blocked,
                'error': '; '.join(item['scanner'] + ': ' + item['error'] for item in blocked),
                'run_url': 'https://github.com/'
                + repo
                + '/actions/runs/'
                + os.environ.get('GITHUB_RUN_ID', 'local'),
            },
        )
        if os.environ.get('GITHUB_OUTPUT'):
            with Path(os.environ['GITHUB_OUTPUT']).open('a') as stream:
                stream.write('changed=' + ('true' if record else 'false') + '\n')
                stream.write('waiting=' + str(bool(blocked)).lower() + '\n')
    except (
        MaintenanceError,
        ValueError,
        KeyError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        evidence.write(
            args.output,
            {
                'schema': 1,
                'kind': 'proposal-result',
                'created_at': now(),
                'state': 'blocked',
                'error': str(error)[-2000:],
                'blocked_scans': blocked,
                'run_url': 'https://github.com/'
                + repo
                + '/actions/runs/'
                + os.environ.get('GITHUB_RUN_ID', 'local'),
            },
        )
        raise


def _review_candidate(args: argparse.Namespace) -> None:
    repo = args.repository
    number = args.pr
    if args.command == 'review-event' and not number:
        number = review.event_target(
            repo, document(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
        )
    if not number:
        evidence.write(args.output, {'schema': 1, 'kind': 'no-review-target', 'created_at': now()})
        return
    record, policy = review.inspect(repo, number, args.source, args.output)
    if os.environ.get('GITHUB_OUTPUT'):
        with Path(os.environ['GITHUB_OUTPUT']).open('a') as stream:
            stream.write(
                'pr='
                + str(number)
                + '\neligible='
                + str(record['eligible']).lower()
                + '\nmode='
                + policy['mode']
                + '\n'
            )


def _approve(args: argparse.Namespace) -> None:
    repo = args.repository
    try:
        review.approve(
            repo,
            args.pr,
            args.output,
            args.source,
            os.environ.get('LANRITH_SECURITY_APPROVALS_ENABLED', 'false'),
        )
    except (
        MaintenanceError,
        ValueError,
        KeyError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        recheck = args.output.with_name('approval-recheck.json')
        submitted = evidence.read(args.output) if args.output.exists() else {}
        record = (
            submitted
            if submitted.get('approval')
            else evidence.read(recheck if recheck.exists() else args.output)
        )
        record['eligible'] = False
        record['findings'].append('Approval blocked: ' + str(error)[-2000:])
        if record.get('head_sha'):
            try:
                record['human_review_request'] = notifications.request_review(
                    repo,
                    args.pr,
                    record['head_sha'],
                    'Automatic approval needs human attention: ' + str(error)[-1000:],
                )
            except (
                MaintenanceError,
                ValueError,
                KeyError,
                OSError,
                subprocess.SubprocessError,
            ) as failure:
                record['human_review_request'] = {
                    'state': 'failed',
                    'error': str(failure)[-1000:],
                }
        evidence.write(args.output, record)
        raise


def _admission(args: argparse.Namespace) -> None:
    repo = args.repository
    review.admission(
        review.PullRequest(repo=repo, number=args.pr),
        decision_path=args.output,
        reviewer_source=args.source,
        app_id=int(os.environ['LANRITH_REVIEW_APP_ID']),
        notify=True,
    )


def _request_review(args: argparse.Namespace) -> None:
    repo = args.repository
    pr = notifications.api('repos/' + repo + '/pulls/' + str(args.pr))
    evidence.write(
        args.output,
        notifications.request_review(
            repo,
            args.pr,
            pr['head']['sha'],
            'The verified update candidate requires independent human review.',
        ),
    )
    sys.stdout.write('Human review request: ' + evidence.read(args.output)['state'] + '\n')


def _notify_human_event(args: argparse.Namespace) -> None:
    repo = args.repository
    event = document(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
    evidence.write(
        args.output,
        notifications.event_requests(
            repo,
            event,
            args.source,
            os.environ.get('LANRITH_SECURITY_APPROVALS_ENABLED', 'false'),
            args.pr,
        ),
    )
    for request in evidence.read(args.output)['requests']:
        sys.stdout.write(f'PR {request["pull_request"]}: {request["state"]}\n')


def _finalize(args: argparse.Namespace) -> None:
    repo = args.repository
    review.finalize(
        review.PullRequest(repo=repo, number=args.pr),
        decision_path=args.output,
        reviewer_source=args.source,
        enabled=os.environ.get('LANRITH_SECURITY_APPROVALS_ENABLED', 'false'),
        audit_tag=args.audit_tag,
    )


def _collect_release(args: argparse.Namespace) -> None:
    repo = args.repository
    releases.collect(repo, args.source, args.output, args.version)


def _proposal_state(args: argparse.Namespace) -> None:
    repo = args.repository
    changed = releases.proposal_state(repo, args.candidate, args.body)
    evidence.write(args.output, {'publish': changed})
    if os.environ.get('GITHUB_OUTPUT'):
        with Path(os.environ['GITHUB_OUTPUT']).open('a') as stream:
            record = evidence.read(args.candidate)
            stream.write(
                'publish='
                + str(changed).lower()
                + '\nrequires-human='
                + str(record['requires_human']).lower()
                + '\n'
            )


def _blocked_issue(args: argparse.Namespace) -> None:
    repo = args.repository
    releases.blocked_issue(repo, args.output)


def _resolver_recovered(args: argparse.Namespace) -> None:
    repo = args.repository
    releases.resolver_recovered(repo, args.output)


def _reconcile(args: argparse.Namespace) -> None:
    repo = args.repository
    reconcile.reconcile(repo, args.output, apply=args.apply)


def _clean_artifacts(args: argparse.Namespace) -> None:
    repo = args.repository
    record = cleanup.plan(repo)
    evidence.write(args.output, record)
    sys.stdout.write(f'{len(record["artifacts"])} completed artifacts; {record["bytes"]} bytes.\n')
    caches = record.get('build_caches', {}).get('caches', [])
    cache_bytes = sum(cache['size_in_bytes'] for cache in caches)
    sys.stdout.write(f'{len(caches)} obsolete build caches; {cache_bytes} bytes.\n')
    deferred = record.get('build_caches', {}).get('inventory_deferred')
    if deferred:
        sys.stdout.write('Cache pruning deferred; all caches retained: ' + deferred + '\n')
    if os.environ.get('GITHUB_OUTPUT'):
        with Path(os.environ['GITHUB_OUTPUT']).open('a') as stream:
            stream.write('has-artifacts=' + str(bool(record['artifacts'] or caches)).lower() + '\n')
    if args.apply:
        cleanup.execute(record)


def _stage(args: argparse.Namespace) -> None:
    releases.stage(args.owner, args.output)


def _apply_proposal(args: argparse.Namespace) -> None:
    releases.apply_proposal(args.owner, args.candidate)
    evidence.write(args.output, {'state': 'applied'})


def _bundle(args: argparse.Namespace) -> None:
    releases.bundle(args.candidate, args.output, args.owner if args.owner != Path() else None)


def _track(args: argparse.Namespace) -> None:
    repo = args.repository
    releases.track(repo, args.candidate, args.pr)


def _complete_release(args: argparse.Namespace) -> None:
    repo = args.repository
    evidence.write(
        args.output,
        releases.complete(repo, args.source, args.candidate, args.audit_tag, plan_only=True),
    )


def _apply_completion(args: argparse.Namespace) -> None:
    evidence.write(
        args.output,
        releases.apply_completion(args.repository, args.source, args.candidate, args.audit_tag),
    )


COMMANDS = {
    'propose': _propose,
    'review': _review_candidate,
    'approve': _approve,
    'collect-release': _collect_release,
    'proposal-state': _proposal_state,
    'blocked-issue': _blocked_issue,
    'resolver-recovered': _resolver_recovered,
    'reconcile': _reconcile,
    'cleanup': _clean_artifacts,
    'stage': _stage,
    'apply-proposal': _apply_proposal,
    'bundle': _bundle,
    'review-event': _review_candidate,
    'track': _track,
    'admission': _admission,
    'complete-release': _complete_release,
    'apply-completion': _apply_completion,
    'finalize': _finalize,
    'request-review': _request_review,
    'notify-human-event': _notify_human_event,
}


def main() -> None:
    """Dispatch the selected maintenance operation for a dependency security update."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        'command',
        choices=tuple(COMMANDS),
    )
    parser.add_argument('--owner', type=Path, default=Path())
    parser.add_argument('--repository', default=os.environ.get('GITHUB_REPOSITORY'))
    parser.add_argument(
        '--source', default=os.environ.get('LANRITH_TOOLS_SHA', os.environ.get('GITHUB_SHA'))
    )
    parser.add_argument('--pr', type=int)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--body', type=Path)
    parser.add_argument('--version')
    parser.add_argument('--audit-tag')
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    args.repository = repository(args.repository)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    COMMANDS[args.command](args)


if __name__ == '__main__':
    try:
        main()
    finally:
        if os.environ.get('LANRITH_EVIDENCE_DIR'):
            # CLI output paths are controlled by the trusted workflow, never PR data.
            parser = argparse.ArgumentParser(add_help=False)
            parser.add_argument('--output', type=Path)
            options, _ = parser.parse_known_args()
            if options.output:
                metadata_bundle(options.output.parent)
