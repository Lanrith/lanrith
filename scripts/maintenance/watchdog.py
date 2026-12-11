#!/usr/bin/env python3
"""Track failed maintenance and stale security assessments independently."""

import datetime as dt
import os
import re
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from automation.common import api, canonical, digest, document, pages, require, run, timestamp
from automation.review import notifications

TITLE = 'Security maintenance requires attention'
OLD_TITLE = 'Security assessment has not succeeded within 48 hours'


def expected_skip(workflow: str, row: dict) -> bool:
    """Only reviewed event predicates can skip an evaluation without an incident."""
    return (
        workflow in ('update-inputs.yml', 'security-audit.yml', 'maintenance-reconcile.yml')
        and row.get('event') == 'workflow_run'
        and row.get('conclusion') == 'skipped'
    )


def replaced_cancellation(
    workflow: str, row: dict, rows: Sequence[dict], observed: dt.datetime
) -> bool:
    """Ignore cancellation only when a newer successful or bounded active evaluation replaces it."""
    if (
        workflow not in ('cleanup-artifacts.yml', 'maintenance-reconcile.yml')
        or row.get('conclusion') != 'cancelled'
    ):
        return False
    return any(
        other['id'] > row['id']
        and other.get('head_sha') == row.get('head_sha')
        and other.get('head_sha')
        and other.get('path') == row.get('path')
        and other.get('path') == '.github/workflows/' + workflow
        and other.get('head_branch') == row.get('head_branch') == 'main'
        and (
            (other['status'] == 'completed' and other['conclusion'] == 'success')
            or (
                other['status'] in ('queued', 'in_progress', 'waiting')
                and dt.timedelta(0)
                <= observed - timestamp(other['created_at'])
                <= dt.timedelta(hours=1)
            )
        )
        for other in rows
    )


def final_observation(repo: str) -> dict | None:
    """Bind a reusable finalizer's result to its own protected-main workflow run."""
    workflow = os.environ.get('LANRITH_COMPLETED_WORKFLOW', '')
    if not workflow:
        return None
    result = os.environ.get('LANRITH_COMPLETED_RESULT', '')
    require(
        workflow
        in (
            'security-audit.yml',
            'update-inputs.yml',
            'release.yml',
            'maintenance-reconcile.yml',
            'prepare-workflow-updates.yml',
            'cleanup-artifacts.yml',
            'automation-canary.yml',
        ),
        'Unknown health-report workflow.',
    )
    require(
        result in ('success', 'failure', 'cancelled', 'skipped'), 'Invalid health-report result.'
    )
    identity = os.environ['GITHUB_RUN_ID']
    require(re.fullmatch(r'[1-9][0-9]*', identity), 'Invalid health-report run.')
    row = api(f'repos/{repo}/actions/runs/{identity}')
    require(
        row['id'] == int(identity)
        and row['head_branch'] == 'main'
        and row['path'] == '.github/workflows/' + workflow
        and row['event'] != 'pull_request'
        and row['head_repository']['full_name'] == repo,
        'Health report is not its own trusted main run.',
    )
    return {
        **row,
        'status': 'completed',
        'conclusion': result,
        'updated_at': dt.datetime.now(dt.UTC).isoformat(),
    }


def notification_state(
    findings: list[str],
    issues: list[dict],
    stable: dict | None,
    *,
    clock: dt.datetime | None = None,
) -> tuple[dict, bool]:
    """Alert on new conditions and daily reminders while retaining the unresolved incident."""
    observed = clock or dt.datetime.now(dt.UTC)
    signature = digest(
        canonical(
            {
                'release': stable['tag_name'] if stable else None,
                'conditions': sorted(f.split(' — ', 1)[0] for f in findings),
            }
        )
    )
    for issue in issues:
        match = re.search(r'<!-- watchdog-notification\n(\{[^\n]+\})\n-->', issue.get('body') or '')
        if match:
            try:
                previous = document(match[1].encode())
                age = observed - timestamp(previous['last_notified_at'])
                if previous['signature'] == signature and dt.timedelta(0) <= age < dt.timedelta(
                    hours=24
                ):
                    return previous, False
            except (ValueError, KeyError, TypeError):
                pass
    return {'signature': signature, 'last_notified_at': observed.isoformat()}, True


def report_blocked(body: str, *, changed: bool) -> None:
    """Keep the incident visible while issuing only new-condition and reminder alerts."""
    sys.stdout.write('Security maintenance remains blocked; the assigned incident is open.\n')
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with Path(os.environ['GITHUB_STEP_SUMMARY']).open('a') as summary:
            summary.write(body)
    if changed and not os.environ.get('LANRITH_COMPLETED_WORKFLOW'):
        msg = 'Security maintenance requires attention: new condition or daily reminder.'
        raise SystemExit(msg)
    sys.stdout.write('Unchanged incident recorded; duplicate failure notification suppressed.\n')


def assess(
    repo: str,
    releases: Sequence[dict],
    *,
    clock: Callable[[], dt.datetime] | None = None,
    final: dict | None = None,
) -> tuple:
    """Check the freshness and results of the repository's scheduled workflows."""
    clock = clock or (lambda: dt.datetime.now(dt.UTC))
    stable = [
        r
        for r in releases
        if not r['draft']
        and not r['prerelease']
        and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', r['tag_name'])
    ]
    findings = []
    for workflow in (
        'security-audit.yml',
        'update-inputs.yml',
        'release.yml',
        'maintenance-reconcile.yml',
        'prepare-workflow-updates.yml',
        'cleanup-artifacts.yml',
        'automation-canary.yml',
    ):
        rows = api(
            'repos/' + repo + '/actions/workflows/' + workflow + '/runs?branch=main&per_page=100'
        )['workflow_runs']
        if final and final['path'] == '.github/workflows/' + workflow:
            rows = [final, *(r for r in rows if r['id'] != final['id'])]
        # A run can finish while the API request is in flight. Compare its
        # completion with observation time, never with the start of this audit.
        observed_at = clock()
        # Healthy scans skip the proposer; failed releases skip the retained scan.
        # Neither conditional skip supplies an evaluation or refreshes its age.
        finished = [
            r
            for r in rows
            if r['status'] == 'completed'
            and not expected_skip(workflow, r)
            and not replaced_cancellation(workflow, r, rows, observed_at)
        ]
        latest = max(finished, key=lambda r: r['id']) if finished else None
        if latest and latest['conclusion'] != 'success':
            findings.append(
                workflow + ': ' + str(latest['conclusion']) + ' — ' + latest['html_url']
            )
        if (workflow == 'security-audit.yml' and stable) and (
            not latest
            or not dt.timedelta(0)
            <= observed_at - timestamp(latest['updated_at'])
            <= dt.timedelta(hours=18)
        ):
            findings.append(
                'No completed security assessment within 18 hours. Production admission '
                'expires at 24 hours.'
            )
        if workflow == 'update-inputs.yml' and (
            not latest
            or not dt.timedelta(0)
            <= observed_at - timestamp(latest['updated_at'])
            <= dt.timedelta(hours=8)
        ):
            findings.append(
                'No completed dependency evaluation within 8 hours; the six-hour proposal '
                'schedule needs attention.'
            )
        if workflow == 'automation-canary.yml' and (
            not latest
            or not dt.timedelta(0)
            <= observed_at - timestamp(latest['updated_at'])
            <= dt.timedelta(hours=30)
        ):
            findings.append('No completed security automation canary within 30 hours.')
    return findings, max(
        stable, key=lambda r: tuple(map(int, r['tag_name'][1:].split('.')))
    ) if stable else None


def verified_publication(repo: str, releases: Sequence[dict], stable: dict) -> dict | None:
    """Check that the remediation was published in the immutable release."""
    if not stable or stable.get('immutable') is not True:
        return None
    audits = [
        r
        for r in releases
        if r['tag_name'].startswith('audit-publication-')
        and not r['draft']
        and r.get('immutable') is True
    ]
    for audit in sorted(audits, key=lambda r: r['id'], reverse=True)[:20]:
        with tempfile.TemporaryDirectory(prefix='lanrith-watchdog.') as temporary:
            root = Path(temporary)
            run(
                'gh',
                'release',
                'download',
                audit['tag_name'],
                '--repo',
                repo,
                '--dir',
                temporary,
                '--pattern',
                'publication-verification.json',
                '--pattern',
                'evidence.intoto.jsonl',
                capture_output=True,
            )
            raw = (root / 'publication-verification.json').read_bytes()
            value = document(raw)
            if value.get('repository') != repo or value.get('release_id') != stable['id']:
                continue
            require(
                value['result'] == 'pass'
                and value['immutable'] is True
                and value['tag'] == stable['tag_name']
                and value['assets'] == {a['name']: a['digest'] for a in stable['assets']}
                and any(
                    a['name'] == 'publication-verification.json'
                    and a['digest'] == 'sha256:' + digest(raw)
                    for a in audit['assets']
                ),
                'Publication evidence differs from stable release assets.',
            )
            run(
                'gh',
                'attestation',
                'verify',
                str(root / 'publication-verification.json'),
                '--bundle',
                str(root / 'evidence.intoto.jsonl'),
                '--repo',
                repo,
                '--signer-workflow',
                'Lanrith/lanrith/.github/workflows/archive-evidence.yml',
                '--source-digest',
                value['source_commit'],
                '--source-ref',
                'refs/heads/main',
                '--deny-self-hosted-runners',
                capture_output=True,
            )
            return audit
    return None


def main() -> None:
    """Check maintenance run outcomes and the freshness of their security assessments."""
    repo = os.environ['GITHUB_REPOSITORY']
    releases = pages('repos/' + repo + '/releases?per_page=100')
    findings, stable = assess(repo, releases, final=final_observation(repo))
    issues = [
        i
        for i in pages(
            'repos/' + repo + '/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100'
        )
        if i['title'] in (TITLE, OLD_TITLE) and 'pull_request' not in i
    ]
    if findings:
        notice, changed = notification_state(findings, issues, stable)
        body = (
            'State: **blocked; no claim of completed remediation**.\n\n'
            + '\n'.join('- ' + f for f in findings)
            + '\n\nInspect the failed runs and their attested audit records. '
            'A blocked scan or resolver may prevent a security-update PR from being created; '
            'a PR is created only when a verified update candidate is available. '
            'This issue closes only after a healthy assessment and verified immutable '
            'publication.\n'
            + '\n<!-- watchdog-notification\n'
            + canonical(notice).decode().replace('\n', '').strip()
            + '\n-->\n'
        )
        payload = {'title': TITLE, 'body': body}
        if issues:
            for issue in issues:
                api(
                    'repos/' + repo + '/issues/' + str(issue['number']),
                    method='PATCH',
                    payload=payload,
                )
        else:
            api('repos/' + repo + '/issues', method='POST', payload=payload)

        for issue in pages(
            'repos/' + repo + '/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100'
        ):
            if issue['title'] == TITLE and 'pull_request' not in issue:
                notifications.assign_attention(repo, issue['number'])
                if changed and issues:
                    api(
                        'repos/' + repo + '/issues/' + str(issue['number']) + '/comments',
                        method='POST',
                        payload={
                            'body': 'Maintenance status changed or remains unresolved '
                            'after 24 hours.\n\n' + '\n'.join('- ' + item for item in findings)
                        },
                    )
        report_blocked(body, changed=changed)
        return
    if issues:
        audit = verified_publication(repo, releases, stable)
        if audit:
            for issue in issues:
                api(
                    'repos/' + repo + '/issues/' + str(issue['number']),
                    method='PATCH',
                    payload={
                        'state': 'closed',
                        'state_reason': 'completed',
                        'body': (issue.get('body') or '')
                        + '\n\nResolved after a healthy assessment and verified immutable release: '
                        + stable['html_url']
                        + '\n\nPublication evidence: '
                        + audit['html_url']
                        + '\n',
                    },
                )
    sys.stdout.write('Maintenance workflows and security assessment freshness passed.\n')


if __name__ == '__main__':
    main()
