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
from automation.common import api, digest, document, pages, require, run, timestamp
from automation.review import notifications

TITLE = 'Security maintenance requires attention'
OLD_TITLE = 'Security assessment has not succeeded within 48 hours'


def assess(
    repo: str, releases: Sequence[dict], *, clock: Callable[[], dt.datetime] | None = None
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
    ):
        rows = api(
            'repos/' + repo + '/actions/workflows/' + workflow + '/runs?branch=main&per_page=100'
        )['workflow_runs']
        # A run can finish while the API request is in flight. Compare its
        # completion with observation time, never with the start of this audit.
        observed_at = clock()
        # Healthy scans skip the proposer; failed releases skip the retained scan.
        # Neither conditional skip supplies an evaluation or refreshes its age.
        finished = [
            r
            for r in rows
            if r['status'] == 'completed'
            and not (
                workflow in ('update-inputs.yml', 'security-audit.yml')
                and r.get('event') == 'workflow_run'
                and r['conclusion'] == 'skipped'
            )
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
    findings, stable = assess(repo, releases)
    issues = [
        i
        for i in pages(
            'repos/' + repo + '/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100'
        )
        if i['title'] in (TITLE, OLD_TITLE) and 'pull_request' not in i
    ]
    if findings:
        body = (
            'State: **blocked; no claim of completed remediation**.\n\n'
            + '\n'.join('- ' + f for f in findings)
            + '\n\nInspect the failed runs and their attested audit records. '
            'A blocked scan or resolver may prevent a security-update PR from being created; '
            'a PR is created only when a verified update candidate is available. '
            'This issue closes only after a healthy assessment and verified immutable '
            'publication.\n'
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
        msg = 'Security maintenance requires attention.'
        raise SystemExit(msg)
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
