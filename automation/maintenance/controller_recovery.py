"""Resume component control proposals after a newly published controller becomes healthy."""

from __future__ import annotations

import base64
import datetime as dt
from typing import TYPE_CHECKING

from automation.common import document, require, timestamp, version

if TYPE_CHECKING:
    from collections.abc import Callable


REPO = 'Lanrith/lanrith'
COMPONENTS = frozenset(('Lanrith/discovery-bridge', 'Lanrith/router-policy-agent'))
WORKFLOW = 'prepare-workflow-updates.yml'


def _needs_update(release: dict, repo: str, main: str, get: Callable) -> bool:
    source = get('repos/' + repo + '/contents/security/maintenance-source.json?ref=' + main)
    require(source['encoding'] == 'base64', 'Invalid controller lock response encoding.')
    locked = document(base64.b64decode(source['content'].replace('\n', ''), validate=True))
    return version(locked['version']) < version(release['tag_name'])


def _healthy_scan(release: dict, scans: list, observed: dt.datetime) -> dict | None:
    completed = [r for r in scans if r['status'] == 'completed' and r['conclusion'] != 'skipped']
    if not completed:
        return None
    latest = max(completed, key=lambda r: r['id'])
    if (
        latest['conclusion'] == 'success'
        and timestamp(latest['created_at']) >= timestamp(release['published_at'])
        and dt.timedelta(0) <= observed - timestamp(latest['updated_at']) <= dt.timedelta(hours=18)
    ):
        return latest
    return None


def decisions(
    repo: str, main: str, attempts: dict, *, get: Callable, clock: dt.datetime | None = None
) -> tuple[list, list, set]:
    """Dispatch preparation once after health recovers; preparation verifies all evidence."""
    if repo not in COMPONENTS:
        return [], [], set()
    release = get('repos/' + REPO + '/releases/latest', missing_ok=True)
    if (
        not release
        or not release.get('immutable')
        or release['draft']
        or release['prerelease']
        or not _needs_update(release, repo, main, get)
    ):
        return [], [], set()
    subject = 'maintenance:controller:' + str(release['id']) + ':' + main
    scans = get(
        'repos/' + REPO + '/actions/workflows/security-audit.yml/runs?branch=main&per_page=100'
    )['workflow_runs']
    latest = _healthy_scan(release, scans, clock or dt.datetime.now(dt.UTC))
    if latest is None:
        return [], [], {subject}
    runs = get(
        'repos/' + repo + '/actions/workflows/' + WORKFLOW + '/runs?branch=main&per_page=100'
    )['workflow_runs']
    # The scheduled preparation remains the fallback. Do not duplicate a completed
    # attempt after this release became healthy, even when that attempt found an error.
    if any(
        r['status'] != 'completed' or timestamp(r['created_at']) >= timestamp(latest['updated_at'])
        for r in runs
    ):
        return [], [], {subject}
    if attempts.get(subject):
        return [], [WORKFLOW + ': recovery is already reserved for this release.'], {subject}
    return (
        [
            {
                'kind': 'maintenance',
                'workflow': WORKFLOW,
                'head': main,
                'subject': subject,
                'previous_run': max((r['id'] for r in runs), default=None),
                'reason': 'Controller '
                + release['tag_name']
                + ' has a fresh passing retained assessment.',
                'controller_release': release['html_url'],
                'assessment_run': latest['html_url'],
            }
        ],
        [],
        {subject},
    )
