"""Recover original signed archive bytes with current protected workflow code."""
import base64
import datetime
from pathlib import Path
import re
import tempfile

from . import audit_archive
from .archive_recovery import PUBLISHERS, supported_event
from .common import api, canonical, document, now, pages, repository, require, run, timestamp


def restore(repo, release):
    """A draft is untrusted storage until its complete envelope is authenticated."""
    repository(repo)
    match = re.fullmatch(r'audit-([a-z-]+)-([1-9][0-9]*)-([1-9][0-9]*)', release['tag_name'])
    require(match is not None and release['draft'] and release['prerelease'], 'Not a recoverable audit draft.')
    topic, run_id, attempt = match[1], int(match[2]), int(match[3])
    producer = api('repos/'+repo+'/actions/runs/'+str(run_id))
    require(producer['id'] == run_id and producer['head_branch'] == 'main' and
            producer.get('head_repository', {}).get('full_name') == repo and
            supported_event(producer) and producer['status'] == 'completed' and
            0 < attempt <= producer['run_attempt'] <= 100 and
            topic in PUBLISHERS.get(producer['path'], {}).values(),
            'Audit draft does not identify a completed trusted producer.')
    assets = audit_archive.asset_map(release)
    require({audit_archive.MANIFEST, audit_archive.BUNDLE} <= set(assets) <=
            audit_archive.FILES | {audit_archive.MANIFEST, audit_archive.BUNDLE} and
            all(type(a['size']) is int and 0 < a['size'] <= 32*1024**2 for a in release['assets']) and
            sum(a['size'] for a in release['assets']) <= 96*1024**2,
            'Audit draft has an incomplete or oversized envelope.')
    with tempfile.TemporaryDirectory(prefix='lanrith-draft-recovery.') as temporary:
        root = Path(temporary)
        run('gh', 'release', 'download', release['tag_name'], '--repo', repo, '--dir', temporary,
            *(arg for name in sorted(assets) for arg in ('--pattern', name)), capture_output=True)
        record, actual = audit_archive.local_inventory(root)
        require(actual == assets and audit_archive.identity(record) == release['tag_name'] and
                record['repository'] == repo and record['run_id'] == run_id and record['run_attempt'] == attempt and
                record['source_commit'] == producer['head_sha'],
                'Audit draft bytes differ from their original producer and inventory.')
        bundle = document((root/audit_archive.BUNDLE).read_bytes())
        statement = document(base64.b64decode(bundle['dsseEnvelope']['payload'], validate=True))
        invocation = 'https://github.com/'+repo+'/actions/runs/'+str(run_id)+'/attempts/'+str(attempt)
        require(statement['predicate']['runDetails']['metadata']['invocationId'] == invocation,
                'Audit draft attestation identifies another invocation.')
        run('gh', 'attestation', 'verify', str(root/audit_archive.MANIFEST),
            '--bundle', str(root/audit_archive.BUNDLE), '--repo', repo,
            '--signer-workflow', 'Lanrith/lanrith/.github/workflows/archive-evidence.yml',
            '--source-digest', record['source_commit'], '--source-ref', 'refs/heads/main',
            '--deny-self-hosted-runners', capture_output=True)
        # Preserve the original identity and signed bytes. Recovery cannot invent
        # a decision, new provenance, approval, or successful producer conclusion.
        return audit_archive.publish(root, repo, run_id, attempt, record['source_commit'])


def recover(repo, output, *, limit=20):
    repository(repo)
    require(type(limit) is int and 0 < limit <= 20, 'Draft recovery exceeds its bounded batch size.')
    releases = pages('repos/'+repo+'/releases?per_page=100')
    clock = datetime.datetime.now(datetime.timezone.utc)
    drafts = sorted((r for r in releases if r['draft'] and r['tag_name'].startswith('audit-') and
                     {audit_archive.MANIFEST, audit_archive.BUNDLE} <= set(audit_archive.asset_map(r)) and
                     clock-timestamp(r['created_at']) >= datetime.timedelta(minutes=15)), key=lambda r: r['id'])
    result = {'schema': 1, 'repository': repo, 'created_at': now(), 'recovered': [], 'blocked': [],
              'remaining': max(0, len(drafts)-limit)}
    output.write_bytes(canonical(result))
    for release in drafts[:limit]:
        try:
            result['recovered'].append(restore(repo, release))
        except Exception as error:
            result['blocked'].append({'tag': release['tag_name'], 'reason': str(error)[-2000:]})
        output.write_bytes(canonical(result))
    require(not result['blocked'], 'Audit draft recovery requires attention; see the retained recovery report.')
    return result
