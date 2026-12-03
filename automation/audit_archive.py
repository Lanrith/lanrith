"""Publish recoverable immutable audit archives and authenticate cleanup receipts."""
import base64
from pathlib import Path
import re
import subprocess
import tempfile
import time

from .common import (MaintenanceError, api, digest, document, repository, require, run, sha,
                     transient_api_error)

TOPICS = frozenset(('proposal', 'decision', 'cleanup', 'cleanup-result', 'publication',
                    'capacity-plan', 'capacity-result'))
FILES = frozenset(('update-record.json', 'proposed-inputs.tar.gz', 'input-evidence.tar.gz',
                  'cleanup-record.json', 'publication-verification.json', 'capacity-record.json'))
MANIFEST = 'archive-record.json'
BUNDLE = 'evidence.intoto.jsonl'


def identity(record):
    require(record.get('schema') == 1 and record.get('kind') == 'maintenance-archive', 'Invalid archive manifest.')
    repository(record['repository'])
    sha(record['source_commit'])
    require(record['topic'] in TOPICS and all(type(record[k]) is int and record[k] > 0
            for k in ('run_id', 'run_attempt', 'source_artifact_id')), 'Invalid archive provenance.')
    files = record['files']
    require(isinstance(files, dict) and files and set(files) <= FILES and
            all(re.fullmatch(r'sha256:[0-9a-f]{64}', value) for value in files.values()),
            'Invalid archive file inventory.')
    return 'audit-'+record['topic']+'-'+str(record['run_id'])+'-'+str(record['run_attempt'])


def asset_map(release):
    assets = release['assets']
    require(len(assets) <= 20 and len({a['name'] for a in assets}) == len(assets),
            'Archive asset enumeration is ambiguous or oversized.')
    return {a['name']: a['digest'] for a in assets}


def local_inventory(directory):
    paths = list(directory.iterdir())
    require(0 < len(paths) <= 20 and all(p.is_file() and not p.is_symlink() and
            p.name in FILES | {MANIFEST, BUNDLE} and 0 < p.stat().st_size <= 32*1024**2 for p in paths),
            'Invalid archive envelope.')
    record = document((directory/MANIFEST).read_bytes())
    identity(record)
    expected = {p.name: 'sha256:'+digest(p.read_bytes()) for p in paths}
    require(set(expected) == set(record['files']) | {MANIFEST, BUNDLE} and
            all(expected[name] == value for name, value in record['files'].items()),
            'Archive contents differ from the sealed manifest.')
    return record, expected


def find_release(repo, tag):
    """Resolve drafts too: the REST tag endpoint only returns published releases."""
    owner, name = repository(repo).split('/')
    response = api('graphql', method='POST', payload={
        'query': 'query($owner:String!,$name:String!,$tag:String!) {'
                 'repository(owner:$owner,name:$name) {release(tagName:$tag) {databaseId tagName}}}',
        'variables': {'owner': owner, 'name': name, 'tag': tag}})
    require(not response.get('errors') and response.get('data', {}).get('repository') is not None,
            'Archive lookup did not return an authorized repository.')
    found = response['data']['repository']['release']
    if found is None:
        return None
    require(found['tagName'] == tag and type(found['databaseId']) is int and found['databaseId'] > 0,
            'Archive lookup returned a different release identity.')
    release = api('repos/'+repo+'/releases/'+str(found['databaseId']))
    require(release['id'] == found['databaseId'] and release['tag_name'] == tag,
            'Archive identity changed during lookup.')
    return release


def publish(directory, repo, run_id, attempt, source):
    record, expected = local_inventory(directory)
    tag = identity(record)
    require(record['repository'] == repo and record['run_id'] == run_id and
            record['run_attempt'] <= attempt and record['source_commit'] == source,
            'Archive evidence belongs to another workflow invocation.')
    endpoint = 'repos/'+repository(repo)+'/releases/tags/'+tag
    for retry in range(3):
        try:
            release = find_release(repo, tag)
            if release is None:
                # The archive tag is a storage anchor on protected main. The
                # attested manifest retains the exact original source identity.
                # A stale source SHA can require workflows:write after main moves.
                release = api('repos/'+repo+'/releases', method='POST', payload={
                    'tag_name': tag, 'target_commitish': 'main', 'draft': True,
                    'prerelease': True, 'make_latest': 'false',
                    'name': 'Maintenance '+record['topic']+' evidence',
                    'body': ('Attested evidence for Actions run '+str(run_id)+', attempt '+str(record['run_attempt'])+
                             '. Original source: '+source+'. The archive tag anchors protected main; '
                             'the signed archive manifest and provenance bind the evidence source.')})
            require(release['tag_name'] == tag and release['prerelease'] is True,
                    'Existing archive has a different identity.')
            actual = asset_map(release)
            require(all(name in expected and value == expected[name] for name, value in actual.items()),
                    'Existing archive contains conflicting evidence; nothing may be overwritten.')
            if not release['draft']:
                require(release.get('immutable') is True and actual == expected,
                        'Published archive is mutable or incomplete.')
                return tag
            for name in sorted(set(expected)-set(actual)):
                run('gh', 'release', 'upload', tag, '--repo', repo, str(directory/name), capture_output=True)
            # Re-read after uploads, including recovery from a lost response.
            release = api('repos/'+repo+'/releases/'+str(release['id']))
            if not release['draft']:
                require(release.get('immutable') is True and asset_map(release) == expected,
                        'Concurrent archive publication differs from the complete envelope.')
                return tag
            require(release['draft'] and asset_map(release) == expected, 'Draft archive differs from the complete envelope.')
            api('repos/'+repo+'/releases/'+str(release['id']), method='PATCH', payload={
                'draft': False, 'prerelease': True, 'make_latest': 'false'})
            release = api(endpoint)
            require(release.get('immutable') is True and not release['draft'] and asset_map(release) == expected,
                    'Published archive failed immutable inventory verification.')
            return tag
        except (MaintenanceError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            transient = isinstance(error, subprocess.TimeoutExpired) or transient_api_error(
                error.stderr if isinstance(error, subprocess.CalledProcessError) else str(error))
            if retry == 2 or not transient:
                raise
            # Mutations are never blindly retried. Each pass first reads the
            # authoritative draft/published state and verifies every existing byte.
            time.sleep((1, 3)[retry])
    raise MaintenanceError('Archive publication did not complete.')


def protected_topic(name):
    match = re.fullmatch(r'attested-maintenance-([a-z-]+)-([1-9][0-9]*)', name)
    if match and match[1] in TOPICS:
        return match[1], int(match[2])
    for pattern, topic in ((r'security-(?:decision|admission-decision|approved-decision)', 'decision'),
                           (r'security-proposal(?:-audit|-result)?', 'proposal'),
                           (r'(?:publication-verification|attested-publication)', 'publication'),
                           (r'runner-capacity-plan', 'capacity-plan'),
                           (r'runner-capacity-result', 'capacity-result')):
        if re.fullmatch(pattern+r'(?:-[0-9]+)?', name):
            return topic, None
    return None


def verified(repo, run_id, producer, topic, attempt=None, *, get=api, artifact_id=None):
    """A signed complete manifest must exist before any audit handoff is deleted."""
    latest = producer.get('run_attempt', 1)
    require(type(latest) is int and 0 < latest <= 100, 'Invalid producer attempt count.')
    attempts = [attempt] if attempt else range(latest, 0, -1)
    for number in attempts:
        tag = 'audit-'+topic+'-'+str(run_id)+'-'+str(number)
        release = get('repos/'+repo+'/releases/tags/'+tag, missing_ok=True)
        if not release or release.get('immutable') is not True or release['draft'] or not release['prerelease']:
            continue
        assets = asset_map(release)
        if MANIFEST not in assets or BUNDLE not in assets:
            # Historical releases lack a signed complete-inventory receipt.
            # Their small temporary records may expire, but cleanup cannot claim
            # a verified archive and actively delete them on weaker evidence.
            continue
        with tempfile.TemporaryDirectory(prefix='lanrith-archive-check.') as temporary:
            root = Path(temporary)
            run('gh', 'release', 'download', tag, '--repo', repo, '--dir', temporary,
                '--pattern', MANIFEST, '--pattern', BUNDLE, capture_output=True)
            for name in (MANIFEST, BUNDLE):
                require((root/name).stat().st_size <= 4*1024*1024 and
                        assets[name] == 'sha256:'+digest((root/name).read_bytes()), 'Archive receipt digest differs.')
            record = document((root/MANIFEST).read_bytes())
            require(identity(record) == tag and record['repository'] == repo and
                    record['run_id'] == run_id and record['run_attempt'] == number and
                    record['source_commit'] == sha(producer['head_sha']) and
                    assets == record['files'] | {name: assets[name] for name in (MANIFEST, BUNDLE)},
                    'Archive receipt does not cover this producer and complete immutable inventory.')
            bundle = document((root/BUNDLE).read_bytes())
            statement = document(base64.b64decode(bundle['dsseEnvelope']['payload'], validate=True))
            invocation = 'https://github.com/'+repo+'/actions/runs/'+str(run_id)+'/attempts/'+str(number)
            require(statement['predicate']['runDetails']['metadata']['invocationId'] == invocation,
                    'Archive attestation belongs to another invocation.')
            run('gh', 'attestation', 'verify', str(root/MANIFEST), '--bundle', str(root/BUNDLE), '--repo', repo,
                '--signer-workflow', 'Lanrith/lanrith/.github/workflows/archive-evidence.yml',
                '--source-digest', record['source_commit'], '--source-ref', 'refs/heads/main',
                '--deny-self-hosted-runners', capture_output=True)
            if artifact_id is not None and record['source_artifact_id'] != artifact_id:
                # Earlier inspection and final admission can have the same topic
                # but different bytes. A final receipt does not cover both.
                continue
            return tag
    return None
