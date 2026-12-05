"""Publish a verified owner release atomically and preserve published deployment sequences."""

import hashlib
import json
import os
import tempfile
from pathlib import Path

from automation.common import run
from lanrith.build.executables import build_tool
from lanrith.build.media.downloads import verified_index
from lanrith.build.release import evidence, trust
from lanrith.compiler import render as config
from lanrith.contracts.release import release


def gh(*args: str | Path) -> str:
    """Run the GitHub CLI using the publishing job's repository-scoped token."""
    return run(build_tool('gh'), *args, capture_output=True, text=True, timeout=1800).stdout


def verify_artifacts(owner: Path, directory: Path, identity: evidence.WorkflowIdentity) -> dict:
    """Verify the download index and evidence against the caller's public certificates."""
    result = verified_index(directory, owner / 'trust/boot.crt')
    evidence.verify(
        directory / 'provenance.dsse.json',
        directory,
        owner / 'trust/evidence.crt',
        workflow=identity,
    )
    return result


def verify_tag(repo: str, tag: str, commit: str) -> None:
    """Reject a tag that already points to another owner commit."""
    matches = json.loads(gh('api', f'repos/{repo}/git/matching-refs/tags/{tag}'))
    if any(item['ref'] == 'refs/tags/' + tag for item in matches):
        release.require(
            json.loads(gh('api', f'repos/{repo}/commits/{tag}'))['sha'] == commit,
            'Deployment tag points to a different commit.',
        )


def publish(owner: Path, directory: Path) -> None:
    """Resume a matching draft or verify an already published release on a workflow rerun."""
    repo = os.environ['GITHUB_REPOSITORY']
    commit = os.environ['GITHUB_SHA']
    lock = trust.lock(owner / 'platform.lock')
    identity = evidence.WorkflowIdentity(
        repo, commit, lock['signer_commit'], os.environ.get('LANRITH_OWNER_WORKFLOW') == 'true'
    )
    index = verify_artifacts(owner, directory, identity)
    public = not json.loads(gh('api', f'repos/{repo}'))['private']
    release.require(
        not public or index['protected'], 'Public deployments require protected downloads.'
    )
    sequence = index['deployment_sequence']
    tag = f'deployment-{sequence}'
    owner_release = config.load(owner / 'config.yaml').get('release', {})
    image = owner_release.get('image_id', 'lanrith')
    release.require(
        index['image_id'] == image
        and sequence
        == owner_release.get('sequence_floor', 0) + int(os.environ['GITHUB_RUN_NUMBER']),
        'Signed release identity differs from the owner run.',
    )
    verify_tag(repo, tag, commit)
    releases = json.loads(gh('api', '--paginate', '--slurp', f'repos/{repo}/releases?per_page=100'))
    existing = next((item for page in releases for item in page if item['tag_name'] == tag), None)
    if existing:
        release.require(
            existing['target_commitish'] == commit, 'Sequence belongs to a different commit.'
        )
        if not existing['draft']:
            release.require(
                json.loads(gh('api', f'repos/{repo}/commits/{tag}'))['sha'] == commit,
                'Published tag points to a different commit.',
            )
            with tempfile.TemporaryDirectory() as temp:
                gh('release', 'download', tag, '--repo', repo, '--dir', temp)
                previous = verify_artifacts(owner, Path(temp), identity)
                release.require(
                    not public or previous['protected'], 'Published deployment lacks protection.'
                )
                release.require(
                    previous['deployment_sequence'] == sequence and previous['image_id'] == image,
                    'Published sequence differs from the signed index.',
                )
            return
    else:
        notes = (
            f'Owner commit `{commit}` · Lanrith `{lock["version"]}` · deployment {sequence}\n\n'
            f'Download with `gh release download {tag} --repo {repo} --dir downloads`. '
            'Use the pinned platform checkout and your trusted boot certificate.\n\n'
            '```sh\npython3 scripts/release/lanrith_release.py prepare-installer downloads '
            '--certificate trust/boot.crt --output installer.img\n'
            'python3 scripts/release/lanrith_release.py prepare-update downloads '
            f'--certificate trust/boot.crt --image-id {image} --output update\n```\n'
        )
        gh(
            'release',
            'create',
            tag,
            '--repo',
            repo,
            '--draft',
            '--target',
            commit,
            '--title',
            f'Router deployment {sequence}',
            '--notes',
            notes,
        )
    assets = sorted(directory.iterdir())
    gh('release', 'upload', tag, '--repo', repo, '--clobber', *assets)
    pages = json.loads(gh('api', '--paginate', '--slurp', f'repos/{repo}/releases?per_page=100'))
    actual = next(item for page in pages for item in page if item['tag_name'] == tag)
    pages = json.loads(gh('api', '--paginate', '--slurp', actual['assets_url'] + '?per_page=100'))
    expected = {}
    for path in assets:
        with path.open('rb') as stream:
            expected[path.name] = 'sha256:' + hashlib.file_digest(stream, 'sha256').hexdigest()
    release.require(
        actual['draft']
        and actual['target_commitish'] == commit
        and {item['name']: item['digest'] for page in pages for item in page} == expected,
        'Draft release inventory differs from the verified handoff.',
    )
    verify_tag(repo, tag, commit)
    gh('release', 'edit', tag, '--repo', repo, '--draft=false')


if __name__ == '__main__':
    publish(Path('owner'), Path('release'))
