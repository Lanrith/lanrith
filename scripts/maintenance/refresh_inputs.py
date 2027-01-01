#!/usr/bin/env python3
"""Propose public inputs; this tool never merges or approves them."""

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[2]))
from lanrith.contracts.release.release import require


def run(*argv: str | bytes | Path) -> str:
    """Run a dependency refresh tool and read its output as text."""
    return subprocess.run(
        argv, check=True, stdin=subprocess.DEVNULL, capture_output=True, text=True
    ).stdout


def source(repository: str, tag: str) -> str:
    """Resolve a release tag to its source commit, including annotated tags."""
    value = json.loads(run('gh', 'api', 'repos/' + repository + '/git/ref/tags/' + tag))['object']
    for _ in range(4):
        if value['type'] == 'commit':
            require(re.fullmatch('[0-9a-f]{40}', value['sha']), 'Invalid release source identity.')
            return value['sha']
        require(value['type'] == 'tag', 'Unsupported release tag object.')
        value = json.loads(run('gh', 'api', 'repos/' + repository + '/git/tags/' + value['sha']))[
            'object'
        ]
    msg = 'Release tag nesting exceeds the limit.'
    raise ValueError(msg)


def snapshot(value: str | None = None, *, now: dt.datetime | None = None) -> str:
    """Select a Debian snapshot timestamp and reject a timestamp in the future."""
    now = now or dt.datetime.now(dt.UTC)
    require(
        now.tzinfo is not None and now.utcoffset() is not None,
        'Snapshot selection requires a timezone-aware clock.',
    )
    now = now.astimezone(dt.UTC)
    if value is None:
        return now.replace(minute=0, second=0, microsecond=0).strftime('%Y%m%dT%H%M%SZ')
    require(
        isinstance(value, str) and re.fullmatch(r'[0-9]{8}T[0-9]{6}Z', value),
        'Snapshot must be a UTC timestamp in YYYYMMDDTHHMMSSZ format.',
    )
    try:
        selected = dt.datetime.strptime(value, '%Y%m%dT%H%M%SZ').replace(tzinfo=dt.UTC)
    except ValueError:
        msg = 'Snapshot timestamp is not a valid calendar date.'
        raise ValueError(msg) from None
    require(selected <= now, 'Snapshot must not be in the future.')
    return value


def refresh_components(selection: dict) -> None:
    """Refresh the component selection from the corresponding qualified releases."""
    for component in ('discovery-bridge', 'router-policy-agent'):
        repository = 'Lanrith/' + component
        pages = json.loads(
            run(
                'gh',
                'api',
                '--paginate',
                '--slurp',
                'repos/' + repository + '/releases?per_page=100',
            )
        )
        require(
            isinstance(pages, list) and all(isinstance(page, list) for page in pages),
            'Component release enumeration is incomplete.',
        )
        releases = [item for page in pages for item in page]
        candidates = [
            item
            for item in releases
            if not item['draft']
            and not item['prerelease']
            and re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', item['tag_name'])
        ]
        if not candidates:
            sys.stdout.write(str(component + ': awaiting its first qualified release.') + '\n')
            continue
        chosen = max(candidates, key=lambda item: tuple(map(int, item['tag_name'][1:].split('.'))))
        revision = source(repository, chosen['tag_name'])
        manifest_name = (
            'release.json' if component == 'discovery-bridge' else 'component-release.json'
        )
        with tempfile.TemporaryDirectory(prefix='lanrith-input-refresh.') as temporary:
            work = Path(temporary)
            run(
                'gh',
                'release',
                'download',
                chosen['tag_name'],
                '--repo',
                repository,
                '--dir',
                str(work),
                '--pattern',
                manifest_name,
                '--pattern',
                manifest_name + '.intoto.jsonl',
            )
            run(
                'gh',
                'attestation',
                'verify',
                str(work / manifest_name),
                '--bundle',
                str(work / (manifest_name + '.intoto.jsonl')),
                '--repo',
                repository,
                '--signer-workflow',
                repository + '/.github/workflows/build-release.yml',
                '--source-digest',
                revision,
                '--signer-digest',
                revision,
                '--source-ref',
                'refs/heads/main',
                '--deny-self-hosted-runners',
            )
            manifest = json.loads((work / manifest_name).read_text())
            require(
                manifest['source_commit'] == revision
                and manifest['version'] == chosen['tag_name'][1:],
                'Component metadata differs from its signed release.',
            )
            files = {manifest_name: hashlib.sha256((work / manifest_name).read_bytes()).hexdigest()}
            if component == 'discovery-bridge':
                files.update(
                    {
                        name: digest
                        for name, digest in manifest['platforms']['amd64']['artifacts'].items()
                        if name.endswith('_amd64.deb')
                    }
                )
            else:
                files.update(
                    {
                        name: record['sha256']
                        for name, record in manifest['files'].items()
                        if name.endswith('_amd64.deb')
                        or name in ('security.txt', 'sbom.cdx.json', 'THIRD-PARTY-NOTICES')
                    }
                )
            require(
                any(name.endswith('.deb') for name in files),
                'Qualified component has no admitted native packages.',
            )
            selection['component_releases'][component] = {
                'repository': repository,
                'tag': chosen['tag_name'],
                'source_commit': revision,
                'workflow_commit': revision,
                'files': files,
            }


def main() -> None:
    """Resolve updates to the pinned public inputs and prepare their proposed changes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--snapshot', help='Reviewed UTC archive timestamp; defaults to the current UTC hour'
    )
    parser.add_argument(
        '--debian-only',
        action='store_true',
        help='Propose Debian inputs without changing component or toolchain selections',
    )
    args = parser.parse_args()
    stamp = snapshot(args.snapshot)
    selection = json.loads((ROOT / 'build-inputs.json').read_text())
    require(
        all(stamp >= selection[key] for key in ('debian_snapshot', 'security_snapshot')),
        'Input refresh must not move the selected Debian snapshot backwards.',
    )
    if not args.debian_only:
        refresh_components(selection)
    policy = json.loads((ROOT / 'security/policy.json').read_text())
    for component, pin in selection['component_releases'].items():
        names = (
            ['discovery-bridge']
            if component == 'discovery-bridge'
            else ['router-policy-reader', 'router-policy-helper', 'router-policy-collector']
        )
        for name in names:
            policy['required_exact_packages'][name] = pin['tag'][1:]
            policy['local_package_sources'][name]['version'] = pin['tag'][1:]
    # Snapshot metadata is a proposal. apt verifies Debian archive signatures in the actual build.
    path = ROOT / 'builders/build-inputs.lock'
    text = path.read_text()
    for key, archive, suite in (
        ('DEBIAN_RELEASE_SHA256', 'debian', 'trixie'),
        ('DEBIAN_SECURITY_RELEASE_SHA256', 'debian-security', 'trixie-security'),
        ('DEBIAN_BOOKWORM_RELEASE_SHA256', 'debian', 'bookworm'),
        ('DEBIAN_BOOKWORM_SECURITY_RELEASE_SHA256', 'debian-security', 'bookworm-security'),
    ):
        url = f'https://snapshot.debian.org/archive/{archive}/{stamp}/dists/{suite}/Release'
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read(2 * 1024 * 1024 + 1)
        require(
            0 < len(data) <= 2 * 1024 * 1024 and b'\nSHA256:\n' in data,
            'Invalid proposed Debian Release metadata.',
        )
        digest = hashlib.sha256(data).hexdigest()
        text = re.sub(r'^' + key + r'=[0-9a-f]{64}$', key + '=' + digest, text, flags=re.MULTILINE)
        if 'BOOKWORM' not in key:
            field = 'security_release_sha256' if 'SECURITY' in key else 'debian_release_sha256'
            selection[field] = digest
    text = re.sub(
        r'^(DEBIAN_(?:BOOKWORM_)?(?:SECURITY_)?SNAPSHOT)=[0-9TZ]+$',
        r'\g<1>=' + stamp,
        text,
        flags=re.MULTILINE,
    )
    path.write_text(text)
    if not args.debian_only:
        run(sys.executable, str(ROOT / 'scripts/maintenance/refresh_tools.py'))
    selection['debian_snapshot'] = selection['security_snapshot'] = stamp
    selection['custom_package_inputs'] = {
        path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted((ROOT / 'builders').rglob('*'))
        if path.is_file() and '__pycache__' not in path.parts
    }
    (ROOT / 'build-inputs.json').write_text(json.dumps(selection, sort_keys=True, indent=2) + '\n')
    (ROOT / 'security/policy.json').write_text(json.dumps(policy, sort_keys=True, indent=2) + '\n')
    sys.stdout.write(
        str(
            'Proposed Debian snapshot '
            + stamp
            + '. Review package and security diffs before merging.'
        )
        + '\n'
    )


if __name__ == '__main__':
    main()
