#!/usr/bin/env python3
"""Reclaim unused SDKs on a disposable hosted runner and record its disk budget."""

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build.resources import build_resources

MINIMUM_FREE_BYTES = 60 * 1024**3
CONSUMER_FREE_BYTES = 32 * 1024**3
# Fixed SDK paths only. Go, Python, Node actions, Docker, the source checkout,
# package artifacts and authenticated build caches are never cleanup targets.
UNUSED_SDKS = (
    '/usr/local/lib/android',
    '/usr/share/dotnet',
    '/opt/ghc',
    '/opt/hostedtoolcache/CodeQL',
    '/usr/share/swift',
    '/usr/local/.ghcup',
)


def _require_free_space(available: int, minimum: int) -> None:
    if available < minimum:
        msg = (
            f'Insufficient runner disk: {available / 1024**3:.2f} GiB free after SDK cleanup; '
            f'at least {minimum / 1024**3:.2f} GiB is '
            'required before downloading build artifacts.'
        )
        raise RuntimeError(msg)


def prepare(profile: str = 'platform') -> dict:
    """Prepare the hosted runner for the selected build profile."""
    if (
        os.environ.get('GITHUB_ACTIONS') != 'true'
        or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted'
        or os.environ.get('RUNNER_OS') != 'Linux'
    ):
        msg = 'SDK cleanup requires a disposable GitHub-hosted Linux runner.'
        raise RuntimeError(msg)
    if profile not in ('platform', 'isolated-consumer'):
        msg = 'Unknown runner resource profile.'
        raise RuntimeError(msg)
    if profile == 'isolated-consumer' and (
        os.environ.get('GITHUB_REPOSITORY') != 'Lanrith/config-template-qualification'
        or os.environ.get('GITHUB_JOB') != 'image'
    ):
        msg = 'Consumer disk preparation is restricted to the isolated image job.'
        raise RuntimeError(msg)
    minimum = CONSUMER_FREE_BYTES if profile == 'isolated-consumer' else MINIMUM_FREE_BYTES
    temporary = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    report = temporary / 'runner-disk.json'
    if not temporary.is_dir() or report.is_symlink():
        msg = 'Runner disk diagnostics require a regular file in RUNNER_TEMP.'
        raise RuntimeError(msg)
    record = {
        'schema': 1,
        'kind': 'hosted-runner-disk-preparation',
        'result': 'fail',
        'started_at': dt.datetime.now(dt.UTC).isoformat(),
        'profile': profile,
        'minimum_free_bytes': minimum,
        'cleanup_paths': [],
        'runner': {
            key: os.environ[key]
            for key in (
                'ImageOS',
                'ImageVersion',
                'RUNNER_OS',
                'RUNNER_ARCH',
                'RUNNER_ENVIRONMENT',
                'GITHUB_RUN_ID',
                'GITHUB_RUN_ATTEMPT',
                'GITHUB_JOB',
            )
            if key in os.environ
        },
    }

    def observe() -> dict:
        usage = shutil.disk_usage(temporary)
        return {
            'path': str(temporary),
            'total_bytes': usage.total,
            'used_bytes': usage.used,
            'free_bytes': usage.free,
        }

    try:
        record['before'] = observe()
        sys.stdout.write(
            'Runner disk before SDK cleanup: '
            f'{record["before"]["free_bytes"] / 1024**3:.2f} GiB free.\n'
        )
        sys.stdout.flush()
        if record['before']['free_bytes'] < minimum:
            record['cleanup_paths'] = list(UNUSED_SDKS)
            subprocess.run(
                ['/usr/bin/sudo', '/usr/bin/rm', '-rf', '--one-file-system', '--', *UNUSED_SDKS],
                check=True,
            )
            record['after'] = observe()
        else:
            record['after'] = record['before']
            sys.stdout.write('Disk budget already met. Skipping SDK cleanup.\n')

        available = record['after']['free_bytes']
        sys.stdout.write(
            f'Runner disk after SDK cleanup: {available / 1024**3:.2f} '
            f'GiB free; {minimum / 1024**3:.2f} GiB required.\n'
        )
        sys.stdout.flush()
        _require_free_space(available, minimum)
        record['build_resources'] = build_resources.prepare()
        record['result'] = 'pass'
    except (OSError, subprocess.SubprocessError, RuntimeError) as error:
        record['error'] = str(error)[:2000]
        raise
    else:
        return record
    finally:
        record['completed_at'] = dt.datetime.now(dt.UTC).isoformat()
        report.write_text(json.dumps(record, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=('platform', 'isolated-consumer'), default='platform')
    args = parser.parse_args()
    try:
        prepare(args.profile)
    except (OSError, KeyError, subprocess.SubprocessError, RuntimeError) as error:
        sys.stderr.write(f'::error::{error}\n')
        raise SystemExit(1) from None
