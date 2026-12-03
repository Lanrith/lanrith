#!/usr/bin/env python3
"""Check inline image caching across two fresh hosted VMs with synthetic files."""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build.executables import build_tool
from lanrith.build.resources.build_cache import validate_images
from tests.support.checks import check_fixture

if TYPE_CHECKING:
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


TAG = 'lanrith-cache-probe:' + hashlib.sha256(b'Lanrith inline cache fixture v1').hexdigest()
CONTENTS = b'synthetic public cache probe\n'


def run(*argv: str | bytes | Path, **kwargs: Unpack[RunOptions]) -> subprocess.CompletedProcess:
    """Run an image cache command and capture its result for the fixture."""
    return subprocess.run(argv, check=True, capture_output=True, **kwargs)


def build(root: Path, tag: str) -> subprocess.CompletedProcess:
    """Build and tag an offline probe using the cache from the previous fixture build."""
    return run(
        'docker',
        'build',
        '--network',
        'none',
        '--progress',
        'plain',
        '--build-arg',
        'BUILDKIT_INLINE_CACHE=1',
        '--cache-from',
        TAG,
        '--tag',
        tag,
        str(root),
    )


def contents(tag: str, destination: Path) -> bytes:
    """Copy the probe out of the image without starting its container."""
    container = run('docker', 'create', tag, '/never-executed').stdout.decode().strip()
    try:
        run('docker', 'cp', container + ':/probe', str(destination))
        return destination.read_bytes()
    finally:
        run('docker', 'rm', container)


def main() -> None:
    """Exercise the selected cache transfer step between fresh compiler workers."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('produce', 'consume'))
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--image', type=Path, required=True)
    args = parser.parse_args()
    args.work.mkdir(mode=0o700)
    context = args.work / 'context'
    context.mkdir()
    (context / 'Dockerfile').write_text(
        'FROM scratch AS source\nCOPY input /probe\n'
        'FROM scratch\nCOPY --from=source /probe /probe\n'
    )
    (context / 'input').write_bytes(CONTENTS)
    # Use Docker's conventional filename for the same default driver as the
    # public builds; no BuildKit service or additional image is downloaded.
    if args.mode == 'produce':
        run(
            'docker',
            'build',
            '--network',
            'none',
            '--build-arg',
            'BUILDKIT_INLINE_CACHE=1',
            '--tag',
            TAG,
            str(context),
        )
        run('docker', 'save', '--output', str(args.image), TAG)
        validate_images(args.image, {'fixture': TAG})
        sys.stdout.write('Synthetic inline cache image exported.\n')
        return
    check_fixture(
        subprocess.run(
            [build_tool('docker'), 'image', 'inspect', TAG], check=False, capture_output=True
        ).returncode
        != 0,
        'The consumer must start with an empty image store for the fixture.',
    )
    validate_images(args.image, {'fixture': TAG})
    run('docker', 'load', '--input', str(args.image))
    warm = build(context, TAG)
    log = warm.stderr + warm.stdout
    copies = re.findall(rb'^(#\d+) .*COPY .*/probe.*$', log, re.MULTILINE)
    check_fixture(
        copies and any(step + b' CACHED' in log for step in copies),
        'The imported image cache was not used.',
    )
    check_fixture(contents(TAG, args.work / 'warm') == CONTENTS)
    (context / 'input').write_bytes(b'changed public cache probe\n')
    changed = TAG + '-changed'
    build(context, changed)
    check_fixture(
        contents(changed, args.work / 'changed') == b'changed public cache probe\n',
        'An input change must not return the old cached filesystem.',
    )
    sys.stdout.write('Fresh-VM inline cache hit and changed-input invalidation passed.\n')


if __name__ == '__main__':
    main()
