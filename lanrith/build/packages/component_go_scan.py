"""Portable component admission using its reviewed, qualified controller source."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

ORIGIN = 'https://raw.githubusercontent.com'
MANIFEST = 'security/go-admission-source.json'
MAX_RESPONSE = 1024 * 1024
NOT_FOUND = 404
SOURCE_SCHEMA = 2
DELAYS = (1, 3)
FILES = {
    'lanrith/build/packages/go_security.py',
    'lanrith/build/packages/remediation.py',
    'lanrith/build/https.py',
    'lanrith/contracts/release/release.py',
}


def require(condition: object, message: str) -> None:
    """Reject incomplete evidence before admitting the component."""
    if not condition:
        raise ValueError(message)


def unique(pairs: list[tuple[str, object]]) -> dict:
    """Reject ambiguous JSON fields before any policy source is executed."""
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate policy source field.')
        result[key] = value
    return result


class SameOrigin(urllib.request.BaseHandler):
    """Check every destination, including redirects, before dispatch."""

    def default_open(self, request: urllib.request.Request) -> None:
        """Allow only the fixed public GitHub content origin."""
        parsed = urllib.parse.urlsplit(request.full_url)
        require(
            parsed.scheme == 'https' and parsed.netloc == 'raw.githubusercontent.com',
            'Security policy source redirected away from GitHub.',
        )


def fetch(url: str) -> bytes:
    """Read bounded public source with limited retries and no credentials."""
    for attempt in range(len(DELAYS) + 1):
        try:
            with urllib.request.build_opener(SameOrigin()).open(url, timeout=30) as response:
                raw = response.read(MAX_RESPONSE + 1)
            require(0 < len(raw) <= MAX_RESPONSE, 'Security policy source exceeds its bound.')
        except urllib.error.HTTPError as error:
            error.close()
            if error.code == NOT_FOUND or attempt == len(DELAYS):
                raise
        except OSError:
            if attempt == len(DELAYS):
                raise
        else:
            return raw
        time.sleep(DELAYS[attempt])
    message = 'Security policy source could not be read.'
    raise ValueError(message)


def load_policy(source: dict, directory: Path, *, read: Callable = fetch) -> dict | None:
    """Authenticate all policy files to the exact reviewed controller commit."""
    commit = source.get('source_commit', '')
    require(
        source.get('schema') == SOURCE_SCHEMA
        and source.get('repository') == 'Lanrith/lanrith'
        and isinstance(commit, str)
        and re.fullmatch(r'[0-9a-f]{40}', commit),
        'Missing reviewed controller source identity.',
    )
    prefix = ORIGIN + '/Lanrith/lanrith/' + commit + '/'
    try:
        raw = read(prefix + MANIFEST)
    except urllib.error.HTTPError as error:
        error.close()
        if error.code == NOT_FOUND:
            return None  # Older qualified controllers retain the strict legacy scanner gate.
        raise
    manifest = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(manifest, dict), 'Security policy source manifest is not an object.')
    files = manifest.get('files', {})
    require(
        manifest.get('schema') == 1 and isinstance(files, dict) and set(files) == FILES,
        'Security policy source inventory is incomplete.',
    )
    for name, expected in files.items():
        require(
            isinstance(expected, str) and re.fullmatch(r'[0-9a-f]{64}', expected),
            'Security policy source digest is invalid.',
        )
        value = read(prefix + name)
        require(
            hashlib.sha256(value).hexdigest() == expected,
            'Security policy source differs from the qualified manifest.',
        )
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value)
    return {
        'source_commit': commit,
        'manifest_sha256': hashlib.sha256(raw).hexdigest(),
        'files': files,
    }


def scan(
    args: argparse.Namespace, *, compiler: str, structured: bool
) -> subprocess.CompletedProcess:
    """Keep scanner invocation fixed and save complete diagnostics on either outcome."""
    options = ['-json'] if structured else []
    if args.mode == 'binary':
        options.append('-mode=binary')
    executable = shutil.which('go')
    require(executable is not None, 'The reviewed Go toolchain is unavailable.')
    result = subprocess.run(
        [executable, 'run', 'golang.org/x/vuln/cmd/govulncheck@v1.9.0', *options, args.target],
        env={**os.environ, 'GOTOOLCHAIN': 'go' + compiler},
        capture_output=True,
        check=False,
        timeout=600,
    )
    args.output.with_suffix('.stdout').write_bytes(result.stdout)
    args.output.with_suffix('.stderr').write_bytes(result.stderr)
    require(
        result.returncode == 0,
        'Go scan failed; retained output identifies the finding or scanner error.',
    )
    return result


def main() -> None:
    """Preserve raw results and the policy decision; incomplete scans always block."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=('source', 'binary'), default='source')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('target')
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps({'admission_result': 'fail', 'reason': 'incomplete-scan'}) + '\n'
    )
    source = json.loads(
        Path('security/maintenance-source.json').read_bytes(), object_pairs_hook=unique
    )
    compiler = Path('.go-version').read_text().strip()
    require(
        re.fullmatch(r'1\.[0-9]+\.[0-9]+', compiler), 'Go admission requires a reviewed compiler.'
    )
    require(args.target and not args.target.startswith('-'), 'Invalid Go scanner target.')

    with tempfile.TemporaryDirectory(prefix='lanrith-go-admission.') as temporary:
        directory = Path(temporary)
        receipt = load_policy(source, directory)
        result = scan(args, compiler=compiler, structured=receipt is not None)
        if receipt is None:
            value = {
                'admission_result': 'pass',
                'admission_policy': 'legacy-strict',
                'source_commit': source['source_commit'],
                'awaiting_upstream_fixes': [],
            }
        else:
            # This portable program runs in a fresh process in the component checkout.
            sys.path.insert(0, str(directory))
            policy = importlib.import_module('lanrith.build.packages.go_security')
            value = policy.assess(result.stdout, mode=args.mode, compiler=compiler) | {
                'policy_source': receipt
            }
        value['scan'] = {
            'mode': args.mode,
            'compiler': compiler,
            'stdout_sha256': hashlib.sha256(result.stdout).hexdigest(),
            'stderr_sha256': hashlib.sha256(result.stderr).hexdigest(),
        }
        args.output.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
        sys.stdout.write(json.dumps(value, sort_keys=True) + '\n')
        require(
            value['admission_result'] == 'pass', 'Go vulnerabilities with published fixes remain.'
        )


if __name__ == '__main__':
    main()
