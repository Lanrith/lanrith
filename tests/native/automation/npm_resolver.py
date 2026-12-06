#!/usr/bin/env python3
"""Replay a real npm security update offline using the exact reviewed build toolchain."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))

from automation.common import canonical, document, require, run
from automation.dependencies import inputs, npm_toolchain
from automation.review import proposal
from lanrith.build.packages import npm_advisories
from lanrith.contracts.release.release import ReleaseError


def cache_metadata(env: dict, registry: dict, root: Path) -> None:
    """Seed npm's HTTP cache from recorded public metadata; no install needs the network."""
    toolchain = Path(env['PATH'].split(os.pathsep)[0]).parent
    packument = {
        'name': registry['name'],
        'dist-tags': {'latest': registry['version']},
        'versions': {registry['version']: registry},
    }
    path = root / 'registry.json'
    path.write_bytes(canonical(packument))
    program = """
const fs = require('node:fs');
const cache = require(process.argv[1]);
const value = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const url = 'https://registry.npmjs.org/' + value.name;
const acceptTypes = ['application/json',
  'application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*'];
(async () => {
  for (const accept of acceptTypes) {
    await cache.put(process.argv[2], 'make-fetch-happen:request-cache:' + url,
      JSON.stringify(value), {metadata: {time: Date.now(), url,
        options: {compress: true}, reqHeaders: {accept},
        resHeaders: {'content-type': 'application/json',
        'cache-control': 'public, max-age=31536000'}}});
  }
})().catch(error => {
  console.error(error.message); process.exitCode = 1;
});
"""
    run(
        'node',
        '--eval',
        program,
        str(toolchain / 'lib/node_modules/npm/node_modules/cacache'),
        str(Path(env['npm_config_cache']) / '_cacache'),
        str(path),
        env=env,
        capture_output=True,
    )


def main() -> None:
    """Exercise detection, pinned resolution, independent validation and outage rejection."""
    fixture = document((ROOT / 'tests/fixtures/automation/npm-resolver.json').read_bytes())
    pin = document((ROOT / 'builders/alloy/source.json').read_bytes())
    policy = document((ROOT / 'security/update-policy.json').read_bytes())
    source = {
        'package.json': json.dumps(fixture['package']).encode(),
        'package-lock.json': canonical(fixture['lock']),
    }

    def contents(_repo: str, name: str, _commit: str) -> bytes:
        return source[Path(name).name]

    def fetch(url: str, *, data: dict | None = None, maximum: int = 0) -> bytes:
        del maximum
        if url == 'https://api.osv.dev/v1/querybatch':
            return canonical({'results': [{} for _ in data['queries']]})
        if url == npm_advisories.GITHUB_URL + fixture['advisory']['ghsa_id']:
            return canonical(fixture['advisory'])
        require(url == npm_advisories.BULK_URL, 'Canary attempted an unrecorded advisory request.')
        affected = '7.1.0' in data.get('cross-spawn', [])
        return canonical(
            {
                'cross-spawn': [
                    {
                        'url': 'https://github.com/advisories/' + fixture['advisory']['ghsa_id'],
                        'severity': 'high',
                        'vulnerable_versions': '7.1.0',
                    }
                ]
            }
            if affected
            else {}
        )

    original_environment = npm_toolchain.environment

    def environment(pin: dict, root: Path) -> dict:
        env = original_environment(pin, root)
        cache_metadata(env, fixture['registry'], root)
        return env | {'npm_config_offline': 'true', 'npm_config_fetch_retries': '0'}

    with tempfile.TemporaryDirectory(prefix='lanrith-resolver-canary.') as temporary:
        root = Path(temporary)
        ui = root / 'internal/web/ui'
        ui.mkdir(parents=True)
        for name, raw in source.items():
            (ui / name).write_bytes(raw)
        run('git', 'init', '-q', str(root), capture_output=True)
        run('git', 'add', 'internal', cwd=root, capture_output=True)
        (ui / 'package.json').write_bytes(canonical(fixture['package']))
        existing = run('git', 'diff', cwd=root, capture_output=True).stdout
        with (
            patch.object(proposal, 'contents', side_effect=contents),
            patch.object(inputs, 'contents', side_effect=contents),
            patch.object(proposal, 'fetch', side_effect=fetch),
            patch.object(inputs, 'fetch', side_effect=fetch),
            patch.object(inputs, 'fetch_json', return_value=fixture['registry']),
            patch.object(npm_toolchain, 'environment', side_effect=environment),
        ):
            updated, reasons = proposal.npm_updates(pin, existing, policy)
            after = inputs.ui_manifests(pin, updated)
            packages = document(after[1])['packages']
            require(len(reasons) == 1 and reasons[0]['fixed'] == '7.1.1', 'Canary fix is missing.')
            require(
                packages['node_modules/cross-spawn']['version'] == '7.1.1',
                'Canary fix is not locked.',
            )
            require(
                all(
                    packages[name] == value
                    for name, value in fixture['lock']['packages'].items()
                    if name not in ('', 'node_modules/cross-spawn')
                ),
                'Unrelated lock metadata changed; reproduce the npm10 libc regression.',
            )

            with patch.object(proposal, 'fetch', side_effect=OSError('Recorded feed outage')):
                try:
                    proposal.npm_updates(pin, existing, policy)
                except ReleaseError:
                    pass
                else:
                    message = 'A missing advisory feed was treated as a clean scan.'
                    raise AssertionError(message)
    sys.stdout.write(
        'Offline npm canary passed: real patch, unchanged libc metadata, outage blocked.\n'
    )


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        # Resolver processes have no workflow credentials; only retain bounded tool diagnostics.
        sys.stderr.write((error.stderr or b'').decode(errors='replace')[-2000:] + '\n')
        raise
