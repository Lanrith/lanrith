"""Use the reviewed Alloy Node image for npm resolution without runner tool drift."""

import os
import re
import sys
from pathlib import Path

from automation.common import require, run, version


def environment(pin: dict, root: Path) -> dict[str, str]:
    """Extract the digest-bound toolchain without starting its container or hooks."""
    image = pin['node_image']
    require(
        re.fullmatch(r'docker.io/library/node@sha256:[0-9a-f]{64}', image),
        'npm resolution needs the reviewed official Node image digest.',
    )
    version(pin['node_version'])
    toolchain = root / 'node-toolchain'
    toolchain.mkdir()
    created = run(
        'docker',
        'create',
        '--network',
        'none',
        '--entrypoint',
        '/bin/true',
        image,
        capture_output=True,
        timeout=300,
    )
    container = created.stdout.decode().strip()
    require(re.fullmatch(r'[0-9a-f]{64}', container), 'Invalid Node toolchain container identity.')
    try:
        run('docker', 'cp', container + ':/usr/local/.', str(toolchain), capture_output=True)
    finally:
        run('docker', 'rm', container, capture_output=True)

    # npm only receives public resolution inputs, not the workflow's GitHub token.
    env = {
        key: os.environ[key] for key in ('PATH', 'LANG', 'LC_ALL', 'TMPDIR') if key in os.environ
    }
    global_config = root / 'global.npmrc'
    global_config.write_text('')
    env.update(
        PATH=str(toolchain / 'bin') + os.pathsep + env.get('PATH', os.defpath),
        npm_config_cache=str(root / 'npm-cache'),
        npm_config_userconfig='/dev/null',
        npm_config_globalconfig=str(global_config),
        npm_config_registry='https://registry.npmjs.org/',
        npm_config_ignore_scripts='true',
    )
    actual = (
        run(str(toolchain / 'bin/node'), '--version', env=env, capture_output=True)
        .stdout.decode()
        .strip()
    )
    require(actual == 'v' + pin['node_version'], 'Node image differs from its reviewed version.')
    npm = (
        run(str(toolchain / 'bin/npm'), '--version', env=env, capture_output=True)
        .stdout.decode()
        .strip()
    )
    version(npm)
    sys.stdout.write('Dependency resolver: Node ' + actual + ', npm ' + npm + ', ' + image + '\n')
    return env
