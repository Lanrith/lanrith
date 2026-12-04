#!/usr/bin/env python3
"""Collect upstream license and notice files without publishing local cache paths."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path


def licenses(root: Path) -> list:
    """Collect license and notice files from the source tree."""
    result = []
    for base, directories, files in os.walk(root):
        directories[:] = [
            d for d in directories if d not in ('.git', 'target', 'node_modules', '__pycache__')
        ]
        for name in sorted(files):
            if re.match(
                r'^(?:[a-z0-9]+[-_.])?(?:license|licence|copying|notice|authors|copyright)(?:[._-]|$)',
                name,
                re.IGNORECASE,
            ):
                path = Path(base) / name
                if (
                    path.is_file()
                    and not path.is_symlink()
                    and path.stat().st_size <= 4 * 1024 * 1024
                ):
                    result.append(
                        (path.relative_to(root).as_posix(), path.read_text(errors='replace'))
                    )
    return sorted(result)


def go_modules(source: Path) -> Iterator[tuple[str, list[tuple[str, str]]]]:
    """Enumerate the Go modules used by the build and locate their license files."""
    go = shutil.which('go')
    if go is None or not Path(go).is_absolute():
        message = 'Notice collection requires Go on an absolute executable search path.'
        raise FileNotFoundError(message)

    raw = subprocess.run(
        [go, 'list', '-m', '-json', 'all'], cwd=source, check=True, capture_output=True, text=True
    ).stdout
    decoder = json.JSONDecoder()
    while raw.strip():
        module, offset = decoder.raw_decode(raw.lstrip())
        raw = raw.lstrip()[offset:]
        actual = module.get('Replace', module)
        if not actual.get('Dir'):
            msg = 'A selected Go module is not available for notice collection.'
            raise ValueError(msg)
        identity = module['Path'] + '@' + actual.get('Version', 'main')
        if not module.get('Main') and 'Replace' in module and not actual.get('Version'):
            msg = 'Local module replacement cannot be a public package input.'
            raise ValueError(msg)
        notices = licenses(Path(actual['Dir']))
        if not notices:
            raise ValueError(
                'A selected Go dependency has no upstream license or notice file: ' + identity
            )
        yield identity, notices
    goroot = subprocess.run(
        [go, 'env', 'GOROOT'], check=True, capture_output=True, text=True
    ).stdout.strip()
    yield 'Go standard library', [('LICENSE', (Path(goroot) / 'LICENSE').read_text())]


def rust_modules(source: Path) -> Iterator[tuple[str, list[tuple[str, str]]]]:
    """Yield the local Rust sources and license files identified by the Cargo lock."""
    yield 'pam-rssh source', licenses(source)
    cache = Path(os.environ.get('CARGO_HOME', '/usr/local/cargo')) / 'registry/src'
    for manifest in sorted(cache.glob('*/*/Cargo.toml')):
        value = tomllib.loads(manifest.read_text())['package']
        notices = licenses(manifest.parent)
        notices.append(('Cargo.toml (upstream license and author metadata)', manifest.read_text()))
        yield value['name'] + '@' + value['version'], notices


def main() -> None:
    """Collect the license and notice material for the modules in the actual build."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('language', choices=('go', 'rust'))
    parser.add_argument('--source', type=Path, default=Path.cwd())
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    entries = list(go_modules(args.source) if args.language == 'go' else rust_modules(args.source))
    with args.output.open('x') as stream:
        for identity, files in entries:
            stream.write('\n===== ' + identity + ' =====\n')
            for name, text in files:
                stream.write('\n--- ' + name + ' ---\n' + text + '\n')
    args.output.chmod(0o644)
    sys.stdout.write(
        str('Collected upstream notices for ' + str(len(entries)) + ' module identities.') + '\n'
    )


if __name__ == '__main__':
    main()
