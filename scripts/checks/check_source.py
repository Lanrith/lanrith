#!/usr/bin/env python3
"""Reject credentials and generated state from the public source tree."""

import re
import shutil
import subprocess
import sys
from pathlib import Path


def git_paths(root: Path) -> list[Path] | None:
    """List tracked and unignored files when the directory is a Git worktree."""
    git = shutil.which('git')
    if git is None or not Path(git).is_absolute():
        return None

    try:
        top = subprocess.run(
            [git, 'rev-parse', '--show-toplevel'],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if top.returncode or Path(top.stdout.strip()).resolve() != root:
            return None

        result = subprocess.run(
            [git, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'],
            cwd=root,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError:
        return None
    if result.returncode:
        return None

    paths = [root / name for name in result.stdout.decode().split('\0') if name]
    return [path for path in paths if path.exists() or path.is_symlink()]


root = Path(__file__).resolve().parents[2]
paths = git_paths(root)
if paths is None:
    paths = [
        path
        for path in root.rglob('*')
        if path.is_file() and '.git' not in path.parts and '__pycache__' not in path.parts
    ]

errors = []
for path in paths:
    name = path.relative_to(root).as_posix()
    if path.is_symlink() or any(
        part in ('keys', 'secrets', 'output', '.config') for part in path.parts
    ):
        errors.append(name)
        continue
    data = path.read_bytes()
    if name.startswith(('mkosi/base/', 'lanrith/runtime/')) and (
        any(
            pattern in (name.encode() + data).lower()
            for pattern in (b'x' + b'710', b'i' + b'40e', b'home' + b'lab', b'standalone' + b'_lab')
        )
        or re.search(rb'vm[.]nr_hugepages\s*=\s*[0-9]+', data)
    ):
        errors.append(name)
    # Construct patterns so the checker does not match its own source.
    if any(
        pattern in data
        for pattern in (
            b'-----BEGIN ' + b'PRIVATE KEY-----',
            b'-----BEGIN RSA ' + b'PRIVATE KEY-----',
            b'-----BEGIN EC ' + b'PRIVATE KEY-----',
            b'$ANSIBLE_' + b'VAULT;',
        )
    ):
        errors.append(name)
if errors:
    raise SystemExit('Public source boundary failed in: ' + ', '.join(sorted(set(errors))))
sys.stdout.write(f'Public source boundary passed for {len(paths)} files.\n')
