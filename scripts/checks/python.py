"""Apply the repository Ruff configuration to every authored Python program."""

import os
import re
import shutil
import subprocess
import sys
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _executable(name: str) -> str:
    candidate = Path(name)
    if not candidate.is_absolute() and os.sep in name:
        candidate = ROOT / candidate
    executable = shutil.which(candidate)
    if executable is None:
        message = f'Cannot find executable {name!r} for the Python checks.'
        raise FileNotFoundError(message)
    return str(Path(executable).absolute())


def python_sources() -> list[str]:
    """Include tracked and new source files, including executable mkosi hooks."""
    listing = subprocess.check_output(
        [_executable('git'), 'ls-files', '-z', '--cached', '--others', '--exclude-standard'],
        cwd=ROOT,
    )
    sources = []
    for name in sorted(set(os.fsdecode(listing).split('\0')) - {''}):
        path = ROOT / name
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix in {'.py', '.pyi'}:
            sources.append(name)
            continue
        with path.open('rb') as stream:
            first = stream.readline(256)
        if first.startswith(b'#!') and b'python' in first:
            sources.append(name)
    return sources


def suppression_directives(sources: list[str]) -> list[str]:
    """Report source comments that disable linting or formatting."""
    pattern = re.compile(
        r'#[ ]*(?:(?:(?:ruff|flake8):[ ]*)?noqa|fmt:[ ]*(?:off|on|skip)|'
        r'isort:[ ]*(?:off|on|skip|skip_file))[ ]*\b',
        re.IGNORECASE,
    )
    issues = []
    for source in sources:
        with (ROOT / source).open('rb') as stream:
            issues.extend(
                f'{source}:{token.start[0]} contains a suppression directive'
                for token in tokenize.tokenize(stream.readline)
                if token.type == tokenize.COMMENT and pattern.search(token.string)
            )
    return issues


def main() -> int:
    """Run the same file selection for writing, linting, and format checks."""
    command = {
        'format': ['format'],
        'format-check': ['format', '--check'],
        'lint': ['check', '--ignore-noqa'],
    }[sys.argv[1]]
    sources = python_sources()
    if sys.argv[1] == 'lint':
        issues = suppression_directives(sources)
        if issues:
            sys.stderr.write('\n'.join(issues) + '\n')
            return 1
    ruff = _executable(os.environ.get('RUFF', 'ruff'))
    return subprocess.run(
        [ruff, *command, '--config', 'pyproject.toml', '--', *sources],
        cwd=ROOT,
        check=False,
    ).returncode


if __name__ == '__main__':
    raise SystemExit(main())
