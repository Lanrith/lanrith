"""Retry only transient transport failures while downloading selected Go modules."""

import json
import re
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from subprocess import CompletedProcess

RETRY_DELAYS = (2, 5)


def transport_failure(result: CompletedProcess[str]) -> bool:
    """Recognize retryable Go module transport failures from the captured diagnostics."""
    if result.returncode != 1:
        return False
    errors = []
    # With -json, Go writes module failures to stdout, possibly alongside
    # successful module records. Every reported error must be retryable.
    remaining = result.stdout.strip()
    while remaining:
        try:
            record, end = json.JSONDecoder().raw_decode(remaining)
        except ValueError:
            return False
        if not isinstance(record, dict):
            return False
        if record.get('Error'):
            if not isinstance(record['Error'], str):
                return False
            errors.extend(record['Error'].splitlines())
        remaining = remaining[end:].lstrip()
    errors.extend(
        line
        for line in result.stderr.splitlines()
        if line.strip()
        and not re.fullmatch(r'go: downloading [A-Za-z0-9_.+~!/-]+ v[0-9][A-Za-z0-9.+-]*', line)
    )
    transient = re.compile(
        r'https://[^\s]+.*(?:'
        r'stream error: stream ID [0-9]+; (?:INTERNAL_ERROR|CANCEL); received from peer|'
        r'connection reset by peer|unexpected EOF|'
        r'(?:429 Too Many Requests|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout)'
        r')$'
    )
    return bool(errors) and all(transient.search(error) for error in errors)


def _execute(
    command: tuple[str, ...],
    *,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    capture_output: bool = True,
    text: bool = True,
) -> CompletedProcess[str]:
    if capture_output is not True or text is not True:
        msg = 'Module download output must remain captured text.'
        raise ValueError(msg)

    def fetch() -> CompletedProcess[str]:
        return subprocess.run(
            command,
            check=False,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=600,
        )

    total_attempts = len(RETRY_DELAYS) + 1
    for attempt, delay in enumerate(RETRY_DELAYS, start=1):
        result = fetch()
        if result.returncode == 0:
            return result

        # Keep the original diagnostics in the job log, including errors that
        # go mod download -json reports on stdout instead of stderr.
        sys.stderr.write(result.stdout + result.stderr)
        sys.stderr.flush()
        if not transport_failure(result):
            result.check_returncode()
        sys.stderr.write(
            f'Go module transport failed; retry {attempt + 1}/{total_attempts} in {delay}s.\n'
        )
        sys.stderr.flush()
        time.sleep(delay)

    result = fetch()
    if result.returncode:
        sys.stderr.write(result.stdout + result.stderr)
        sys.stderr.flush()
        result.check_returncode()
    return result


def download(
    *arguments: str,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    capture_output: bool = True,
    text: bool = True,
) -> CompletedProcess[str]:
    """Download selected modules with bounded retries for transient transport errors."""
    return _execute(
        ('go', 'mod', 'download', *arguments),
        cwd=cwd,
        env=env,
        capture_output=capture_output,
        text=text,
    )


def resolve(
    *arguments: str,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    capture_output: bool = True,
    text: bool = True,
) -> CompletedProcess[str]:
    """Resolve admitted pins with the same transport budget and visible failure diagnostics."""
    return _execute(
        ('go', 'get', *arguments),
        cwd=cwd,
        env=env,
        capture_output=capture_output,
        text=text,
    )


def metadata(
    *arguments: str,
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    capture_output: bool = True,
    text: bool = True,
) -> CompletedProcess[str]:
    """Read the existing manifest or selected module through the same bounded Go transport."""
    if not (
        arguments == ('mod', 'edit', '-json')
        or (
            arguments[:-1] == ('list', '-mod=mod', '-m', '-json')
            and not arguments[-1].startswith('-')
        )
    ):
        message = 'Unsupported Go metadata command.'
        raise ValueError(message)
    return _execute(('go', *arguments), cwd=cwd, env=env, capture_output=capture_output, text=text)


if __name__ == '__main__':
    result = download(*sys.argv[1:])
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
