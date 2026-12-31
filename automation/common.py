"""Bounded data handling and GitHub API access for trusted maintenance jobs."""

from __future__ import annotations

import base64
import datetime as dt
import gzip
import hashlib
import json
import os
import re
import subprocess
import tarfile
import time
import urllib.parse
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Never, TypeAlias

from lanrith.build.https import HTTPSRequest

if TYPE_CHECKING:
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


GITHUB_PAGE_SIZE = 100
MAX_REPOSITORY_PATH_LENGTH = 239
MAX_METADATA_FILES = 2_000
MAX_OSV_QUERIES = 1_000


JSONValue: TypeAlias = str | int | float | bool | list['JSONValue'] | dict[str, 'JSONValue'] | None


class MaintenanceError(ValueError):
    """A maintenance operation could not establish its required evidence."""


def require(condition: object, message: str) -> None:
    """Raise a maintenance error when a required condition fails."""
    if not condition:
        raise MaintenanceError(message)


def unique(pairs: list[tuple[str, JSONValue]]) -> dict:
    """Build a JSON object and reject repeated keys."""
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON key: ' + key)
        result[key] = value
    return result


def document(raw: bytes | str, *, maximum: int = 8 * 1024 * 1024) -> JSONValue:
    """Decode bounded JSON and reject duplicate keys and non-finite numbers."""
    require(
        isinstance(raw, (bytes, str)) and len(raw) <= maximum,
        'JSON input exceeds the maintenance data limit.',
    )

    def invalid_constant(value: str) -> Never:
        raise MaintenanceError('Non-finite JSON number: ' + value)

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)


def canonical(value: object) -> bytes:
    """Encode a JSON document in the format used to hash maintenance evidence."""
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def digest(raw: bytes) -> str:
    """Return the SHA-256 hex digest of the supplied bytes."""
    return hashlib.sha256(raw).hexdigest()


def now() -> str:
    """Record the current UTC time in ISO 8601 format."""
    return dt.datetime.now(dt.UTC).isoformat()


def timestamp(value: str) -> dt.datetime:
    """Parse an evidence timestamp and require an explicit timezone."""
    require(isinstance(value, str), 'Missing evidence timestamp.')
    result = dt.datetime.fromisoformat(value)
    require(result.tzinfo is not None, 'Evidence timestamps must contain a timezone.')
    return result


def sha(value: str) -> str:
    """Validate a full Git commit identifier."""
    require(
        isinstance(value, str) and re.fullmatch('[0-9a-f]{40}', value),
        'Invalid Git commit identity.',
    )
    return value


def repository(value: str) -> str:
    """Check that the repository belongs to the maintenance installation."""
    require(
        value in ('Lanrith/lanrith', 'Lanrith/discovery-bridge', 'Lanrith/router-policy-agent'),
        'Repository is outside the maintenance installation.',
    )
    return value


def safe_path(value: str) -> str:
    """Validate a relative path within the repository checkout."""
    require(
        isinstance(value, str)
        and value
        and len(value) <= MAX_REPOSITORY_PATH_LENGTH
        and re.fullmatch(r'[A-Za-z0-9_.+/@-]+', value)
        and not value.startswith('/')
        and '\\' not in value
        and all(part not in ('', '.', '..', '.git') for part in value.split('/'))
        and PurePosixPath(value).as_posix() == value,
        'Unsafe maintenance path.',
    )
    return value


def run(
    *arguments: str | bytes | Path, **kwargs: Unpack[RunOptions]
) -> subprocess.CompletedProcess:
    """Run a bounded tool; retry only temporary read-only release downloads."""
    downloading = arguments[:3] == ('gh', 'release', 'download')
    delays = (1, 3) if downloading else ()
    timeout = kwargs.pop('timeout', 60 if downloading else 120)
    for attempt in range(len(delays) + 1):
        try:
            return subprocess.run(
                arguments, check=True, stdin=subprocess.DEVNULL, timeout=timeout, **kwargs
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            transient = isinstance(error, subprocess.TimeoutExpired) or transient_api_error(
                error.stderr or b''
            )
            if attempt == len(delays) or not transient:
                if downloading:
                    raw = error.stderr or b''
                    raw = raw.encode() if isinstance(raw, str) else raw
                    category = (
                        'transport timeout'
                        if isinstance(error, subprocess.TimeoutExpired)
                        else api_error_category(raw)
                    )
                    error.add_note(
                        'Release evidence download failed after '
                        + str(attempt + 1)
                        + ' attempt(s): '
                        + category
                        + '. Diagnostic bytes='
                        + str(len(raw))
                        + ', sha256='
                        + digest(raw)
                        + '. Evidence verification remains required.'
                    )
                raise
            # A failed multi-asset download may already have written its first file.
            # These are the same requested assets; their digest/signature checks still follow.
            if '--clobber' not in arguments:
                arguments = (*arguments, '--clobber')
            time.sleep(delays[attempt])
    message = 'Unreachable bounded tool invocation.'
    raise AssertionError(message)


def transient_api_error(error: bytes | str) -> bool:
    """Only transport failures and explicitly temporary HTTP responses are retriable."""
    return api_error_category(error) in {
        'HTTP 408',
        'HTTP 429',
        'HTTP 500',
        'HTTP 502',
        'HTTP 503',
        'HTTP 504',
        'transport timeout',
        'connection interrupted',
        'temporary DNS failure',
        'truncated response',
    }


def api_error_category(error: bytes | str) -> str:
    """Report a fixed diagnostic label without exposing URLs, headers or response bodies."""
    raw = error if isinstance(error, bytes) else str(error).encode()
    status = re.search(rb'HTTP ([0-9]{3})\b', raw)
    if status:
        return 'HTTP ' + status[1].decode('ascii')
    lowered = raw.lower()
    for category, signatures in (
        (
            'transport timeout',
            (
                b'i/o timeout',
                b'context deadline exceeded',
                b'tls handshake timeout',
                b'connection timed out',
                b'api operation timed out',
            ),
        ),
        (
            'connection interrupted',
            (
                b'connection reset by peer',
                b'http2: client connection lost',
                b'http2: server sent goaway',
                b'connection refused',
            ),
        ),
        ('temporary DNS failure', (b'temporary failure in name resolution', b'server misbehaving')),
        ('truncated response', (b'unexpected eof', b'unexpected end of json input')),
        ('TLS verification failure', (b'x509:', b'certificate verify failed')),
    ):
        if any(signature in lowered for signature in signatures):
            return category
    if re.search(rb'(?:^|[ :])EOF\s*$', raw):
        return 'truncated response'
    return 'unclassified download error'


def _request(
    command: list[str], method: str, endpoint: str, payload: dict | None
) -> subprocess.CompletedProcess:
    delays = (1, 3) if method == 'GET' and payload is None else ()
    body = canonical(payload) if payload is not None else None
    for attempt in range(len(delays) + 1):
        try:
            result = subprocess.run(
                command, input=body, capture_output=True, timeout=180, check=False
            )
        except subprocess.TimeoutExpired:
            if attempt == len(delays):
                message = f'GitHub API operation timed out: {method} {endpoint}'
                raise MaintenanceError(message) from None
        else:
            if (
                result.returncode == 0
                or not transient_api_error(result.stderr)
                or attempt == len(delays)
            ):
                return result
        time.sleep(delays[attempt])
    message = 'GitHub API retry budget exhausted.'
    raise MaintenanceError(message)


def api(
    endpoint: str,
    *,
    method: str = 'GET',
    payload: dict | None = None,
    paginate: bool = False,
    missing_ok: bool = False,
) -> JSONValue:
    """Call the GitHub API and decode the response from the selected endpoint."""
    require(
        (
            endpoint.startswith(('repos/', 'orgs/', 'users/', 'app/'))
            or (endpoint == 'graphql' and method == 'POST')
            or (
                method == 'GET'
                and payload is None
                and not paginate
                and re.fullmatch(r'advisories/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}', endpoint)
            )
        )
        and not any(c in endpoint for c in ('\n', '\r', '#')),
        'Invalid GitHub API endpoint.',
    )
    command = [
        'gh',
        'api',
        '--method',
        method,
        '-H',
        'Accept: application/vnd.github+json',
        endpoint,
    ]
    if paginate:
        command += ['--paginate', '--slurp']
    if payload is not None:
        command += ['--input', '-']
    result = _request(command, method, endpoint, payload)
    if (
        result.returncode
        and missing_ok
        and method == 'GET'
        and re.fullmatch(
            r'repos/Lanrith/(?:lanrith|discovery-bridge|router-policy-agent)/(?:actions/artifacts/[0-9]+|'
            r'releases/tags/audit-[a-z-]+-[0-9]+-[0-9]+)',
            endpoint,
        )
        and b'HTTP 404' in result.stderr
    ):
        return None
    require(
        result.returncode == 0,
        'GitHub API operation failed: '
        + method
        + ' '
        + endpoint
        + ' '
        + result.stderr.decode(errors='replace')[-1000:],
    )
    require(len(result.stdout) <= 32 * 1024 * 1024, 'GitHub API response exceeds its bound.')
    return document(result.stdout, maximum=32 * 1024 * 1024) if result.stdout.strip() else None


def pages(endpoint: str) -> list:
    """Flatten the lists returned by a paginated GitHub request."""
    result = api(endpoint, paginate=True)
    require(
        isinstance(result, list) and all(isinstance(p, list) for p in result),
        'GitHub pagination did not return complete list pages.',
    )
    return [item for page in result for item in page]


def contents(repo: str, path: str, ref: str) -> bytes:
    """Decode the contents of a file at the requested repository revision."""
    require(
        repo
        in (
            'Lanrith/lanrith',
            'Lanrith/discovery-bridge',
            'Lanrith/router-policy-agent',
            'grafana/alloy',
        ),
        'Unapproved source repository.',
    )
    safe_path(path)
    sha(ref)
    value = api('repos/' + repo + '/contents/' + path + '?ref=' + ref)
    require(
        value.get('type') == 'file'
        and value.get('encoding') == 'base64'
        and value.get('size', 8 * 1024 * 1024 + 1) <= 4 * 1024 * 1024,
        'Maintenance inputs must be bounded regular source files.',
    )
    return base64.b64decode(value['content'], validate=False)


def fetch(url: str, *, data: dict | None = None, maximum: int = 8 * 1024 * 1024) -> bytes:
    """Fetch bounded public metadata and retain its digest for the evidence bundle."""
    parsed = urllib.parse.urlsplit(url)
    require(
        parsed.scheme == 'https'
        and parsed.hostname
        in {
            'api.osv.dev',
            'index.crates.io',
            'api.github.com',
            'go.dev',
            'nodejs.org',
            'registry.npmjs.org',
            'pypi.org',
            'snapshot.debian.org',
            'security-tracker.debian.org',
            'proxy.golang.org',
            'security.debian.org',
            'nlnetlabs.nl',
            'registry-1.docker.io',
            'auth.docker.io',
        },
        'Unapproved maintenance metadata origin.',
    )
    if parsed.hostname == 'index.crates.io':
        require(
            data is None
            and re.fullmatch(
                r'https://index\.crates\.io/(?:[12]|3/[a-z0-9_-]|[a-z0-9_-]{2}/[a-z0-9_-]{2})/[a-z0-9_-]{1,64}',
                url,
            ),
            'Only sparse Cargo index reads may be archived as crate metadata.',
        )
    if parsed.hostname == 'api.github.com':
        require(
            re.fullmatch(
                r'https://api\.github\.com/advisories/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}', url
            )
            and data is None,
            'Only public GitHub advisory reads may be archived as metadata.',
        )
        # Use the existing read-only GitHub transport and its retry handling.
        # Keep runner credentials out of urllib, response archives and diagnostics.
        raw = canonical(api(parsed.path.lstrip('/')))
    else:
        request = HTTPSRequest(
            url,
            data=canonical(data) if data is not None else None,
            headers={'Content-Type': 'application/json'},
        )
        with request.open(timeout=90, same_origin=True) as response:
            redirected = urllib.parse.urlsplit(response.url)
            require(
                redirected.scheme == 'https' and redirected.hostname == parsed.hostname,
                'Metadata redirected away from its approved HTTPS origin.',
            )
            raw = response.read(maximum + 1)
    require(0 < len(raw) <= maximum, 'Maintenance metadata exceeds its bound.')
    # Archive only public upstream inputs. In particular, never retain registry
    # bearer-token responses, request headers, App tokens or private keys.
    destination = os.environ.get('LANRITH_EVIDENCE_DIR')
    if destination and parsed.hostname != 'auth.docker.io':
        root = Path(destination)
        root.mkdir(parents=True, exist_ok=True)
        identity = digest(canonical({'url': url, 'query': data}))
        (root / (identity + '.json')).write_bytes(
            canonical(
                {
                    'schema': 1,
                    'url': url,
                    'query': data,
                    'response_sha256': digest(raw),
                    'retrieved_at': now(),
                }
            )
        )
        (root / (identity + '.response.gz')).write_bytes(gzip.compress(raw, mtime=0))
    return raw


def metadata_bundle(destination: Path) -> None:
    """Archive the recorded public metadata responses and their receipts."""
    directory = os.environ.get('LANRITH_EVIDENCE_DIR')
    if not directory or not Path(directory).exists():
        return
    files = sorted(Path(directory).iterdir())
    if not files:
        return
    require(
        len(files) <= MAX_METADATA_FILES
        and all(
            p.is_file()
            and not p.is_symlink()
            and re.fullmatch(r'[0-9a-f]{64}\.(json|response.gz)', p.name)
            for p in files
        ),
        'Unexpected public metadata evidence files.',
    )
    require(
        sum(p.stat().st_size for p in files) <= 30 * 1024 * 1024,
        'Public evidence archive exceeds its bound.',
    )
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(destination / 'input-evidence.tar.gz', 'w:gz') as archive:
        for path in files:
            archive.add(path, arcname=path.name, recursive=False)


def fetch_json(url: str, *, data: dict | None = None) -> JSONValue:
    """Decode a JSON document returned by a public metadata endpoint."""
    return document(fetch(url, data=data))


def version(value: str) -> tuple:
    """Parse an exact stable version into its major, minor and patch components."""
    require(
        isinstance(value, str)
        and re.fullmatch(r'v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', value),
        'Only exact stable versions may enter the automatic lane.',
    )
    return tuple(map(int, value.removeprefix('v').split('.')))


def osv_queries(queries: list) -> list[dict]:
    """Fetch a complete advisory result for each package query in the batch."""
    require(
        isinstance(queries, list) and 0 < len(queries) <= MAX_OSV_QUERIES,
        'Invalid advisory query coverage.',
    )
    value = fetch_json('https://api.osv.dev/v1/querybatch', data={'queries': queries})
    results = value.get('results')
    require(
        isinstance(results, list)
        and len(results) == len(queries)
        and all(isinstance(r, dict) and not r.get('next_page_token') for r in results),
        'Advisory service returned incomplete coverage.',
    )
    return results
