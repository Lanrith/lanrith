"""Acquire the reviewed upstream bytes used by the image and its qualification."""

import argparse
import json
import shutil
import tarfile
import tempfile
import time
from collections.abc import Callable
from http.client import IncompleteRead
from pathlib import Path
from urllib.error import HTTPError

from lanrith.build.https import HTTPSRequest
from lanrith.contracts.release.release import file_record, require

ATTEMPTS = 3
LOCK = Path(__file__).resolve().parents[3] / 'builders/published-packages.json'


REPOSITORIES = {
    'alloy': 'grafana/alloy',
    'node-exporter': 'prometheus/node_exporter',
    'chrony-exporter': 'SuperQ/chrony_exporter',
    'pam-rssh': 'z4yx/pam_rssh',
}


def current_release(component: str, tag: str, run: Callable) -> str:
    """Identify the available upstream release when a shipped dependency has findings."""
    response = run(
        'gh', 'api', f'repos/{REPOSITORIES[component]}/releases/latest', capture_output=True
    )
    release = json.loads(response.stdout)
    require(
        not release['draft'] and not release['prerelease'] and release['tag_name'],
        'Missing vendor release identity.',
    )
    return 'awaiting-upstream' if tag == release['tag_name'] else 'review-newer-release'


def fetch(pin: dict, destination: Path) -> Path:
    """Download one immutable artifact and verify its size and digest before exposing it."""
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        staged = Path(temporary) / 'download'
        for attempt in range(ATTEMPTS):
            try:
                with (
                    HTTPSRequest(pin['url']).open(timeout=90) as response,
                    staged.open('wb') as stream,
                ):
                    size = 0
                    while block := response.read(1024 * 1024):
                        size += len(block)
                        require(
                            size <= pin['size'], 'Published artifact exceeds its reviewed size.'
                        )
                        stream.write(block)
                break
            except (OSError, IncompleteRead) as error:
                if attempt + 1 == ATTEMPTS or (
                    isinstance(error, HTTPError) and error.code not in (429, 500, 502, 503, 504)
                ):
                    raise
                time.sleep(2**attempt)
        record = file_record(staged)
        require(
            (record['size'], record['sha256']) == (pin['size'], pin['sha256']),
            'Published artifact differs from the reviewed package lock.',
        )
        staged.replace(destination)
    return destination


def exporter(component: str, directory: Path) -> Path:
    """Extract the published executable and license files into a private staging directory."""
    pin = json.loads(LOCK.read_bytes())[component]
    archive = fetch(pin['archive'], directory / 'upstream.tar.gz')
    binary = component.replace('-', '_')
    with tarfile.open(archive, 'r:gz') as stream:
        for name in (binary, *pin['licenses']):
            member = stream.getmember(pin['directory'] + '/' + name)
            require(member.isfile(), 'Expected a regular file in the exporter release.')
            with stream.extractfile(member) as source, (directory / name).open('xb') as output:
                shutil.copyfileobj(source, output)
    path = directory / binary
    path.chmod(0o755)
    return path


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('component', choices=('chrony-exporter', 'node-exporter'))
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    args.directory.mkdir(parents=True, exist_ok=True)
    exporter(args.component, args.directory)
