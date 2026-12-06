"""Owner-signed private SLSA evidence without public transparency publication."""

import base64
import datetime as dt
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import NamedTuple

from lanrith.contracts.release.release import (
    canonical,
    file_record,
    public_key,
    read,
    require,
    unique,
)


def pae(payload_type: str, payload: bytes) -> bytes:
    """Encode the payload type and bytes using the DSSE pre-authentication format."""
    encoded = payload_type.encode('ascii')
    return (
        b'DSSEv1 '
        + str(len(encoded)).encode()
        + b' '
        + encoded
        + b' '
        + str(len(payload)).encode()
        + b' '
        + payload
    )


class WorkflowIdentity(NamedTuple):
    """Repository and reviewed revisions recorded by the producing workflow."""

    repository: str
    source_commit: str
    workflow_commit: str
    owner_local: bool = False

    def builder(self) -> str:
        """Return the workflow that actually ran the signing jobs."""
        if self.owner_local:
            return f'https://github.com/{self.repository}/.github/workflows/build.yml@{self.source_commit}'
        return (
            'https://github.com/Lanrith/lanrith/.github/workflows/consumer.yml@'
            + self.workflow_commit
        )

    def dependencies(self) -> list[dict]:
        """Bind both the owner configuration and the implementation copied from the platform."""
        inputs = [
            {
                'uri': 'git+https://github.com/' + self.repository,
                'digest': {'gitCommit': self.source_commit},
            }
        ]
        if self.owner_local:
            inputs.append(
                {
                    'uri': 'git+https://github.com/Lanrith/lanrith',
                    'digest': {'gitCommit': self.workflow_commit},
                }
            )
        return inputs


def predicate(root: Path, *, workflow: WorkflowIdentity, invocation: str, inputs: dict) -> dict:
    """Construct the release evidence statement for the selected source, workflow and artifacts."""
    require(
        re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', workflow.repository)
        and all(
            re.fullmatch(r'[0-9a-f]{40}', item)
            for item in (workflow.source_commit, workflow.workflow_commit)
        )
        and re.fullmatch(r'[1-9][0-9]*', invocation),
        'Invalid provenance context.',
    )
    # Identity is supplied by the isolated workflow, never copied from an uploaded predicate.
    subjects = [
        {'name': path.name, 'digest': {'sha256': file_record(path)['sha256']}}
        for path in sorted(root.iterdir())
        if path.is_file()
    ]
    return {
        '_type': 'https://in-toto.io/Statement/v1',
        'subject': subjects,
        'predicateType': 'https://slsa.dev/provenance/v1',
        'predicate': {
            'buildDefinition': {
                'buildType': 'https://github.com/Lanrith/lanrith/consumer/v1',
                'externalParameters': {'repository': workflow.repository, 'inputs': inputs},
                'internalParameters': {},
                'resolvedDependencies': workflow.dependencies(),
            },
            'runDetails': {
                'builder': {'id': workflow.builder()},
                'metadata': {
                    'invocationId': 'https://github.com/'
                    + workflow.repository
                    + '/actions/runs/'
                    + invocation,
                    'finishedOn': dt.datetime.now(dt.UTC).isoformat(),
                },
            },
        },
    }


def sign(statement: dict, key: Path, certificate: str | Path, destination: Path) -> None:
    """Sign the canonical evidence statement and write its DSSE envelope."""
    require(not destination.exists(), 'Private evidence already exists.')
    require(
        key.is_file() and not key.is_symlink() and not key.stat().st_mode & 0o077,
        'Evidence key must be private.',
    )
    payload = canonical(statement)
    kind = 'application/vnd.in-toto+json'
    result = subprocess.run(
        ['/usr/bin/openssl', 'dgst', '-sha256', '-sign', str(key)],
        check=False,
        input=pae(kind, payload),
        capture_output=True,
        timeout=15,
    )
    require(result.returncode == 0, 'Private evidence signing failed.')
    identity = hashlib.sha256(public_key(certificate)).hexdigest()
    value = {
        'payloadType': kind,
        'payload': base64.b64encode(payload).decode(),
        'signatures': [{'keyid': identity, 'sig': base64.b64encode(result.stdout).decode()}],
    }
    destination.write_bytes(canonical(value))


def verify(path: Path, root: Path, certificate: str | Path, *, workflow: WorkflowIdentity) -> dict:
    """Verify the signed release evidence against its authority and expected build identity."""
    value = json.loads(read(path, 4 * 1024 * 1024), object_pairs_hook=unique)
    require(
        set(value) == {'payloadType', 'payload', 'signatures'}
        and value['payloadType'] == 'application/vnd.in-toto+json'
        and isinstance(value['signatures'], list)
        and len(value['signatures']) == 1,
        'Invalid private evidence envelope.',
    )
    payload = base64.b64decode(value['payload'], validate=True)
    signature = value['signatures'][0]
    require(set(signature) == {'keyid', 'sig'}, 'Invalid evidence signature fields.')
    key = public_key(certificate)
    require(
        signature['keyid'] == hashlib.sha256(key).hexdigest(),
        'Evidence signed by a different authority.',
    )
    with tempfile.TemporaryDirectory(prefix='lanrith-evidence.') as temporary:
        directory = Path(temporary)
        (directory / 'public.pem').write_bytes(key)
        (directory / 'payload').write_bytes(pae(value['payloadType'], payload))
        (directory / 'signature').write_bytes(base64.b64decode(signature['sig'], validate=True))
        result = subprocess.run(
            [
                '/usr/bin/openssl',
                'pkeyutl',
                '-verify',
                '-pubin',
                '-inkey',
                str(directory / 'public.pem'),
                '-rawin',
                '-digest',
                'sha256',
                '-in',
                str(directory / 'payload'),
                '-sigfile',
                str(directory / 'signature'),
            ],
            check=False,
            capture_output=True,
            timeout=15,
        )
        require(result.returncode == 0, 'Private evidence signature verification failed.')
    statement = json.loads(payload, object_pairs_hook=unique)
    require(
        statement.get('_type') == 'https://in-toto.io/Statement/v1'
        and statement.get('predicateType') == 'https://slsa.dev/provenance/v1',
        'Unexpected evidence predicate.',
    )
    predicate_value = statement['predicate']
    require(
        predicate_value['buildDefinition']['externalParameters']['repository']
        == workflow.repository
        and predicate_value['buildDefinition']['resolvedDependencies'] == workflow.dependencies()
        and predicate_value['runDetails']['builder']['id'] == workflow.builder(),
        'Private evidence origin differs from the reviewed request.',
    )
    # Every declared subject must match; the evidence envelope itself is not a subject.
    seen = set()
    for subject in statement['subject']:
        name = subject['name']
        require(
            isinstance(name, str)
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,191}', name)
            and name not in seen,
            'Invalid or duplicate private evidence subject.',
        )
        require(
            subject['digest'] == {'sha256': file_record(root / name)['sha256']},
            'Evidence subject differs.',
        )
        seen.add(name)
    require(
        seen == {item.name for item in root.iterdir() if item.is_file() and item != path},
        'Private evidence subject set is incomplete.',
    )
    return statement
