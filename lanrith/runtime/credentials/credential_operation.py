"""Fixed operator credential transactions; values enter through stdin only."""

import argparse
import contextlib
import json
import os
import pwd
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path
from socket import SocketType

from lanrith.contracts.credentials import extension_credential_values
from lanrith.contracts.credentials.credential_values import (
    FORMATS,
    consumer_units,
    validate,
    validate_catalog,
)
from lanrith.contracts.release.release import ReleaseError, canonical, require, unique
from lanrith.runtime.credentials import credential_store, systemd_credential
from lanrith.runtime.extensions import extension_credential_operation
from lanrith.runtime.policy import policy_runtime
from lanrith.runtime.update import image_operation

MAX_CONTROL_OUTPUT_BYTES = 65_536
MAX_CREDENTIALS = 256
MAX_CREDENTIAL_NAME_LENGTH = 64
MAX_ENCODED_CREDENTIAL_LENGTH = 8192


SOCKET = '/run/lanrith-credentials.sock'
READY = 'lanrith-credential-ready.service'
OBSERVERS = (
    'lanrith-health.service',
    'lanrith-observation.service',
    'lanrith-image-completion.service',
)
PROVISION_SECONDS = 600
RESPONSE_LIMIT = 65536


def catalog(value: dict) -> dict:
    """Read and validate the catalog bound to the installed image."""
    expected = value.get('credential_catalog_sha256')
    if expected is None:
        require(
            not credential_store.MANIFEST.exists() and not credential_store.MANIFEST.is_symlink(),
            'Unexpected credential catalog.',
        )
        return {'schema': 1, 'credentials': [], 'units': []}
    require(
        isinstance(expected, str) and credential_store.HEX.fullmatch(expected),
        'Credential catalog binding differs.',
    )

    raw = policy_runtime.read(credential_store.MANIFEST, 256 * 1024)
    require(credential_store.digest(raw) == expected, 'Credential catalog identity differs.')
    return validate_catalog(json.loads(raw, object_pairs_hook=unique))


def store_for(value: dict) -> credential_store.Store:
    """Open the credential store described by the image and its catalog."""
    return credential_store.Store(value, catalog(value))


def control(action: str, units: Sequence[str]) -> None:
    """All unit names come from the validated image catalog or fixed constants."""
    require(
        action in ('stop', 'start', 'reset-failed') and units,
        'Credential service operation differs.',
    )
    if action == 'reset-failed':
        # Inactive units may have been garbage-collected after stop. Resetting
        # such a unit reports "not loaded"; only failed states need a reset.
        result = subprocess.run(
            ['/usr/bin/systemctl', 'show', '--property=Id', '--property=ActiveState', '--', *units],
            capture_output=True,
            timeout=15,
            check=False,
        )
        require(
            result.returncode == 0 and len(result.stdout) <= MAX_CONTROL_OUTPUT_BYTES,
            'Credential service inspection failed.',
        )
        observed = {}
        properties = {'Id', 'ActiveState'}
        for group in result.stdout.decode('ascii').strip().split('\n\n'):
            fields = [line.partition('=') for line in group.splitlines()]
            require(
                len(fields) == len(properties) and all(separator for _, separator, _ in fields),
                'Credential service state differs.',
            )
            row = {name: value for name, _, value in fields}
            require(
                set(row) == properties and row['Id'] in units and row['Id'] not in observed,
                'Credential service identity differs.',
            )
            observed[row['Id']] = row['ActiveState']
        require(set(observed) == set(units), 'Credential service inventory differs.')
        units = [unit for unit in units if observed[unit] == 'failed']
        if not units:
            return
    args = (
        ['/usr/bin/systemctl', action]
        + (['--no-block'] if action == 'start' else [])
        + ['--', *units]
    )
    result = subprocess.run(
        args, capture_output=True, timeout=120 if action == 'stop' else 15, check=False
    )
    require(result.returncode == 0, 'Credential service operation failed.')


def activate(store: credential_store.Store, *, committed: bool = False) -> None:
    """Restart the affected services and run their declared readiness checks."""
    units = [READY, *consumer_units(store.catalog)]
    checks = [*OBSERVERS, 'boot-complete.target'] if committed else []
    control('reset-failed', [*units, *OBSERVERS] if committed else units)
    # Starting an already active completion observer is a no-op. Never stop,
    # restart or try-restart it: its stop hook can select the accepted fallback.
    control('start', [*units, *checks])


def execute(value: dict, selected: dict) -> dict:
    """Apply the requested credential operation under the store lock."""
    require(
        value.get('credential_delivery') != 'image', 'Credentials change only through a new image.'
    )
    store = store_for(value)
    require(store.items, 'This image has no credential provisioning requirement.')
    with store.lock():
        if selected['action'] == 'status':
            return store.status()
        if selected['action'] == 'stage':
            require(
                selected['configuration_sha256'] == store.identity['configuration_sha256'],
                'Credential request targets a different configuration.',
            )
            # Neither an invalid set nor an attempted fallback rotation may
            # stop a working service. Derive replacement policy locally.
            accepted = image_operation.accepted_identity(value)
            replace = accepted is None
            store.preflight(selected['credentials'], allow_replace=replace)
            if store.admitted():
                return store.status()
            require(
                accepted != store.identity, 'An accepted image cannot replace credential bindings.'
            )
            control('stop', [READY, *consumer_units(store.catalog)])
            status = store.stage(selected['credentials'], allow_replace=replace)
            activate(store)
            return status
        status = store.commit(selected['transaction_id'])
        activate(store, committed=True)
        return status


def request(raw: bytes) -> dict:
    """Decode and validate one credential control request."""
    require(
        isinstance(raw, bytes) and 0 < len(raw) <= credential_store.LIMIT and raw.endswith(b'\n'),
        'Credential request framing differs.',
    )
    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError):
        msg = 'Credential request encoding differs.'
        raise ValueError(msg) from None
    require(
        isinstance(value, dict) and type(value.get('schema')) is int and value['schema'] == 1,
        'Credential request schema differs.',
    )
    action = value.get('action')
    if action == 'status':
        require(set(value) == {'schema', 'action'}, 'Credential status scope differs.')
    elif action == 'stage':
        require(
            set(value) == {'schema', 'action', 'configuration_sha256', 'credentials'}
            and isinstance(value['configuration_sha256'], str)
            and credential_store.HEX.fullmatch(value['configuration_sha256'])
            and isinstance(value['credentials'], dict)
            and 1 <= len(value['credentials']) <= MAX_CREDENTIALS
            and all(
                isinstance(name, str)
                and len(name) <= MAX_CREDENTIAL_NAME_LENGTH
                and isinstance(body, str)
                and 1 <= len(body) <= MAX_ENCODED_CREDENTIAL_LENGTH
                for name, body in value['credentials'].items()
            ),
            'Credential staging scope differs.',
        )
    elif action == 'commit':
        require(
            set(value) == {'schema', 'action', 'transaction_id'}
            and isinstance(value['transaction_id'], str)
            and credential_store.TRANSACTION.fullmatch(value['transaction_id']),
            'Credential confirmation scope differs.',
        )
    else:
        message = 'Unsupported credential operation.'
        raise ReleaseError(message)
    return value


def receive(connection: SocketType) -> bytes:
    """Read a bounded request from the credential control socket."""
    data = bytearray()
    deadline = time.monotonic() + 10
    while not data.endswith(b'\n'):
        remaining = deadline - time.monotonic()
        require(remaining > 0, 'Credential request deadline expired.')
        connection.settimeout(remaining)
        block = connection.recv(min(65536, credential_store.LIMIT + 1 - len(data)))
        require(
            block and len(data) + len(block) <= credential_store.LIMIT,
            'Credential request exceeds its bound.',
        )
        data.extend(block)
    return bytes(data)


def serve(connection: SocketType) -> None:
    """Handle a local credential request and send its result to the caller."""
    value = image_operation.policy()
    _, uid, _ = struct.unpack(
        '3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    require(
        uid == pwd.getpwnam(value['operator']).pw_uid,
        'Caller is not the installed credential operator.',
    )
    selected = request(receive(connection))
    result = execute(value, selected)
    # Durable staging/confirmation survives a disconnected SSH transport.
    with suppress(OSError):
        connection.sendall(canonical({'ok': True, 'result': result}))


def ready(value: dict, *, committed: bool = True) -> bool:
    """Check the admission state of the installed image's credentials."""
    selected = catalog(value)
    if value.get('credential_delivery') == 'image':
        return image_ready(selected)
    if not selected['credentials']:
        return True
    store = credential_store.Store(value, selected)
    with store.lock():
        return store.admitted() or (not committed and store.prepared())


def wait_ready(
    value: dict, *, committed: bool = True, deadline_seconds: float = PROVISION_SECONDS
) -> bool:
    """Wait for the required image or store credentials to become available."""
    require(
        type(deadline_seconds) is int and 1 <= deadline_seconds <= PROVISION_SECONDS,
        'Credential provisioning deadline differs.',
    )
    if not catalog(value)['credentials'] and (
        not committed
        or not any(
            row['core_required'] for row in extension_credential_operation.index(value).values()
        )
    ):
        return True
    if value.get('credential_delivery') == 'image':
        return ready(value, committed=committed) and (
            not committed or extension_credential_operation.required_ready(value)
        )
    deadline = time.monotonic() + deadline_seconds
    while True:
        try:
            if ready(value, committed=committed) and (
                not committed or extension_credential_operation.required_ready(value)
            ):
                return True
        except (OSError, ValueError, KeyError, RecursionError):
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(1)


def setup(value: dict) -> None:
    """Prepare the credential store for the installed image."""
    require(value.get('credential_delivery') != 'image', 'Image credentials need no mutable setup.')
    store = store_for(value)
    require(store.items, 'No credential setup scope.')
    store.setup()
    with store.lock():
        store.resume()


def client(selected: dict) -> dict:
    """Send a credential operation to the local control service."""
    encoded = canonical(selected)
    request(encoded)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(285)
        connection.connect(SOCKET)
        connection.sendall(encoded)
        with connection.makefile('rb') as stream:
            raw = stream.readline(RESPONSE_LIMIT + 1)
        require(0 < len(raw) <= RESPONSE_LIMIT, 'Credential response exceeds its bound.')
        value = json.loads(raw, object_pairs_hook=unique)
        require(
            isinstance(value, dict)
            and value.get('ok') is True
            and set(value) == {'ok', 'result'}
            and isinstance(value['result'], dict),
            'Credential operation rejected.',
        )
        return value['result']


def main(arguments: Sequence[str] | None = None) -> int:
    """Read the requested credential operation and report its public result."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('status')
    commands.add_parser('stage').add_argument('configuration_sha256')
    commands.add_parser('commit').add_argument('transaction_id')
    commands.add_parser('gate', help=argparse.SUPPRESS).add_argument(
        'format', nargs='?', choices=sorted(FORMATS)
    )
    for action in ('serve', 'setup'):
        commands.add_parser(action, help=argparse.SUPPRESS)
    args = parser.parse_args(arguments)
    try:
        if args.action == 'serve':
            require(os.geteuid() == 0, 'Credential executor requires service authority.')
            with socket.socket(fileno=0) as connection:
                try:
                    serve(connection)
                except (
                    OSError,
                    ValueError,
                    KeyError,
                    TypeError,
                    RecursionError,
                    subprocess.SubprocessError,
                ):
                    with contextlib.suppress(OSError):
                        connection.sendall(
                            canonical({'ok': False, 'error': 'credential-operation-rejected'})
                        )
                    sys.stderr.write('Credential operation rejected.\n')
                    return 1
        elif args.action in ('setup', 'gate'):
            require(os.geteuid() == 0, 'Credential boot preparation requires service authority.')
            value = image_operation.policy()
            if args.action == 'setup':
                setup(value)
            elif args.format:
                require(
                    value.get('credential_delivery') == 'image',
                    'Scoped check requires immutable inputs.',
                )
                selected = catalog(value)
                items = [item for item in selected['credentials'] if item['format'] == args.format]
                require(items, 'No signed credentials for this consumer.')
                image_ready({'credentials': items})
            else:
                require(
                    wait_ready(value, committed=False), 'Credential provisioning deadline expired.'
                )
        else:
            selected = {'schema': 1, 'action': args.action}
            if args.action == 'stage':
                raw = sys.stdin.buffer.read(credential_store.LIMIT + 1)
                require(
                    0 < len(raw) <= credential_store.LIMIT, 'Credential input exceeds its bound.'
                )
                selected.update(
                    configuration_sha256=args.configuration_sha256,
                    credentials=json.loads(raw, object_pairs_hook=unique),
                )
            elif args.action == 'commit':
                selected['transaction_id'] = args.transaction_id
            sys.stdout.write(json.dumps(client(selected), sort_keys=True) + '\n')
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        # Never print parser errors, subprocess output, paths or supplied bytes.
        sys.stderr.write(
            'Credential operation failed; inspect service status and system diagnostics.\n'
        )
        return 1
    return 0


def image_ready(selected: dict, *, extension: str | None = None) -> bool:
    """Check that each image-delivered credential is readable by its declared consumer."""
    for item in selected['credentials']:
        require(
            item['path'].startswith('/usr/lib/lanrith/credentials/'),
            'Image credential path differs.',
        )
        path = Path(item['path'])
        require(path.resolve() == path, 'Image credential path contains a link.')
        raw = systemd_credential.read(path, 65536 if extension else 4097, 0)
        (extension_credential_values.validate if extension else validate)(item, raw)
    return True
