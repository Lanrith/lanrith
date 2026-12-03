"""Fixed credential transactions for one image-admitted extension namespace."""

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

from lanrith.contracts.credentials import extension_credential_values as values
from lanrith.contracts.release.release import ReleaseError, canonical, require, unique
from lanrith.runtime.credentials import credential_operation as core
from lanrith.runtime.credentials import credential_store
from lanrith.runtime.policy.policy_runtime import read
from lanrith.runtime.update import image_operation
from lanrith.runtime.update import operations as runtime

MAX_SELECTED_CREDENTIALS = 64


CATALOGS = Path('/usr/share/lanrith/extension-credentials')


def index(value: dict) -> dict:
    """Read the catalog index for the installed extensions."""
    selected = value.get('extension_credential_catalogs', {})
    require(
        isinstance(selected, dict) and len(selected) <= MAX_SELECTED_CREDENTIALS,
        'Extension credential index differs.',
    )
    for extension, row in selected.items():
        values.namespace(extension)
        require(
            isinstance(row, dict)
            and set(row) == {'sha256', 'core_required'}
            and isinstance(row['sha256'], str)
            and credential_store.HEX.fullmatch(row['sha256'])
            and type(row['core_required']) is bool,
            'Extension credential index binding differs.',
        )
    return selected


def catalog(value: dict, extension: str) -> dict:
    """Read the selected extension's credential catalog."""
    values.namespace(extension)
    selected = index(value)
    require(extension in selected, 'Extension has no admitted credential namespace.')
    raw = read(CATALOGS / (extension + '.json'), 256 * 1024)
    require(
        credential_store.digest(raw) == selected[extension]['sha256'],
        'Extension credential catalog identity differs.',
    )
    result = values.validate_catalog(extension, json.loads(raw, object_pairs_hook=unique))
    require(result['credentials'], 'Admitted extension credential catalog is empty.')
    return result


def socket_path(extension: str) -> str:
    """Build the control socket path for a validated extension name."""
    return '/run/lanrith-extension-credentials.' + values.namespace(extension) + '.sock'


def ready_unit(extension: str) -> str:
    """Build the name of the extension credential readiness unit."""
    return 'lanrith-extension-credential-' + values.namespace(extension) + '-ready.service'


def core_accepted(value: dict) -> bool:
    """Require acceptance of the current boot before allowing optional setup."""
    try:
        runtime.require_accepted_boot(value)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return False

    return True


def eligible(value: dict, extension: str) -> bool:
    """Check whether the extension may activate against the running core."""
    return index(value)[extension]['core_required'] or core_accepted(value)


def store_for(value: dict, extension: str) -> credential_store.Store:
    """Open the store for the selected extension and installed image."""
    return credential_store.Store(value, catalog(value, extension), extension=extension)


def activate(
    store: credential_store.Store, *, core_required: bool, committed: bool = False
) -> None:
    """Start the extension's declared services and readiness checks."""
    units = [ready_unit(store.extension), *store.catalog['units']]
    checks = [*core.OBSERVERS, 'boot-complete.target'] if core_required and committed else []
    core.control('reset-failed', [*units, *core.OBSERVERS] if checks else units)
    core.control('start', [*units, *checks])


def execute(value: dict, extension: str, selected: dict) -> dict:
    """Run the selected extension credential operation under its store lock."""
    require(
        value.get('credential_delivery') != 'image',
        'Extension credentials change only through a new image.',
    )
    store = store_for(value, extension)
    require(store.items, 'This extension has no credential provisioning requirement.')
    if not eligible(value, extension):
        require(
            selected['action'] == 'status',
            'Optional extension provisioning requires current core acceptance.',
        )
        return {
            'schema': 1,
            'required': True,
            'configuration_sha256': store.identity['configuration_sha256'],
            'phase': 'needs-core-acceptance',
            'references': sorted(store.items),
            'transaction_id': None,
        }
    if selected['action'] == 'stage':
        require(
            selected['configuration_sha256'] == store.identity['configuration_sha256'],
            'Extension credential request targets a different configuration.',
        )
    # Parents are image-generated tmpfiles. This operation can write only the
    # selected namespace; it never needs broad /var or core provisioning access.
    store.setup()
    required = index(value)[extension]['core_required']
    with store.lock():
        if selected['action'] == 'status':
            return store.status()
        if selected['action'] == 'stage':
            # Repair unadmitted optional setup even on an accepted core image.
            # The store always preserves every admitted fallback path and byte.
            store.preflight(selected['credentials'], allow_replace=True)
            if store.admitted():
                return store.status()
            core.control('stop', [ready_unit(extension), *store.catalog['units']])
            result = store.stage(selected['credentials'], allow_replace=True)
            activate(store, core_required=required)
            return result
        result = store.commit(selected['transaction_id'])
        activate(store, core_required=required, committed=True)
        return result


def request(raw: bytes) -> dict:
    """Decode and validate an extension credential control request."""
    require(
        isinstance(raw, bytes) and 0 < len(raw) <= credential_store.LIMIT and raw.endswith(b'\n'),
        'Extension credential request framing differs.',
    )
    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError):
        msg = 'Extension credential request encoding differs.'
        raise ValueError(msg) from None
    require(
        isinstance(value, dict) and type(value.get('schema')) is int and value['schema'] == 1,
        'Extension credential request schema differs.',
    )
    action = value.get('action')
    if action == 'status':
        require(set(value) == {'schema', 'action'}, 'Extension credential status scope differs.')
    elif action == 'stage':
        require(
            set(value) == {'schema', 'action', 'configuration_sha256', 'credentials'}
            and isinstance(value['configuration_sha256'], str)
            and credential_store.HEX.fullmatch(value['configuration_sha256'])
            and isinstance(value['credentials'], dict)
            and 1 <= len(value['credentials']) <= values.SLOT_LIMIT,
            'Extension credential staging scope differs.',
        )
        for name, body in value['credentials'].items():
            values.reference(name)
            values.decoded(body)
    elif action == 'commit':
        require(
            set(value) == {'schema', 'action', 'transaction_id'}
            and isinstance(value['transaction_id'], str)
            and credential_store.TRANSACTION.fullmatch(value['transaction_id']),
            'Extension credential confirmation scope differs.',
        )
    else:
        message = 'Unsupported extension credential operation.'
        raise ReleaseError(message)
    return value


def serve(connection: SocketType, extension: str) -> None:
    """Handle one local connection for the selected extension."""
    value = image_operation.policy()
    _, uid, _ = struct.unpack(
        '3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    require(
        uid == pwd.getpwnam(value['operator']).pw_uid,
        'Caller is not the installed credential operator.',
    )
    result = execute(value, extension, request(core.receive(connection)))
    # durable state survives a disconnected operator transport
    with suppress(OSError):
        connection.sendall(canonical({'ok': True, 'result': result}))


def ready(value: dict, extension: str, *, committed: bool = True) -> bool:
    """Check that the extension's credentials meet its current admission policy."""
    if not eligible(value, extension):
        return False
    if value.get('credential_delivery') == 'image':
        return core.image_ready(catalog(value, extension), extension=extension)
    store = store_for(value, extension)
    with store.lock():
        return store.admitted() or (not committed and store.prepared())


def required_ready(value: dict) -> bool:
    """Verify readiness for every extension required by the core image."""
    return all(
        ready(value, extension) for extension, row in index(value).items() if row['core_required']
    )


def wait_ready(value: dict, extension: str, *, setup: bool = False) -> bool:
    """Wait for the selected extension to become ready."""
    if value.get('credential_delivery') == 'image':
        return ready(value, extension)
    catalog(value, extension)
    deadline = time.monotonic() + core.PROVISION_SECONDS
    while True:
        try:
            if eligible(value, extension):
                if setup:
                    store = store_for(value, extension)
                    store.setup()
                    with store.lock():
                        store.resume()
                    return True
                if ready(value, extension, committed=False):
                    return True
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(1)


def client(extension: str, selected: dict) -> dict:
    """Send an operation to the selected extension's credential socket."""
    encoded = canonical(selected)
    request(encoded)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(285)
        connection.connect(socket_path(extension))
        connection.sendall(encoded)
        with connection.makefile('rb') as stream:
            raw = stream.readline(core.RESPONSE_LIMIT + 1)
        require(
            0 < len(raw) <= core.RESPONSE_LIMIT, 'Extension credential response exceeds its bound.'
        )
        value = json.loads(raw, object_pairs_hook=unique)
        require(
            isinstance(value, dict)
            and set(value) == {'ok', 'result'}
            and value['ok'] is True
            and isinstance(value['result'], dict),
            'Extension credential operation rejected.',
        )
        return value['result']


def main(arguments: Sequence[str] | None = None) -> int:
    """Dispatch a credential transaction within the extension selected by the image."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('extension')
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('status')
    commands.add_parser('stage').add_argument('configuration_sha256')
    commands.add_parser('commit').add_argument('transaction_id')
    for action in ('serve', 'setup', 'gate'):
        commands.add_parser(action, help=argparse.SUPPRESS)
    args = parser.parse_args(arguments)
    try:
        values.namespace(args.extension)
        if args.action == 'serve':
            require(os.geteuid() == 0, 'Extension credential executor requires service authority.')
            with socket.socket(fileno=0) as connection:
                try:
                    serve(connection, args.extension)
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
                            canonical(
                                {'ok': False, 'error': 'extension-credential-operation-rejected'}
                            )
                        )
                    sys.stderr.write('Extension credential operation rejected.\n')
                    return 1
        elif args.action in ('setup', 'gate'):
            require(
                os.geteuid() == 0,
                'Extension credential boot preparation requires service authority.',
            )
            require(
                wait_ready(image_operation.policy(), args.extension, setup=args.action == 'setup'),
                'Extension credential provisioning deadline expired.',
            )
        else:
            selected = {'schema': 1, 'action': args.action}
            if args.action == 'stage':
                raw = sys.stdin.buffer.read(credential_store.LIMIT + 1)
                require(
                    0 < len(raw) <= credential_store.LIMIT,
                    'Extension credential input exceeds its bound.',
                )
                selected.update(
                    configuration_sha256=args.configuration_sha256,
                    credentials=json.loads(raw, object_pairs_hook=unique),
                )
            elif args.action == 'commit':
                selected['transaction_id'] = args.transaction_id
            sys.stdout.write(json.dumps(client(args.extension, selected), sort_keys=True) + '\n')
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        sys.stderr.write(
            'Extension credential operation failed; inspect operator status and system '
            'diagnostics.\n'
        )
        return 1
    return 0
