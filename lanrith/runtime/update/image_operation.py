"""Fixed image operations for an authenticated, unprivileged operator.

SSH supplies authentication and the existing upload transport. The socket grants
only status and one digest-selected image operation, never a command or path.
"""

import argparse
import hashlib
import json
import os
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager, suppress
from pathlib import Path
from socket import SocketType

from lanrith.contracts.release import image_contract
from lanrith.contracts.release.image_contract import IMAGE_IDENTITY_FIELDS as IDENTITY
from lanrith.contracts.release.image_contract import installed_identity as identity
from lanrith.contracts.release.release import (
    ReleaseError,
    canonical,
    document,
    read,
    require,
    unique,
)
from lanrith.runtime.update import operations, state_contract, update, upgrade
from lanrith.runtime.update.slot_state import save as atomic
from lanrith.runtime.update.staging import promote_locked, stage_locked
from lanrith.runtime.update.update import (
    command,
    prune_inbox,
    require_default,
    select_boot_once,
    sync_directory,
)

PRIVATE_FILE_MODE = 0o600
MAX_RECOVERY_ALIASES = 64
MIN_COMPLETION_DEADLINE_SECONDS = 30
MAX_COMPLETION_DEADLINE_SECONDS = 600
MAX_REASON_LENGTH = 512
MAX_REQUEST_BYTES = 512
MAX_RESPONSE_BYTES = 32_768
MAX_MESSAGE_LENGTH = 256


SOCKET = '/run/lanrith-image-operation.sock'
INSTALLED = Path('/usr/share/lanrith/installed.json')
PHASES = {'staging', 'rebooting', 'accepted', 'failed', 'fallback'}


def policy(path: Path = INSTALLED) -> dict:
    """Read the protected installed update policy and validate its operator identity."""
    info = path.stat()
    require(
        info.st_uid == 0 and not info.st_mode & 0o022, 'Installed image policy is not protected.'
    )
    return json.loads(read(path, 65536), object_pairs_hook=unique)


def state_path(value: dict) -> Path:
    """Resolve the operation record within the protected state directory."""
    directory = Path(value['state_directory'])
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.stat()
    require(
        directory.resolve() == directory
        and info.st_uid == 0
        and stat.S_IMODE(info.st_mode) == stat.S_IRWXU,
        'Image operation state directory is unsafe.',
    )
    return directory / 'image-operation.json'


def load(value: dict) -> dict | None:
    """Load and validate the durable image operation record when present."""
    path = state_path(value)
    if not path.exists():
        require(not path.is_symlink(), 'Image operation record is unsafe.')
        return None
    info = path.stat()
    require(
        info.st_uid == 0 and stat.S_IMODE(info.st_mode) == PRIVATE_FILE_MODE,
        'Image operation record is not protected.',
    )
    result = json.loads(read(path, 16384), object_pairs_hook=unique)
    require(
        isinstance(result, dict)
        and set(result)
        == {'schema', 'digest', 'phase', 'candidate', 'fallback', 'error', 'executor_id'}
        and type(result['schema']) is int
        and result['schema'] == 1
        and isinstance(result['executor_id'], str)
        and re.fullmatch(r'[0-9a-f]{32}', result['executor_id'])
        and isinstance(result['digest'], str)
        and re.fullmatch(r'[0-9a-f]{64}', result['digest'])
        and isinstance(result['phase'], str)
        and result['phase'] in PHASES
        and result['error']
        in (None, 'admission-or-staging-failed', 'readiness-failed', 'reboot-failed')
        and all(
            isinstance(result[key], dict) and set(result[key]) == IDENTITY
            for key in ('candidate', 'fallback')
        ),
        'Image operation record is malformed.',
    )
    identity(result['candidate'])
    identity(result['fallback'])
    return result


def save(value: dict, record: dict) -> None:
    """Persist the operation record for the selected installed image."""
    path = state_path(value)
    atomic(path, record)


def accepted_identity(value: dict) -> dict | None:
    """Read and validate the last accepted image identity, if one has been recorded."""
    path = state_path(value).with_name('accepted-image.json')
    if not path.exists():
        require(not path.is_symlink(), 'Accepted image record is unsafe.')
        return None
    info = path.stat()
    require(
        info.st_uid == 0 and stat.S_IMODE(info.st_mode) == PRIVATE_FILE_MODE,
        'Accepted image record is not protected.',
    )
    result = json.loads(read(path, 4096), object_pairs_hook=unique)
    require(
        isinstance(result, dict) and set(result) == IDENTITY, 'Accepted image record is malformed.'
    )
    identity(result)
    return result


def promotion_path(value: dict) -> Path:
    """Return the durable promotion intent path for the selected image."""
    return state_path(value).with_name('image-promotion.json')


def load_promotion(value: dict) -> dict | None:
    """Read and validate the pending image promotion intent."""
    path = promotion_path(value)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and stat.S_IMODE(info.st_mode) == PRIVATE_FILE_MODE,
        'Image promotion record is not protected.',
    )
    intent = json.loads(read(path, 4096), object_pairs_hook=unique)
    require(
        isinstance(intent, dict)
        and set(intent) == {'schema', 'target', 'previous', 'operation', 'manual'}
        and type(intent['manual']) is bool
        and type(intent['schema']) is int
        and intent['schema'] == 1
        and isinstance(intent['target'], dict)
        and set(intent['target']) == IDENTITY
        and (
            intent['previous'] is None
            or (isinstance(intent['previous'], dict) and set(intent['previous']) == IDENTITY)
        )
        and (
            intent['operation'] is None
            or (
                isinstance(intent['operation'], str)
                and re.fullmatch(r'[0-9a-f]{64}/[0-9a-f]{32}', intent['operation'])
            )
        ),
        'Image promotion record is malformed.',
    )
    identity(intent['target'])
    if intent['previous'] is not None:
        identity(intent['previous'])
    return intent


def visible_accepted(value: dict) -> dict | None:
    """Expose the accepted image identity after any promotion intent has been cleared."""
    # The file may already contain the target while its operation is committing.
    result = accepted_identity(value)
    return result if load_promotion(value) is None else None


def finish_promotion(value: dict) -> None:
    """Retire the completed promotion intent and synchronize its directory."""
    path = promotion_path(value)
    path.unlink()
    sync_directory(path.parent)


def save_accepted(value: dict) -> None:
    """Persist the accepted image identity and invalidate its previous boot receipt."""
    operations.invalidate_boot_receipt()
    atomic(state_path(value).with_name('accepted-image.json'), identity(value))


def recovery_information(value: dict) -> dict | None:
    """Expose only non-secret disk bindings needed to build recovery media."""
    try:
        disk, _ = update.root_disk()
        rows = update.geometry(disk)
        state_rows = [
            row for row in rows if row.get('type') == '4d21b016-b534-45c2-a9fb-5c16e091fd2d'
        ]
        esps = [row for row in rows if row.get('type') == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b']
        require(len(state_rows) == len(esps) == 1, 'Recovery disk inventory is ambiguous.')
        state = state_rows[0]['device']
        state_uuid = update.command(['cryptsetup', 'luksUUID', state]).strip().lower()
        require(re.fullmatch(update.UUID, state_uuid), 'Recovery state identity is invalid.')
        aliases = sorted(
            str(path)
            for path in Path('/dev/disk/by-id').glob('*')
            if re.fullmatch(r'[A-Za-z0-9_.:+-]{1,180}', path.name)
            and not re.search(r'-part[0-9]+$', path.name)
            and str(path.resolve()) == disk
        )
        require(
            len(aliases) <= MAX_RECOVERY_ALIASES and rows == update.geometry(disk),
            'Recovery disk inventory changed.',
        )
        return {
            'schema': 1,
            'scope': 'local-observation',
            'machine_id': value['machine_id'],
            'disk_by_ids': aliases,
            'esp_partuuid': esps[0]['uuid'],
            'state_partuuid': state_rows[0]['uuid'],
            'state_uuid': state_uuid,
        }
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return None


def operation_lock(*, wait: bool = False) -> AbstractContextManager[None]:
    """Acquire the lock shared by manual and socket-initiated image operations."""
    return update.image_lock(update.OPERATION_LOCK_NAME, wait=wait)


@contextmanager
def admission_lock(installed_path: Path) -> Iterator[dict]:
    """Hold admission locks and verify the accepted boot before yielding the installed policy."""
    with operation_lock():
        value = policy(installed_path)
        require(
            not is_pending(load(value)),
            'The pending image operation must finish before another trigger.',
        )
        require(
            load_promotion(value) is None, 'Image promotion must finish before another trigger.'
        )
        operations.require_accepted_boot(value)
        yield value


def stage(
    directory: Path, installed_path: Path = Path('/usr/share/lanrith/installed.json')
) -> dict:
    """Serialize staging of the admitted inbox through the A/B update mechanism."""
    with admission_lock(installed_path):
        return stage_locked(directory, installed_path)


def promote(
    source: Path,
    installed_path: Path = Path('/usr/share/lanrith/installed.json'),
    *,
    expected_digest: str | None = None,
    stage_payload: bool = True,
) -> dict | Path:
    """Authenticate and promote uploaded artifacts into the protected update inbox."""
    with admission_lock(installed_path):
        destination = promote_locked(source, installed_path, expected_digest=expected_digest)
        return stage_locked(destination, installed_path) if stage_payload else destination


def uploaded(value: dict, digest: str) -> tuple:
    """Inspect a bounded manifest using pinned directory descriptors."""
    require(
        isinstance(digest, str) and re.fullmatch(r'[0-9a-f]{64}', digest), 'Invalid bundle digest.'
    )
    upload = update.upload_directory(value)
    parent = os.open(upload, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory = os.open(digest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            data = read('release.json', 65536, dir_fd=directory)
        finally:
            os.close(directory)
    finally:
        os.close(parent)
    require(hashlib.sha256(data).hexdigest() == digest, 'Uploaded manifest identity differs.')
    manifest = document(data)
    require(
        manifest['purpose'] == 'update'
        and manifest['image_id'] == value['update_image_id']
        and manifest['deployment_sequence'] > value['deployment_sequence'],
        'Bundle is not a newer target image.',
    )
    return manifest, upload / digest


def trigger(digest: str, installed_path: Path = INSTALLED) -> dict | None:
    """Start the admitted image operation for the selected manifest digest."""
    with admission_lock(installed_path) as value:
        prune_inbox(value)
        manifest, source = uploaded(value, digest)
        admitted = promote_locked(source, installed_path, expected_digest=digest)
        # Only an independently verified root-owned copy may become durable
        # authority for this operation, including after a power interruption.
        manifest = document(read(admitted / 'release.json', 65536))
        candidate = identity(
            {
                **manifest,
                'uki_name': f'{manifest["image_id"]}_{manifest["deployment_sequence"]}.efi',
            }
        )
        executor = os.environ.get('INVOCATION_ID')
        require(
            isinstance(executor, str) and re.fullmatch(r'[0-9a-f]{32}', executor),
            'Executor identity is unavailable.',
        )
        record = {
            'schema': 1,
            'digest': digest,
            'phase': 'staging',
            'candidate': candidate,
            'fallback': identity(value),
            'error': None,
            'executor_id': executor,
        }
        # Publish intent durably before stage can select the candidate for boot.
        save(value, record)
        try:
            stage_locked(admitted, installed_path)
        except (OSError, ValueError, KeyError):
            # A failure can occur after setting OneShot but before its readback.
            # Do not permit another transfer until that ambiguity is removed.
            failed = {**record, 'phase': 'rebooting', 'error': 'admission-or-staging-failed'}
            save(value, failed)
            close_failed_stage(value, failed)
            msg = 'Image admission or staging failed; no success was recorded.'
            raise ReleaseError(msg) from None
        save(value, {**record, 'phase': 'rebooting'})
        try:
            command(['systemctl', '--no-block', 'reboot'])
        except (OSError, ValueError):
            # Keep the pending record: a selected candidate must remain tracked.
            save(value, {**record, 'phase': 'rebooting', 'error': 'reboot-failed'})
            raise
        return {'schema': 1, 'digest': digest, 'phase': 'rebooting', 'candidate': candidate}


def operation_id(record: dict | None) -> str | None:
    """Combine the manifest digest and executor identity into the operation identifier."""
    return record['digest'] + '/' + record['executor_id'] if record else None


def is_pending(record: dict | None) -> bool:
    """Check whether the recorded operation is awaiting staging or reboot completion."""
    return record is not None and record['phase'] in ('staging', 'rebooting')


def current_promotion(value: dict, record: dict | None) -> dict | None:
    """Match the current image to the recorded promotion intent."""
    intent = load_promotion(value)
    if intent is None or intent['operation'] == operation_id(record):
        return intent
    # An older predecessor ignores the sidecar. It can finish fallback and admit a
    # later update. Discard the obsolete intent only with independently agreeing
    # new authorization, recorded acceptance and persistent predecessor selection.
    require(
        is_pending(record)
        and identity(value) in (record['candidate'], record['fallback'])
        and record['fallback'] in (intent['target'], intent['previous'])
        and record['candidate']['deployment_sequence'] > intent['target']['deployment_sequence']
        and accepted_identity(value) == record['fallback'],
        'Promotion intent differs from the current image operation.',
    )
    require_default(Path(record['fallback']['uki_name']))
    finish_promotion(value)
    return None


def _check_pending_image(record: dict, running: dict) -> None:
    require(
        running in (record['candidate'], record['fallback']),
        'Running image is outside the authorized operation.',
    )
    require(
        running != record['candidate']
        or record['error'] not in ('admission-or-staging-failed', 'readiness-failed'),
        'Candidate has already failed.',
    )


def _check_promotion_intent(
    intent: dict, record: dict | None, running: dict, accepted: dict | None
) -> None:
    require(
        running in (intent['target'], intent['previous'])
        and accepted in (intent['previous'], intent['target'], None),
        'Promotion intent differs from the current image operation.',
    )
    if (
        not intent['manual']
        and record
        and record['phase'] in ('fallback', 'failed')
        and intent['target'] == record['candidate']
    ):
        require(running == record['fallback'], 'Candidate promotion was superseded by fallback.')
    if is_pending(record):
        require(
            not intent['manual']
            and intent['target'] in (record['candidate'], record['fallback'])
            and intent['previous'] == record['fallback'],
            'Promotion intent differs from the authorized update.',
        )


def _bless_healthy_image(value: dict, running: dict) -> Path:
    # Revalidate even if a prior invocation already changed the persistent selector.
    require(
        identity(operations.health()) == running, 'Readiness result differs from the running image.'
    )
    operations.complete_target()
    stable = operations.bless(value)
    require(
        stable.name == running['uki_name'], 'Blessed image differs from the authorized promotion.'
    )
    return stable


def _check_persistent_selector(
    stable: Path, running: dict, intent: dict | None, accepted: dict | None, record: dict | None
) -> tuple[str | None, dict | None]:
    try:
        selected = update.default_entry()
    except FileNotFoundError:
        selected = None
    if intent:
        previous = intent['previous']
        if running == intent['target']:
            allowed = (previous['uki_name'] if previous else None, stable.name)
        else:
            # Power returned to the original default before promotion completed.
            allowed = (stable.name,)
    else:
        previous = record['fallback'] if is_pending(record) else accepted
        allowed = (previous['uki_name'],) if previous else (None, stable.name)
    require(selected in allowed, 'Persistent boot selector differs from the authorized promotion.')
    return selected, previous


def _record_pending_boot(value: dict, record: dict, running: dict) -> None:
    candidate = running == record['candidate']
    save(
        value,
        {
            **record,
            'phase': 'accepted' if candidate else 'fallback',
            'error': None if candidate else 'readiness-failed',
        },
    )


def _commit_boot_selection(
    value: dict, stable: Path, selected: str | None, running: dict, accepted: dict | None
) -> None:
    if 'image_contract' in value:
        state_contract.remember(value)
    if selected != stable.name:
        command(['bootctl', 'set-default', stable.name])
    require_default(stable)
    if accepted != running:
        save_accepted(value)


def promote_running(value: dict, *, manual: bool = False) -> dict | None:
    """Commit or resume one promotion under the caller's image-operation lock."""
    running = identity(value)
    record = load(value)
    accepted = accepted_identity(value)
    intent = current_promotion(value, record)
    pending = is_pending(record)
    if pending:
        _check_pending_image(record, running)
    if intent:
        _check_promotion_intent(intent, record, running, accepted)
    elif not pending and not manual and accepted != running:
        if accepted is not None:
            # Root-only manual staging requires explicit acceptance of the new slot.
            return None
        require(
            record is None
            and (
                not value.get('image_contract', {}).get('recovery')
                or image_contract.local_recovery(value['image_contract'])
            ),
            'Initial promotion requires an unbound installation.',
        )
    if pending and intent is None:
        require(
            accepted in (None, record['fallback']),
            'Recorded predecessor differs from the authorized update.',
        )

    stable = _bless_healthy_image(value, running)
    selected, previous = _check_persistent_selector(stable, running, intent, accepted, record)

    if intent is None and (
        selected != stable.name
        or accepted != running
        or (pending and running == record['candidate'])
    ):
        intent = {
            'schema': 1,
            'operation': operation_id(record),
            'target': running,
            'previous': previous,
            'manual': manual and not pending,
        }
        operations.invalidate_boot_receipt()
        atomic(promotion_path(value), intent)
    _commit_boot_selection(value, stable, selected, running, accepted)
    if pending:
        _record_pending_boot(value, record, running)
    if intent:
        finish_promotion(value)
    return operations.publish_boot(value, stable, accepted=True)


def complete(
    installed_path: Path = INSTALLED,
    *,
    deadline_seconds: int = 180,
    fallback: Callable | None = None,
) -> dict | None:
    """Accept a healthy boot, or reboot a failed candidate to its verified predecessor."""
    value = policy(installed_path)
    require(
        type(deadline_seconds) is int
        and MIN_COMPLETION_DEADLINE_SECONDS <= deadline_seconds <= MAX_COMPLETION_DEADLINE_SECONDS,
        'Invalid readiness deadline.',
    )
    with operation_lock():
        record = load(value)
        pending = is_pending(record)
        running = identity(value)
        require(
            not pending or running in (record['candidate'], record['fallback']),
            'Running image is outside the authorized operation.',
        )
        candidate = (
            record is not None
            and running == record['candidate']
            and (pending or (record['phase'] == 'accepted' and load_promotion(value) is not None))
        )
        failed_candidate = candidate and record['error'] in (
            'admission-or-staging-failed',
            'readiness-failed',
        )
        deadline = time.monotonic() + deadline_seconds
        while not failed_candidate:
            try:
                return promote_running(value)
            except (OSError, ValueError, KeyError):
                if time.monotonic() >= deadline:
                    break
                time.sleep(2)
        if candidate:
            rollback_running(value, fallback)
        msg = 'Image readiness deadline expired.'
        raise ReleaseError(msg)


def rollback_running(value: dict, fallback: Callable | None) -> None:
    """Verify a pending candidate's predecessor while holding the operation lock."""
    record = load(value)
    intent = current_promotion(value, record)
    running = identity(value)
    if (
        record is None
        or running != record['candidate']
        or not (is_pending(record) or (record['phase'] == 'accepted' and intent is not None))
    ):
        return
    local = image_contract.local_recovery(value.get('image_contract', {}))
    require(
        fallback is not None and 'image_contract' in value and ('recovery_state' in value or local),
        'Automatic fallback is blocked pending recovery qualification.',
    )
    previous = record['fallback']
    accepted = accepted_identity(value)
    require(
        accepted is None or accepted == previous or (intent and accepted == running),
        'Recorded acceptance differs from the authorized rollback.',
    )
    require(
        previous['image_id'] == running['image_id']
        and previous['deployment_sequence'] < running['deployment_sequence'],
        'Rollback target differs from the authorized predecessor.',
    )
    if not local:
        binding = value['image_contract']['recovery']['binding']['release']
        require(
            previous['deployment_sequence'] == binding['sequence']
            and previous['uki_name'] == binding['uki_name'],
            'Rollback target differs from the authorized predecessor.',
        )
    if intent:
        require(
            intent
            == {
                'schema': 1,
                'operation': operation_id(record),
                'target': running,
                'previous': previous,
                'manual': False,
            },
            'Rollback promotion intent differs from the authorized operation.',
        )

    # A later retry may continue rollback, even if a reboot request fails.
    save(value, {**record, 'phase': 'rebooting', 'error': 'readiness-failed'})

    def restored() -> None:
        # Older slots understand these two schema-1 records and ignore the journal.
        save_accepted({**value, **previous})
        if intent:
            finish_promotion(value)

    fallback(value, restore_promoted=bool(intent), restored=restored)


def fallback_boot(installed_path: Path = INSTALLED, *, fallback: Callable | None = None) -> None:
    """Reconcile a crash between intent, EFI selection, commit and publication."""
    value = policy(installed_path)
    with operation_lock():
        intent = load_promotion(value)
        record = load(value)
        if intent or (not is_pending(record) and accepted_identity(value) == identity(value)):
            try:
                promote_running(value)
            except (OSError, ValueError, KeyError):
                if not is_pending(record) and not (
                    intent and record and record['phase'] == 'accepted'
                ):
                    raise
            else:
                return
        rollback_running(value, fallback)


def close_failed_stage(value: dict, record: dict) -> None:
    """Close the failed stage after verifying ownership of the pending operation."""
    operations.require_accepted_boot(value)
    esp = update.restore_esp(value)
    current = Path(command(['bootctl', '--print-stub-path']).strip())
    entry = update.accepted_boot(current, value['uki_name'], esp)
    require_default(entry)
    select_boot_once(entry)
    save(value, {**record, 'phase': 'failed', 'error': 'admission-or-staging-failed'})


def cancel_request(installed_path: Path = INSTALLED) -> None:
    """Undo an ambiguous OneShot after this executor crashes in the old image."""
    value = policy(installed_path)
    executor = os.environ.get('INVOCATION_ID')
    successful_stop = os.environ.get('SERVICE_RESULT') == 'success'
    running = identity(value)

    def owned(record: dict) -> bool:
        # systemd can report success for SIGTERM in the write window. A clean
        # stop after the committed reboot checkpoint preserves the selected image.
        return (
            is_pending(record)
            and record['executor_id'] == executor
            and record['fallback'] == running
            and (not successful_stop or record['phase'] == 'staging' or record['error'] is not None)
        )

    if owned(load(value)):
        # A rejecting competitor may hold the lock briefly after the staging
        # worker exits. Recheck the record under lock before restoring anything.
        with operation_lock(wait=True):
            record = load(value)
            if owned(record):
                close_failed_stage(value, record)


def request(data: bytes) -> dict:
    """Authorize the socket peer and process its image operation request."""
    require(
        isinstance(data, bytes) and 0 < len(data) <= MAX_REQUEST_BYTES and data.endswith(b'\n'),
        'Invalid image request.',
    )
    try:
        value = json.loads(data, object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError):
        msg = 'Invalid image request.'
        raise ReleaseError(msg) from None
    require(
        isinstance(value, dict)
        and type(value.get('schema')) is int
        and value['schema'] == 1
        and (
            (set(value) == {'schema', 'action'} and value['action'] == 'status')
            or (
                set(value) == {'schema', 'action', 'digest'}
                and value['action'] == 'trigger'
                and isinstance(value['digest'], str)
                and re.fullmatch(r'[0-9a-f]{64}', value['digest'])
            )
        ),
        'Unsupported image request.',
    )
    return value


def serve(connection: SocketType, installed_path: Path = INSTALLED) -> None:
    """Serve image operation requests on the inherited socket."""
    value = policy(installed_path)
    _, uid, _ = struct.unpack(
        '3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    require(
        uid == pwd.getpwnam(value['operator']).pw_uid, 'Caller is not the installed image operator.'
    )
    connection.settimeout(10)
    data = bytearray()
    while not data.endswith(b'\n'):
        block = connection.recv(513 - len(data))
        require(block and len(data) + len(block) <= MAX_REQUEST_BYTES, 'Invalid image request.')
        data.extend(block)
    selected = request(bytes(data))
    if selected['action'] == 'trigger':
        result = trigger(selected['digest'], installed_path)
    else:
        result = {
            'schema': 1,
            'operation': load(value),
            'accepted': visible_accepted(value),
            'recovery': recovery_information(value),
        }
    # Disconnecting after an authorized trigger does not cancel the update.
    with suppress(OSError, TimeoutError):
        connection.sendall(canonical({'ok': True, 'result': result}))


def _serve_request() -> int:
    require(os.geteuid() == 0, 'Image executor requires system service authority.')
    with socket.socket(fileno=0) as connection:
        try:
            serve(connection)
        except ReleaseError as error:
            connection.sendall(canonical({'ok': False, 'error': str(error)}))
            return 1
        except (OSError, ValueError, KeyError):
            connection.sendall(canonical({'ok': False, 'error': 'image-operation-rejected'}))
            return 1
    return 0


def exchange(selected: dict) -> dict:
    """Submit a fixed operation and return only a successful executor result."""
    encoded = canonical(selected)
    request(encoded)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(1200)
        connection.connect(SOCKET)
        connection.sendall(encoded)
        with connection.makefile('rb') as stream:
            response = stream.readline(32769)
        require(0 < len(response) <= MAX_RESPONSE_BYTES, 'Invalid image executor response.')
        result = json.loads(response, object_pairs_hook=unique)
        if result.get('ok') is not True:
            message = result.get('error')
            require(
                isinstance(message, str)
                and 0 < len(message) <= MAX_MESSAGE_LENGTH
                and all(' ' <= c <= '~' for c in message),
                'Invalid image executor response.',
            )
            raise ReleaseError(message)
        return result['result']


def _arguments(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('status', help='show the accepted deployment and last operation')
    for action, description in (
        ('inspect', 'verify the uploaded update without staging or rebooting'),
        ('upgrade', 'verify the uploaded update and request an A/B upgrade and reboot'),
    ):
        parser_action = commands.add_parser(action, help=description)
        parser_action.add_argument(
            '--passphrase-stdin',
            action='store_true',
            help='read one release passphrase from a private pipe',
        )
        if action == 'upgrade':
            parser_action.add_argument(
                '--yes', action='store_true', help='approve installation and reboot'
            )

    commands.add_parser('trigger').add_argument('digest')
    commands.add_parser('serve', help=argparse.SUPPRESS)
    commands.add_parser('complete', help=argparse.SUPPRESS)
    commands.add_parser('fallback', help=argparse.SUPPRESS)
    commands.add_parser('cancel-request', help=argparse.SUPPRESS)
    return parser.parse_args(arguments)


def _service_action(action: str, fallback: Callable | None) -> None:
    require(os.geteuid() == 0, 'Image completion requires system service authority.')
    if action == 'complete':
        complete(fallback=fallback)
    elif action == 'fallback' and os.environ.get('SERVICE_RESULT') != 'success':
        fallback_boot(fallback=fallback)
    elif action == 'cancel-request':
        cancel_request()


def main(arguments: Sequence[str] | None = None, *, fallback: Callable | None = None) -> int:
    """Submit the requested image operation and report its public result."""
    args = _arguments(arguments)
    try:
        if args.action in ('inspect', 'upgrade'):
            upgrade.run(policy(), args, exchange)
            return 0
        if args.action == 'serve':
            return _serve_request()
        if args.action in ('complete', 'fallback', 'cancel-request'):
            _service_action(args.action, fallback)
        else:
            selected = {'schema': 1, 'action': args.action}
            if args.action == 'trigger':
                selected['digest'] = args.digest
            result = exchange(selected)
            sys.stdout.write(json.dumps(result, sort_keys=True) + '\n')
    except ReleaseError as error:
        sys.stderr.write(str(error) + '\n')
        return 1
    except (EOFError, KeyboardInterrupt):
        sys.stderr.write('Interrupted. Check lanrith-image status before retrying.\n')
        return 1
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        sys.stderr.write(
            'Image operation failed; inspect operator status and system diagnostics.\n'
        )
        return 1
    return 0
