"""Inspect installed state, enroll recovery and select a verified fallback."""

import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Sequence
from contextlib import nullcontext
from pathlib import Path
from types import FrameType
from typing import Never

from lanrith.compiler.update.transfers import layout_limits
from lanrith.contracts.release import release
from lanrith.contracts.release.release import (
    ReleaseError,
    canonical,
    read,
    require,
)
from lanrith.runtime.boot.device import secure_boot, verified_root
from lanrith.runtime.factory.deadline import (
    BOOT_SECONDS,
    OPERATOR_SECONDS,
    extend_startup,
    input_deadline,
)
from lanrith.runtime.factory.factory_console import Consoles, require_physical_input
from lanrith.runtime.recovery.token_inspection import enrollment_tokens
from lanrith.runtime.update import state_contract
from lanrith.runtime.update.update import (
    GUIDS,
    command,
    geometry,
)
from tests.support.legacy import (
    early_failure,
    early_unlock,
    legacy_slots,
    recovery_enrollment,
    tpm_migration,
)

__all__ = ['secure_boot']

MAX_LUKS_KEYSLOTS = 32


VAR_GUID = '4d21b016-b534-45c2-a9fb-5c16e091fd2d'


def slot_report(installed: dict, rows: Sequence[dict], active: set[int]) -> dict:
    """Report active slot capacity and whether the standby slot can accept an image."""
    limits = installed.get('payload_limits') or layout_limits(installed['storage'])
    standby = {'short': [], 'busy': [], 'ambiguous': []}
    active_short = []
    for role, guid in GUIDS.items():
        candidates = [row for row in rows if row['type'].lower() == guid]
        current = [row for row in candidates if row['label'] == installed['active_labels'][role]]
        require(
            len(current) == 1 and (role == 'verity-sig' or current[0]['number'] in active),
            'The active slot does not match the mounted verified root.',
        )
        if current[0]['size'] < limits[role]:
            active_short.append(role)
        other = [row for row in candidates if row is not current[0]]
        if len(other) != 1:
            standby['ambiguous'].append(role)
            continue
        if other[0]['size'] < limits[role]:
            standby['short'].append(role)
        if other[0]['mounted'] or other[0]['number'] in active:
            standby['busy'].append(role)
    standby['available'] = not any(standby.values())
    return {'active_verified': True, 'active_short': active_short, 'standby': standby}


def inspect_state(installed: dict, root: str) -> tuple:
    """Inspect the verified root, state partition and LUKS metadata together."""
    disk, active = verified_root(root)
    rows = geometry(disk)
    report = slot_report(installed, rows, active)
    var = [row for row in rows if row['type'].lower() == VAR_GUID]
    require(len(var) == 1 and var[0]['label'] == 'var', 'The state volume is absent or ambiguous.')
    # Use the verified disk's partition number; global label symlinks are not authority.
    device = var[0]['device']
    command(['cryptsetup', 'isLuks', device])
    source = command(
        ['findmnt', '--noheadings', '--output', 'SOURCE', str(Path(root) / 'var')]
    ).strip()
    require(
        source.startswith(('/dev/mapper/', '/dev/dm-')),
        'Persistent state is not mounted through encryption.',
    )
    status = command(['cryptsetup', 'status', source])
    backing = re.findall(r'^\s*device:\s+(\S+)\s*$', status, re.MULTILINE)
    require(
        len(backing) == 1 and Path(backing[0]).resolve() == Path(device).resolve(),
        'Mounted state is not backed by the selected encrypted partition.',
    )
    luks = json.loads(command(['cryptsetup', 'luksDump', '--dump-json-metadata', device]))
    return disk, var[0], luks, report


def state_metadata(installed: dict, *, root: str = '/') -> tuple:
    """Return the disk, state device and LUKS metadata for the installed root."""
    disk, state, luks, _ = inspect_state(installed, root)
    return disk, state['device'], luks


def state_tokens(installed: dict, luks: dict) -> list:
    """Resolve the state tokens admitted by the installed enrollment or migration policy."""
    if 'tpm_transition' in installed:
        tpm_migration.classify(installed, luks)
        return [item['type'] for item in luks['tokens'].values()]
    return enrollment_tokens(
        luks,
        tpm_required=installed['boot'].get('tpm', 'required') == 'required',
        policy=installed.get('tpm_policy'),
    )


def initialize(installed: dict, *, root: str = '/') -> tuple:
    """Verify the installed slots and state enrollment and publish the health observation."""
    started = time.monotonic_ns()
    _, state, luks, report = inspect_state(installed, root)
    tokens = state_tokens(installed, luks)
    if 'tpm_policy' in installed and root == '/':
        early_unlock.observation(installed)
    if installed.get('tpm_transition', {}).get('phase') == 'enforce':
        enrollment_tokens(luks, tpm_required=True, policy=installed['tpm_policy'])
    directory = Path(root) / installed['state_directory'].lstrip('/')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root == '/' and 'image_contract' in installed:
        state_contract.remember(installed)
    legacy_slots.remember_marker(directory, state)
    if root == '/':
        try:
            legacy_slots.write_health(installed, report, started)
        except (OSError, ValueError):
            # The active root and state were verified. Operators still get the
            # observed roles in the journal if runtime status is unavailable.
            sys.stderr.write(
                ('Could not publish verified slot health: ' + json.dumps(report, sort_keys=True))
                + '\n'
            )
        else:
            if not report['standby']['available'] or report['active_short']:
                sys.stderr.write(
                    ('Verified slot capacity and use: ' + json.dumps(report, sort_keys=True)) + '\n'
                )
    return state['device'], tokens


def recovery(installed: dict, *, root: str = '/', verification_only: bool = False) -> None:
    """Run recovery enrollment on the selected physical console."""
    require(os.geteuid() == 0, 'Recovery enrollment requires root.')
    with Consoles(installed) as console:
        console.write('An offline state recovery key must be recorded before startup can finish.\n')
        in_factory = root == '/sysroot'
        if in_factory:
            extend_startup(OPERATOR_SECONDS)
            console.write(
                'You have 15 minutes to finish enrollment. Reboot from the installed disk to '
                'retry.\n'
            )
        with input_deadline() if in_factory else nullcontext():
            console.private(
                lambda: enroll_recovery(installed, root=root, verification_only=verification_only)
            )
        if in_factory:
            extend_startup(BOOT_SECONDS)


def enroll_recovery(installed: dict, *, root: str = '/', verification_only: bool = False) -> None:
    """Enroll or verify the recovery key for the installed state volume."""
    if 'tpm_policy' in installed:
        early_unlock.in_initrd()
        require(
            root == '/sysroot', 'Measured recovery enrollment requires the verified initrd root.'
        )
    require_physical_input(installed)
    if verification_only and 'tpm_transition' in installed:
        # This runs before migration can change the header or initialize the new image.
        _, device, _ = state_metadata(installed, root=root)
    else:
        device, _ = initialize(installed, root=root)
    directory = Path(root) / installed['state_directory'].lstrip('/')
    recovery_enrollment.enroll(installed, device, directory, verification_only=verification_only)


FALLBACK_DEADLINE_SECONDS = 900
ATTEMPT_DIRECTORY = Path('/run')
FAILURE_IDENTITY = Path('/usr/share/lanrith/initrd-failure.json')


def read_failure_identity() -> dict:
    """Read and validate the boot failure identity supplied by the initrd."""
    return early_failure.failure_identity(
        json.loads(read(FAILURE_IDENTITY, 65536), object_pairs_hook=release.unique)
    )


def reserve_fallback_attempt(identity: dict) -> None:
    """Reserve one fallback attempt for the recorded failure identity."""
    require(
        os.geteuid() == 0 and Path('/etc/initrd-release').is_file(),
        'Automatic fallback requires the initrd.',
    )
    info = ATTEMPT_DIRECTORY.lstat()
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
        'Unsafe initrd runtime directory.',
    )
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    require(
        re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot),
        'Invalid kernel boot identity.',
    )
    digest = hashlib.sha256(canonical(identity)).hexdigest()
    mark = ATTEMPT_DIRECTORY / f'lanrith-fallback-{boot}-{digest}'
    # An interrupted, overlapping or completed attempt has spent the budget.
    # The marker is never read as evidence that a boot is safe.
    try:
        descriptor = os.open(mark, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        msg = 'Automatic fallback was already attempted during this boot.'
        raise early_failure.FallbackUnavailableError(msg) from None
    with os.fdopen(descriptor, 'w') as stream:
        stream.write(str(time.monotonic_ns()) + '\n')


def bounded_fallback(identity: dict) -> None:
    """Limit emergency verification; a timed-out attempt must hold for recovery.

    This bounds interruptible userspace work. An uninterruptible kernel I/O
    stall still needs an independently qualified hardware watchdog.
    """
    early_failure.require_fallback_policy(identity)

    require(
        signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
        'Fallback cannot replace an existing process timer.',
    )
    previous = signal.getsignal(signal.SIGALRM)

    def expired(_signum: int, _frame: FrameType | None) -> Never:
        msg = 'Fallback verification deadline exceeded.'
        raise TimeoutError(msg)

    signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(
            signal.ITIMER_REAL, identity.get('fallback_timeout_seconds', FALLBACK_DEADLINE_SECONDS)
        )
        reserve_fallback_attempt(identity)
        early_failure.failed_boot(identity)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def fallback_diagnostic(error: BaseException) -> str:
    """Return a bounded failure location without exception text or runtime values."""
    categories = (
        (ReleaseError, 'verification'),
        (OSError, 'os'),
        (ValueError, 'value'),
        (KeyError, 'key'),
        (subprocess.SubprocessError, 'subprocess'),
    )
    category = next((name for kind, name in categories if isinstance(error, kind)), 'other')
    trusted = {
        'early_failure.py',
        'repair.py',
        'update.py',
        'release.py',
        'factory.py',
        'tpm_migration.py',
        'measured_boot.py',
    }
    location = 'unknown'
    trace = error.__traceback__
    while trace is not None:
        code = trace.tb_frame.f_code
        module = Path(code.co_filename).name
        if (
            module in trusted
            and not (module == 'release.py' and code.co_name == 'require')
            and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', code.co_name)
        ):
            location = f'{module}:{code.co_name}:{trace.tb_lineno}'
        trace = trace.tb_next
    return f'Automatic fallback diagnostic: {category} {location}'


def automatic_fallback() -> bool:
    """Attempt bounded automatic fallback and report whether it was initiated."""
    try:
        bounded_fallback(read_failure_identity())
    except (ReleaseError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        try:
            if isinstance(error, early_failure.FallbackUnavailableError):
                sys.stdout.write(str(error) + '\n')
                sys.stdout.flush()
            else:
                sys.stdout.write(
                    ('Automatic fallback verification failed.\n' + fallback_diagnostic(error))
                    + '\n'
                )
                sys.stdout.flush()
        except OSError:
            pass
        return False
    return True
