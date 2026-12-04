"""Authenticated fixed-command serial menu for a failed signed initrd.

Automatic and manually selected fallback use the same signed image and state
checks. The menu grants no shell or arbitrary command execution.
"""

import json
import os
import re
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from lanrith.contracts.release import release
from lanrith.runtime.factory import factory
from lanrith.runtime.factory.factory import automatic_fallback
from lanrith.runtime.recovery import recovery_console, recovery_select

MAX_MENU_COMMAND_BYTES = 32
GUIDANCE = (
    'Use the bootloader menu on the firmware console for manual recovery, '
    'or boot independently signed recovery media on its prepared terminal.\n'
)


POLICY = Path('/usr/share/lanrith/failure-console.json')
CREDENTIAL = Path('/usr/share/lanrith/failure-console.hash')


def wait_for_reboot() -> None:
    """Do not admit a competing selection after a successful reboot request."""
    while True:
        time.sleep(60)


def policy(value: dict) -> dict:
    """Read and validate the installed failure console policy."""
    release.require(
        isinstance(value, dict)
        and set(value) == {'schema', 'tty'}
        and type(value['schema']) is int
        and value['schema'] == 1
        and isinstance(value['tty'], str)
        and recovery_console.TERMINAL.fullmatch(value['tty']),
        'Invalid failure console policy.',
    )
    return value


def _select_once(
    selected: dict | None,
    select: Callable[[Callable[[int, str], str | None]], dict],
    read_command: Callable[[], str | None],
    write: Callable[[str], object],
    eligibility: Callable[[], str | None],
) -> dict | None:
    if selected:
        write('Fallback already selected. Use reboot or exit.\n')
        return selected
    reason = eligibility()
    if reason:
        write(reason + ' ' + GUIDANCE)
        return selected
    try:

        def confirm(sequence: int, digest: str) -> str | None:
            release.require(
                type(sequence) is int
                and 1 <= sequence <= release.MAX_DEPLOYMENT_SEQUENCE
                and isinstance(digest, str)
                and re.fullmatch(r'[0-9a-f]{64}', digest),
                'Invalid fallback confirmation.',
            )
            write('Select deployment ' + str(sequence) + ' once. Image SHA-256: ' + digest + '\n')
            write('Type the deployment number to confirm: ')
            return read_command()

        result = select(confirm)
        release.require(
            isinstance(result, dict)
            and type(result.get('sequence')) is int
            and result.get('default_changed') is False
            and result.get('automatic_reboot') is False,
            'Invalid fallback selection result.',
        )
        selected = result
        write('Fallback selected once. Use reboot to start it.\n')
    except (
        release.ReleaseError,
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
    ):
        selected = None
        write('Fallback selection failed. Check the recovery state before rebooting.\n')
    return selected


def _request_reboot(
    selected: dict | None, reboot: Callable[[dict], object], write: Callable[[str], object]
) -> bool:
    if not selected:
        write('Select a fallback in this session before rebooting.\n')
        return False
    write('Requesting reboot to the selected fallback.\n')
    try:
        reboot(selected)
    except (
        release.ReleaseError,
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
    ):
        write('Reboot request failed. The one-shot selection may still be pending.\n')
        return False
    return True


def fixed_menu(
    *,
    read_command: Callable[[], str | None],
    write: Callable[[str], object],
    select: Callable[[Callable[[int, str], str | None]], dict],
    reboot: Callable[[dict], object],
    eligibility: Callable[[], str | None],
) -> None:
    """Provide fixed status, confirmed fallback selection and explicit reboot."""
    selected = None
    reason = eligibility()
    if reason:
        write('Failure recovery: status, exit.\n' + reason + ' ' + GUIDANCE)
    else:
        write('Failure recovery: status, fallback, reboot, exit. No shell is available.\n')
    for _ in range(32):
        command = read_command()
        if not isinstance(command, str) or len(command) > MAX_MENU_COMMAND_BYTES:
            write('Invalid command.\n')
            return
        if command == 'exit':
            return
        if command == 'status':
            if selected:
                write('One-shot fallback selected.\n')
            else:
                reason = eligibility()
                write(
                    reason + ' ' + GUIDANCE
                    if reason
                    else 'Use fallback to verify the bound previous release.\n'
                )
        elif command == 'fallback':
            selected = _select_once(selected, select, read_command, write, eligibility)
        elif command == 'reboot':
            if _request_reboot(selected, reboot, write):
                return
        else:
            write('Unknown command.\n')
    write('Session limit reached.\n')


def main() -> int:
    """Authenticate the serial operator before offering recovery from an initrd failure."""
    release.require(
        os.geteuid() == 0 and Path('/etc/initrd-release').is_file(),
        'Failure console requires the signed initrd.',
    )
    factory.secure_boot()
    if automatic_fallback():
        return wait_for_reboot()
    value = policy(
        json.loads(
            recovery_console.protected_file(POLICY, 4096, private=False),
            object_pairs_hook=release.unique,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid JSON number.')),
        )
    )
    tty = Path('/dev') / value['tty']
    identity = tty.stat()
    release.require(
        stat.S_ISCHR(identity.st_mode)
        and sys.stdin.isatty()
        and sys.stdout.isatty()
        and os.fstat(sys.stdin.fileno()).st_rdev == identity.st_rdev
        and os.fstat(sys.stdout.fileno()).st_rdev == identity.st_rdev,
        'Failure console requires the configured physical terminal.',
    )
    stored = recovery_console.protected_file(CREDENTIAL, 512, private=True).decode('ascii')
    release.require(
        recovery_console.HASH.fullmatch(stored) is not None, 'Failure credential is invalid.'
    )
    for _ in range(3):
        secret = recovery_console.secret_from_tty(sys.stdin.buffer, sys.stdout)
        try:
            admitted = recovery_console.verify_secret(secret, stored)
        finally:
            for index in range(len(secret)):
                secret[index] = 0
        if admitted:

            def read_command() -> str | None:
                sys.stdout.write('failure-recovery> ')
                sys.stdout.flush()
                line = sys.stdin.readline(34)
                return line.rstrip('\r\n') if line.endswith('\n') else None

            fixed_menu(
                read_command=read_command,
                write=sys.stdout.write,
                select=lambda confirm: recovery_select.select_bound(confirm=confirm),
                reboot=recovery_select.reboot_selected,
                eligibility=recovery_select.unavailable_reason,
            )
            return 0
        sys.stdout.write('Authentication failed.\n')
        sys.stdout.flush()
    sys.stdout.write('Recovery session closed.\n')
    return 1
