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
from collections.abc import Callable
from pathlib import Path

from lanrith.contracts.release import release
from lanrith.runtime.recovery import console_auth

MAX_MENU_COMMAND_BYTES = 32
GUIDANCE = (
    'Use the bootloader menu on the firmware console for manual recovery, '
    'or boot independently signed recovery media on its prepared terminal.\n'
)


POLICY = Path('/usr/share/lanrith/failure-console.json')
CREDENTIAL = Path('/usr/share/lanrith/failure-console.hash')


def predecessor() -> dict:
    """Recheck the signed candidate, accepted selector, ESP and predecessor UKI."""
    subprocess.run(
        ['/usr/bin/systemctl', 'start', 'lanrith-bound-predecessor.service'],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=60,
    )
    identity = json.loads(
        console_auth.protected_file(
            Path('/usr/share/lanrith/initrd-failure.json'), 65536, private=False
        )
    )
    if identity.get('image_contract', {}).get('recovery') == {'mode': 'local-v1'}:
        return json.loads(
            console_auth.protected_file(
                Path('/run/lanrith-verified-default.json'), 4096, private=True
            )
        )
    return identity['fallback_binding']['release']


def unavailable_reason() -> str | None:
    """Offer reboot only while the signed predecessor is available."""
    try:
        predecessor()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, release.ReleaseError):
        return 'No verified accepted predecessor is available.'
    return None


def select_bound(confirm: Callable[[int, str], str | None]) -> dict:
    """Confirm returning to the already accepted persistent boot entry."""
    bound = predecessor()
    sequence = bound['sequence']
    release.require(
        confirm(sequence, bound['uki_sha256']) == str(sequence),
        'Fallback selection was not confirmed.',
    )
    return {
        'sequence': sequence,
        'digest': bound['uki_sha256'],
        'default_changed': False,
        'automatic_reboot': False,
    }


def reboot_selected(selection: dict) -> None:
    """Recheck the operator's choice immediately before requesting reboot."""
    bound = predecessor()
    release.require(
        selection['sequence'] == bound['sequence'] and selection['digest'] == bound['uki_sha256'],
        'Fallback selector changed.',
    )
    subprocess.run(['/usr/bin/systemctl', '--force', 'reboot'], check=True, timeout=30)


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
        write('Fallback selected once. Use reboot to return to the accepted entry.\n')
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
                write('Accepted predecessor confirmed.\n')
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
    value = json.loads(
        console_auth.protected_file(POLICY, 4096, private=False),
        object_pairs_hook=release.unique,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid JSON number.')),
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
    stored = console_auth.protected_file(CREDENTIAL, 512, private=True).decode('ascii')
    release.require(
        console_auth.HASH.fullmatch(stored) is not None, 'Failure credential is invalid.'
    )
    for _ in range(3):
        secret = console_auth.secret_from_tty(sys.stdin.buffer, sys.stdout)
        try:
            admitted = console_auth.verify_secret(secret, stored)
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
                select=select_bound,
                reboot=reboot_selected,
                eligibility=unavailable_reason,
            )
            return 0
        sys.stdout.write('Authentication failed.\n')
        sys.stdout.flush()
    sys.stdout.write('Recovery session closed.\n')
    return 1
