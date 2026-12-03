"""Authenticated offline recovery console with explicitly bound operations."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
import termios
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

from lanrith.contracts.release import release
from lanrith.runtime.factory import factory
from lanrith.runtime.recovery import recovery_inputs
from lanrith.runtime.update import repair, update

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import ModuleType
    from typing import BinaryIO, Protocol, TextIO, Unpack

    ReadKey = Callable[[], bytearray]
    Restore = Callable[[dict, str, bytearray, Callable[[str, str], str | dict[str, str]]], dict]

    class RepairSlot(Protocol):
        """Repair the selected slot after confirming its sequence and manifest digest."""

        def __call__(
            self, value: dict, secret: bytearray, *, confirm: Callable[[int, str], str | None]
        ) -> dict:
            """Return the result of the authorized slot repair."""
            ...


class MenuOperations(TypedDict, total=False):
    """Optional recovery operations supplied by the qualified image."""

    read_state_key: ReadKey | None
    inspect_state: Callable[[dict, bytearray], str | None] | None
    read_restore_key: ReadKey | None
    restore: Restore | None
    read_backup_key: ReadKey | None
    backup: Callable[[dict, bytearray], dict] | None
    read_repair_key: ReadKey | None
    repair_slot: RepairSlot | None
    reenroll: Callable[[dict, bytearray], object] | None
    firmware_preflight: Callable[[dict], object] | None


MAX_PASSPHRASE_BYTES = 512
MAX_PASSPHRASE_LINE_BYTES = 513
MAX_MENU_COMMAND_BYTES = 82


POLICY = Path('/usr/share/lanrith/recovery-console.json')
CREDENTIAL = Path('/usr/share/lanrith/recovery-console.hash')
RELEASE = Path('/run/lanrith/recovery/release')
ESP = Path('/run/lanrith/recovery/esp')
CERTIFICATE = Path('/sysroot/usr/share/lanrith/owner.crt')
HASH = re.compile(r'scrypt:32768:8:1:([0-9a-f]{32}):([0-9a-f]{64})\n?\Z')


TERMINAL = re.compile(r'(?:tty(?:S|AMA|USB|ACM)|hvc)[0-9]{1,3}')


def require_build_terminal(tty: str) -> None:
    """Validate the configured recovery terminal during image assembly."""
    if not isinstance(tty, str) or not TERMINAL.fullmatch(tty):
        label = (
            tty if isinstance(tty, str) and re.fullmatch(r'[A-Za-z0-9]{1,32}', tty) else '<invalid>'
        )
        msg = (
            f'hardware.boot.recovery_console={label} cannot host authenticated recovery. '
            'Select a serial (ttyS, ttyAMA, ttyUSB) or hypervisor (hvc) terminal with a 1-3 '
            'digit number.'
        )
        raise release.ReleaseError(msg)


def policy(value: dict) -> dict:
    """Validate the terminal, image, disk and allowed operations for the recovery console."""
    required = {'schema', 'tty', 'image_id', 'disk_by_id'}
    release.require(
        isinstance(value, dict)
        and required <= set(value)
        and set(value)
        <= required
        | {'state_uuid', 'offline_inputs', 'offline_backup', 'operations', 'firmware_transition'}
        and type(value['schema']) is int
        and value['schema'] == 1
        and isinstance(value['tty'], str)
        and TERMINAL.fullmatch(value['tty'])
        and isinstance(value['image_id'], str)
        and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', value['image_id'])
        and isinstance(value['disk_by_id'], str)
        and re.fullmatch(r'/dev/disk/by-id/[A-Za-z0-9_.:+-]{1,180}', value['disk_by_id'])
        and value['disk_by_id'].rsplit('/', 1)[-1] not in ('.', '..')
        and not re.search(r'-part[0-9]+$', value['disk_by_id']),
        'Invalid recovery console policy.',
    )
    if 'state_uuid' in value:
        release.require(
            isinstance(value['state_uuid'], str) and re.fullmatch(update.UUID, value['state_uuid']),
            'Invalid recovery state binding.',
        )
    if 'offline_inputs' in value:
        inputs = value['offline_inputs']
        release.require(
            isinstance(inputs, dict)
            and set(inputs) == {'release_disk_by_id', 'release_partition_uuid', 'target_esp_uuid'}
            and isinstance(inputs['release_disk_by_id'], str)
            and re.fullmatch(
                r'/dev/disk/by-id/[A-Za-z0-9_.:+-]{1,180}', inputs['release_disk_by_id']
            )
            and inputs['release_disk_by_id'].rsplit('/', 1)[-1] not in ('.', '..')
            and not re.search(r'-part[0-9]+$', inputs['release_disk_by_id'])
            and inputs['release_disk_by_id'] != value['disk_by_id']
            and all(
                isinstance(inputs[name], str) and re.fullmatch(update.UUID, inputs[name])
                for name in ('release_partition_uuid', 'target_esp_uuid')
            )
            and inputs['release_partition_uuid'] != inputs['target_esp_uuid'],
            'Invalid offline recovery input binding.',
        )
    if 'offline_backup' in value:
        from lanrith.runtime.recovery import recovery_backup_preflight

        binding = recovery_backup_preflight.policy(value['offline_backup'])
        release.require(
            'state_uuid' in value
            and binding['state_uuid'] == value['state_uuid']
            and binding['target_disk_by_id'] == value['disk_by_id'],
            'Offline backup differs from the recovery target.',
        )
    if 'firmware_transition' in value:
        from lanrith.runtime.recovery import firmware_recovery

        firmware_recovery.validate(value['firmware_transition'])
        release.require(
            'state_uuid' in value
            and isinstance(value.get('operations'), list)
            and 'reenroll-tpm' in value['operations'],
            'Firmware maintenance requires a bound state volume and operation.',
        )
    if 'operations' in value:
        operations = value['operations']
        release.require(
            isinstance(operations, list)
            and operations
            and operations
            == [
                name
                for name in ('repair', 'backup', 'restore', 'reenroll-tpm')
                if name in operations
            ]
            and (not ({'backup', 'restore'} & set(operations)) or 'offline_backup' in value)
            and ('reenroll-tpm' not in operations or 'firmware_transition' in value)
            and (
                'repair' not in operations or ('state_uuid' in value and 'offline_inputs' in value)
            ),
            'Invalid recovery write operations.',
        )
    return value


def protected_file(path: Path, maximum: int, *, private: bool) -> bytes:
    """Read a bounded root-owned file with the requested privacy checks."""
    info = path.lstat()
    release.require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and info.st_nlink == 1
        and not info.st_mode & (0o077 if private else 0o022),
        'Unsafe recovery console input.',
    )
    return release.read(path, maximum)


def verify_secret(secret: bytes | bytearray, stored: str) -> bool:
    """Compare the supplied recovery passphrase with the stored scrypt digest."""
    match = HASH.fullmatch(stored)
    if (
        match is None
        or not isinstance(secret, bytearray)
        or not 1 <= len(secret) <= MAX_PASSPHRASE_BYTES
        or b'\0' in secret
    ):
        return False
    try:
        actual = hashlib.scrypt(
            secret,
            salt=bytes.fromhex(match[1]),
            n=32768,
            r=8,
            p=1,
            dklen=32,
            maxmem=64 * 1024 * 1024,
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(actual, bytes.fromhex(match[2]))


def secret_from_tty(
    stream: BinaryIO, output: TextIO, *, prompt: str = 'Recovery passphrase: '
) -> bytearray:
    """Read a bounded secret with echo disabled; never log or pass it as an argument."""
    descriptor = stream.fileno()
    saved = termios.tcgetattr(descriptor)
    changed = list(saved)
    changed[3] &= ~termios.ECHO
    try:
        termios.tcsetattr(descriptor, termios.TCSAFLUSH, changed)
        release.require(
            prompt in ('Recovery passphrase: ', 'Offline recovery key: '),
            'Invalid recovery prompt.',
        )
        output.write(prompt)
        output.flush()
        data = stream.readline(514)
    finally:
        termios.tcsetattr(descriptor, termios.TCSAFLUSH, saved)
        output.write('\n')
        output.flush()
    if (
        not isinstance(data, bytes)
        or not data.endswith(b'\n')
        or len(data) > MAX_PASSPHRASE_LINE_BYTES
    ):
        return bytearray()
    return bytearray(data.rstrip(b'\r\n'))


def _restore_confirmation(
    selected_id: str,
    value: dict,
    read_command: Callable[[], str],
    write: Callable[[str], object],
) -> Callable[[str, str], str | dict[str, str]]:
    def confirm(backup_id: str, measurement: str) -> str | dict[str, str]:
        release.require(
            backup_id == selected_id
            and isinstance(measurement, str)
            and re.fullmatch(r'[0-9a-f]{64}', measurement),
            'Invalid recovery confirmation.',
        )
        write(
            'Restoring '
            + backup_id
            + ' replaces encrypted state. Backup measurement: '
            + measurement
            + '\n'
        )
        if 'operations' in value:
            write('Enter the SHA-256 from your separately stored backup receipt: ')
            expected = read_command()
            release.require(expected == measurement, 'Backup receipt differs.')
        write('Type the backup ID to confirm: ')
        selected = read_command()
        return (
            {'backup_id': selected, 'measurement_sha256': expected}
            if 'operations' in value
            else selected
        )

    return confirm


_OPERATION_ERRORS = (
    release.ReleaseError,
    OSError,
    ValueError,
    KeyError,
    subprocess.SubprocessError,
)


# These are fixed internal messages, never command output or
# credential data. All other failures remain generic.
_STATE_INSPECTION_ERRORS = {
    'Recovery key operation failed.': 'key or volume',
    'Update command failed: mount': 'read-only filesystem mount',
    'Recovery state cannot be on the recovery boot disk.': 'target disk',
    'Encrypted recovery state is absent, ambiguous or in use.': 'target state',
    'Recovery state belongs to another encrypted volume.': 'state identity',
    'Recovery state geometry differs from GPT.': 'target geometry',
    'Recovery GPT geometry is invalid.': 'target geometry',
    'Recovery GPT extents overlap or repeat.': 'target geometry',
    'Recovery GPT exceeds the selected disk.': 'target geometry',
    'Recovery backing device is not read-only.': 'read-only backing',
    'Recovered state device is not read-only.': 'read-only mapping',
    'Recovery read-only device missing.': 'read-only device missing',
    'Recovery read-only device denied.': 'read-only device denied',
    'Recovery read-only check unavailable.': 'read-only device unavailable',
    'Recovery read-only check failed.': 'read-only device check',
    'Recovery device is not read-only.': 'read-only device check',
    'Update command failed: dmsetup': 'read-only mapping',
    'Update command failed: blockdev': 'read-only device check',
    'Update command failed: cryptsetup': 'encrypted metadata',
    'Update command failed: udevadm': 'device discovery',
    'Factory and boot checks require a read-only root.': 'recovery boot root',
    'Root is not a block-device mapping.': 'recovery boot root',
    'Root is not a device-mapper verified filesystem.': 'recovery boot root',
    'dm-verity root status is not valid.': 'recovery boot root',
    'Verified root does not identify one physical/virtual disk.': 'recovery boot root',
}


def _clear_secret(secret: bytearray) -> None:
    if isinstance(secret, bytearray):
        for index in range(len(secret)):
            secret[index] = 0


@dataclass
class _Menu:
    value: dict
    read_command: Callable[[], str | None]
    write: Callable[[str], object]

    def _inspect(self, inspect: Callable[[dict], dict]) -> None:
        try:
            result = inspect(self.value)
            release.require(
                isinstance(result, dict)
                and result.get('authorized_to_boot') is False
                and type(result.get('deployment_sequence')) is int
                and 1 <= result['deployment_sequence'] <= release.MAX_DEPLOYMENT_SEQUENCE,
                'Invalid recovery inspection result.',
            )
            self.write(
                'Signed slot inspection passed for deployment '
                + str(result['deployment_sequence'])
                + '. Boot compatibility is not established.\n'
            )
        except _OPERATION_ERRORS:
            self.write(
                'Slot inspection failed. Check the offline release, disk, and read-only ESP.\n'
            )

    def _inspect_state(
        self, read_state_key: ReadKey, inspect_state: Callable[[dict, bytearray], str | None]
    ) -> None:
        secret = read_state_key()
        try:
            inventory = inspect_state(self.value, secret)
            release.require(
                inventory in ('available', 'missing'), 'Invalid retained inventory observation.'
            )
            self.write('Encrypted state opened read-only. Retained inventory ' + inventory + '.\n')
        except release.ReleaseError as error:
            detail = _STATE_INSPECTION_ERRORS.get(str(error))
            self.write('State inspection failed' + (' (' + detail + ')' if detail else '') + '.\n')
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            self.write('State inspection failed.\n')
        finally:
            _clear_secret(secret)

    def _confirm_repair(self, sequence: int, digest: str) -> str | None:
        release.require(
            type(sequence) is int
            and 1 <= sequence <= release.MAX_DEPLOYMENT_SEQUENCE
            and isinstance(digest, str)
            and re.fullmatch(r'[0-9a-f]{64}', digest),
            'Invalid OS repair confirmation.',
        )
        self.write('Repair deployment ' + str(sequence) + '. Manifest SHA-256: ' + digest + '\n')
        self.write(
            'Encrypted state and the other OS slot are preserved. Type the deployment number: '
        )
        return self.read_command()

    def _repair(self, read_repair_key: ReadKey, repair_slot: RepairSlot) -> None:
        secret = read_repair_key()
        try:
            result = repair_slot(self.value, secret, confirm=self._confirm_repair)
            release.require(
                result.get('state_preserved') is True
                and result.get('authorized_to_boot') is False
                and type(result.get('deployment_sequence')) is int,
                'Invalid OS repair result.',
            )
            self.write(
                'OS slot repaired. Remove recovery media and select deployment '
                + str(result['deployment_sequence'])
                + ' in the boot menu.\n'
            )
        except _OPERATION_ERRORS:
            self.write(
                'OS slot repair failed. Encrypted state was preserved; retain the signed '
                'release for retry.\n'
            )
        finally:
            _clear_secret(secret)

    def _reenroll(
        self,
        read_state_key: ReadKey,
        firmware_preflight: Callable[[dict], object],
        reenroll: Callable[[dict, bytearray], object],
    ) -> None:
        try:
            firmware_preflight(self.value)
        except _OPERATION_ERRORS:
            self.write('The signed firmware destination is unavailable on this boot.\n')
            return
        self.write(
            'New SHA-256 PCR 7: '
            + self.value['firmware_transition']['pcr7_sha256']
            + '\nType REENROLL to authorize the bound TPM change: '
        )
        if self.read_command() != 'REENROLL':
            self.write('Firmware maintenance cancelled.\n')
            return
        secret = read_state_key()
        try:
            reenroll(self.value, secret)
            self.write('Firmware TPM enrollment verified. Cold boot the installed disk.\n')
        except _OPERATION_ERRORS:
            self.write(
                'Firmware TPM enrollment incomplete. Retain the offline key and recovery media.\n'
            )
        finally:
            _clear_secret(secret)

    def _backup(self, read_backup_key: ReadKey, backup: Callable[[dict, bytearray], dict]) -> None:
        binding = self.value['offline_backup']
        self.write(
            'Back up encrypted state from '
            + binding['target_disk_by_id']
            + ' to '
            + binding['backup_disk_by_id']
            + '. Type BACKUP to confirm: '
        )
        if self.read_command() != 'BACKUP':
            self.write('Backup cancelled.\n')
            return
        secret = read_backup_key()
        try:
            result = backup(self.value, secret)
            release.require(
                isinstance(result, dict)
                and result.get('authorized_to_restore') is False
                and isinstance(result.get('backup_id'), str)
                and re.fullmatch(r'backup-[0-9a-f]{32}', result['backup_id']),
                'Invalid backup result.',
            )
            self.write('Backup created: ' + result['backup_id'] + '.\n')
            if 'operations' in self.value:
                measurement = result.get('measurement_sha256')
                release.require(
                    isinstance(measurement, str) and re.fullmatch(r'[0-9a-f]{64}', measurement),
                    'Backup receipt is missing.',
                )
                self.write(
                    'Keep this receipt separately from the backup media. SHA-256: '
                    + measurement
                    + '\n'
                )
        except _OPERATION_ERRORS:
            self.write('Backup failed. Check the source and backup media before retrying.\n')
        finally:
            _clear_secret(secret)

    def _restore(self, read_restore_key: ReadKey, restore: Restore) -> None:
        self.write('Enter backup ID: ')
        name = self.read_command()
        if not isinstance(name, str) or re.fullmatch(r'backup-[0-9a-f]{32}', name) is None:
            self.write('Invalid backup ID.\n')
            return
        secret = read_restore_key()
        try:
            confirm = _restore_confirmation(name, self.value, self.read_command, self.write)
            result = restore(self.value, name, secret, confirm)
            release.require(
                isinstance(result, dict) and result.get('authorized_to_boot') is False,
                'Invalid restore result.',
            )
            self.write('Restore completed. Boot compatibility is not established.\n')
        except _OPERATION_ERRORS:
            self.write(
                'Restore failed. The backup was retained; check the target before retrying.\n'
            )
        finally:
            _clear_secret(secret)

    def handlers(
        self, inspect: Callable[[dict], dict], operations: MenuOperations
    ) -> dict[str, Callable[[], None]]:
        handlers: dict[str, Callable[[], None]] = {'inspect': partial(self._inspect, inspect)}
        read_state_key = operations.get('read_state_key')
        inspect_state = operations.get('inspect_state')
        if 'state_uuid' in self.value and read_state_key and inspect_state:
            handlers['inspect-state'] = partial(self._inspect_state, read_state_key, inspect_state)

        allowed = self.value.get('operations', [])
        reenroll = operations.get('reenroll')
        preflight = operations.get('firmware_preflight')
        if (
            'reenroll-tpm' in allowed
            and callable(reenroll)
            and callable(preflight)
            and callable(read_state_key)
        ):
            handlers['reenroll-tpm'] = partial(self._reenroll, read_state_key, preflight, reenroll)

        repair_key = operations.get('read_repair_key')
        repair = operations.get('repair_slot')
        if 'repair' in allowed and callable(repair_key) and callable(repair):
            handlers['repair'] = partial(self._repair, repair_key, repair)

        if 'offline_backup' in self.value:
            backup_key = operations.get('read_backup_key')
            backup = operations.get('backup')
            if callable(backup_key) and callable(backup):
                handlers['backup'] = partial(self._backup, backup_key, backup)

            restore_key = operations.get('read_restore_key')
            restore = operations.get('restore')
            if callable(restore_key) and callable(restore):
                handlers['restore'] = partial(self._restore, restore_key, restore)

        return handlers

    def welcome(self, handlers: dict) -> None:
        commands = ['status', 'inspect']
        if 'state_uuid' in self.value:
            commands.append('inspect-state')
        commands.append('exit')
        commands.extend(
            name for name in ('reenroll-tpm', 'repair', 'backup', 'restore') if name in handlers
        )

        detail = 'No boot or disk writes are available.'
        for name, message in (
            ('reenroll-tpm', 'Firmware maintenance replaces the bound TPM enrollment.'),
            ('repair', 'Repair replaces one OS slot and preserves encrypted state.'),
            ('restore', 'Restore replaces encrypted state.'),
            ('backup', 'Backup writes to the bound backup media.'),
        ):
            if name in handlers:
                detail = message
                break
        self.write(f'Recovery console: {", ".join(commands)}. {detail}\n')

    def status(self, handlers: dict) -> None:
        detail = 'Repair is not available.'
        for name, message in (
            ('repair', 'Confirmed OS slot repair is available.'),
            ('restore', 'Restore is gated and destructive.'),
            ('backup', 'Backup is gated.'),
        ):
            if name in handlers:
                detail = message
                break
        self.write(f'Recovery environment active. Slot selection is not available. {detail}\n')


def fixed_menu(
    value: dict,
    *,
    read_command: Callable[[], str | None],
    write: Callable[[str], object],
    inspect: Callable[[dict], dict],
    **operations: Unpack[MenuOperations],
) -> None:
    """Accept fixed commands only after the entry point has authenticated."""
    unexpected = operations.keys() - MenuOperations.__optional_keys__
    if unexpected:
        msg = f'Unknown recovery menu operation {min(unexpected)!r}.'
        raise TypeError(msg)

    menu = _Menu(value, read_command, write)
    handlers = menu.handlers(inspect, operations)
    menu.welcome(handlers)

    for _ in range(32):
        command = read_command()
        if not isinstance(command, str) or len(command) > MAX_MENU_COMMAND_BYTES:
            write('Invalid command.\n')
            return
        if command == 'exit':
            return
        if command == 'status':
            menu.status(handlers)
            continue

        handler = handlers.get(command)
        if handler is None:
            write('Unknown command.\n')
        else:
            handler()
    write('Session limit reached.\n')


def inspect_configured(value: dict) -> dict:
    """Inspect the configured recovery devices using their declared stable identities."""
    disk = Path(value['disk_by_id']).resolve(strict=True)
    release.require(
        disk.parent == Path('/dev') and re.fullmatch(r'[A-Za-z0-9_.-]+', disk.name),
        'Recovery disk is not a canonical block device.',
    )
    # The release authority is embedded in the verified recovery root. Never
    # treat a writable or target-installed root as an independent authority.
    factory.secure_boot()
    boot_disk, _ = factory.verified_root('/sysroot')
    release.require(str(disk) != boot_disk, 'Recovery slot cannot be on the recovery boot disk.')
    if 'offline_inputs' in value:
        return recovery_inputs.inspect(
            value, target_disk=str(disk), recovery_disk=boot_disk, certificate=CERTIFICATE
        )
    return repair.inspect_slot(
        RELEASE, CERTIFICATE, image_id=value['image_id'], disk=str(disk), esp=ESP
    )


def inspect_state_configured(value: dict, secret: bytearray) -> str | None:
    """Inspect the encrypted state read-only after checking the boot security policy."""
    from lanrith.runtime.recovery import recovery_state

    disk = Path(value['disk_by_id']).resolve(strict=True)
    release.require(
        disk.parent == Path('/dev') and re.fullmatch(r'[A-Za-z0-9_.-]+', disk.name),
        'Recovery disk is not a canonical block device.',
    )
    # Opening and verifying the restricted mount is the entire operation. No
    # path or file contents from persistent state are exposed through the UI.
    factory.secure_boot()
    with recovery_state.open_readonly(str(disk), value['state_uuid'], secret) as point:
        try:
            recovery_state.retained_contract(point)
        except FileNotFoundError:
            return 'missing'
        return 'available'


def qualified_operations(
    backup_device: ModuleType,
    preflight: ModuleType,
    restore: ModuleType,
    target: ModuleType,
    transaction: ModuleType,
) -> tuple:
    """Require every independent qualification gate for each operation."""
    protection = preflight.READONLY_PREPARATION_QUALIFIED is True
    return (
        protection and backup_device.BACKUP_WRITE_QUALIFIED is True,
        protection
        and restore.RESTORE_WORKFLOW_QUALIFIED is True
        and restore.BACKUP_FRESHNESS_QUALIFIED is True
        and target.TARGET_CLAIM_QUALIFIED is True
        and transaction.RESTORE_WRITE_QUALIFIED is True,
    )


def _read_command() -> str | None:
    sys.stdout.write('recovery> ')
    sys.stdout.flush()
    line = sys.stdin.readline(84)
    if not line.endswith('\n'):
        return None
    return line.rstrip('\r\n')


def _read_offline_key() -> bytearray:
    return secret_from_tty(sys.stdin.buffer, sys.stdout, prompt='Offline recovery key: ')


def _backup_operations(value: dict, options: MenuOperations) -> None:
    from lanrith.runtime.recovery import (
        recovery_backup_device,
        recovery_backup_preflight,
        recovery_restore,
        recovery_restore_target,
        recovery_restore_transaction,
    )

    backup_qualified, restore_qualified = qualified_operations(
        recovery_backup_device,
        recovery_backup_preflight,
        recovery_restore,
        recovery_restore_target,
        recovery_restore_transaction,
    )
    if {'backup', 'restore'} & set(value.get('operations', [])):
        from lanrith.runtime.recovery import recovery_authority

        backup_qualified = recovery_authority.permits('backup', value['offline_backup'])
        restore_qualified = recovery_authority.permits('restore', value['offline_backup'])
    if backup_qualified:

        def backup(policy: dict, key: bytearray) -> dict:
            recovery_backup_preflight.prepare_readonly(
                policy['offline_backup'], include_backup=False
            )
            return recovery_backup_device.create(
                policy['offline_backup'], key, image_id=policy['image_id']
            )

        options['backup'] = backup
        options['read_backup_key'] = _read_offline_key

    if restore_qualified:

        def restore(
            policy: dict,
            name: str,
            key: bytearray,
            confirm: Callable[[str, str], str | dict[str, str]],
        ) -> dict:
            recovery_backup_preflight.prepare_readonly(
                policy['offline_backup'], include_backup=True
            )
            return recovery_restore.restore(
                policy['offline_backup'],
                name,
                key,
                image_id=policy['image_id'],
                confirm=confirm,
            )

        options['restore'] = restore
        options['read_restore_key'] = _read_offline_key


def _menu_operations(value: dict) -> MenuOperations:
    options: MenuOperations = {
        'read_state_key': _read_offline_key,
        'inspect_state': inspect_state_configured,
    }
    enabled = value.get('operations', [])
    if 'repair' in enabled:
        from lanrith.runtime.recovery import recovery_slot

        options['repair_slot'] = recovery_slot.repair_slot
        options['read_repair_key'] = _read_offline_key

    if 'offline_backup' in value:
        _backup_operations(value, options)

    if 'reenroll-tpm' in enabled:
        from lanrith.runtime.recovery import firmware_recovery

        options['reenroll'] = firmware_recovery.reenroll
        options['firmware_preflight'] = firmware_recovery.approved_destination

    return options


def main() -> int:
    """Authenticate the recovery terminal before enabling its configured menu operations."""
    release.require(
        os.geteuid() == 0 and Path('/etc/initrd-release').is_file(),
        'Recovery console requires its verified initrd.',
    )
    # Do not prompt for either credential until the recovery boot and root
    # have passed their basic integrity checks.
    factory.secure_boot()
    factory.verified_root('/sysroot')
    value = policy(
        json.loads(
            protected_file(POLICY, 4096, private=False),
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
        'Recovery console requires the configured physical terminal.',
    )
    stored = protected_file(CREDENTIAL, 512, private=True).decode('ascii')
    release.require(HASH.fullmatch(stored) is not None, 'Recovery credential is invalid.')
    for _ in range(3):
        secret = secret_from_tty(sys.stdin.buffer, sys.stdout)
        try:
            admitted = verify_secret(secret, stored)
        finally:
            for index in range(len(secret)):
                secret[index] = 0
        if admitted:
            fixed_menu(
                value,
                read_command=_read_command,
                write=sys.stdout.write,
                inspect=inspect_configured,
                **_menu_operations(value),
            )
            return 0
        sys.stdout.write('Authentication failed.\n')
        sys.stdout.flush()
    sys.stdout.write('Recovery session closed.\n')
    return 1
