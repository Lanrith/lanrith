"""Admit the immutable console settings embedded in installation and recovery media."""

import re
import termios

from lanrith.contracts.release import release
from lanrith.contracts.release.release import require
from lanrith.runtime.recovery import token_inspection
from lanrith.runtime.update import update

MAX_CONSOLES = 4
MIN_BAUD_RATE = 50
MAX_BAUD_RATE = 4_000_000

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


def specifications(boot: dict, serial: dict | None = None) -> list:
    """Compile supported physical consoles, keeping VGA usable with serial recovery."""
    consoles = {'tty1': None}
    names = [boot.get('console', 'tty0'), boot.get('recovery_console', 'tty0')]
    if serial and serial.get('enabled'):
        names.append(serial.get('tty', 'ttyS0'))
    for name in names:
        tty, _, speed = name.partition(',')
        if tty == 'tty0':
            tty = 'tty1'
        baud = int(speed.removesuffix('n8')) if speed else 115200
        consoles.setdefault(tty, baud if tty.startswith(('ttyS', 'ttyUSB', 'ttyAMA')) else None)
    return [{'tty': tty, 'baud': baud} for tty, baud in consoles.items()]


def allowed(installed: dict) -> list[dict]:
    """Validate the physical console specifications allowed by the installed profile."""
    values = installed['factory_consoles']
    require(
        isinstance(values, list) and 1 <= len(values) <= MAX_CONSOLES,
        'Invalid factory console inventory.',
    )
    seen = set()
    for value in values:
        require(
            isinstance(value, dict)
            and set(value) == {'tty', 'baud'}
            and isinstance(value['tty'], str)
            and re.fullmatch(r'tty1|tty(?:S|USB|AMA)[0-9]+|hvc[0-9]+', value['tty'])
            and value['tty'] not in seen
            and (
                value['baud'] is None
                or (
                    type(value['baud']) is int
                    and MIN_BAUD_RATE <= value['baud'] <= MAX_BAUD_RATE
                    and hasattr(termios, 'B' + str(value['baud']))
                )
            ),
            'Invalid factory console device.',
        )
        seen.add(value['tty'])
    return values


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
        binding = backup_binding(value['offline_backup'])
        release.require(
            'state_uuid' in value
            and binding['state_uuid'] == value['state_uuid']
            and binding['target_disk_by_id'] == value['disk_by_id'],
            'Offline backup differs from the recovery target.',
        )
    if 'firmware_transition' in value:
        validate_transition(value['firmware_transition'])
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


def backup_binding(value: dict) -> dict:
    """Validate the stable disk and partition identities in the offline backup policy."""
    fields = {
        'schema',
        'target_disk_by_id',
        'state_partuuid',
        'state_uuid',
        'backup_disk_by_id',
        'backup_partuuid',
    }
    release.require(
        isinstance(value, dict)
        and set(value) == fields
        and type(value['schema']) is int
        and value['schema'] == 1,
        'Invalid offline backup binding.',
    )
    for field in ('target_disk_by_id', 'backup_disk_by_id'):
        path = value[field]
        release.require(
            isinstance(path, str)
            and re.fullmatch(r'/dev/disk/by-id/[A-Za-z0-9_.:+-]{1,180}', path)
            and path.rsplit('/', 1)[-1] not in ('.', '..')
            and not re.search(r'-part[0-9]+$', path),
            'Invalid offline backup disk binding.',
        )
    for field in ('state_partuuid', 'state_uuid', 'backup_partuuid'):
        release.require(
            isinstance(value[field], str) and re.fullmatch(update.UUID, value[field]),
            'Invalid offline backup volume binding.',
        )
    release.require(
        value['target_disk_by_id'] != value['backup_disk_by_id']
        and value['state_partuuid'] != value['backup_partuuid'],
        'Offline backup bindings overlap.',
    )
    return value


MIN_ENROLLMENTS = 2


def validate_transition(binding: dict) -> None:
    """Validate the firmware recovery binding and the declared TPM transition."""
    release.require(
        isinstance(binding, dict)
        and set(binding) == {'state_partuuid', 'pcr7_sha256', 'old_token', 'old_slot', 'inventory'}
        and isinstance(binding['state_partuuid'], str)
        and re.fullmatch(update.UUID, binding['state_partuuid'])
        and isinstance(binding['pcr7_sha256'], str)
        and re.fullmatch('[0-9a-f]{64}', binding['pcr7_sha256'])
        and binding['pcr7_sha256'] != token_inspection.ZERO
        and binding['old_token'] in token_inspection.IDS
        and binding['old_slot'] in token_inspection.IDS,
        'Invalid firmware transition binding.',
    )
    inventory = binding['inventory']
    release.require(
        isinstance(inventory, dict)
        and set(inventory) == {'keyslots', 'tokens'}
        and all(
            isinstance(items, dict)
            and MIN_ENROLLMENTS <= len(items) < len(token_inspection.IDS)
            and all(
                i in token_inspection.IDS and isinstance(d, str) and re.fullmatch('[0-9a-f]{64}', d)
                for i, d in items.items()
            )
            for items in inventory.values()
        )
        and len(inventory['keyslots']) == len(inventory['tokens'])
        and binding['old_slot'] in inventory['keyslots']
        and binding['old_token'] in inventory['tokens'],
        'Invalid pre-maintenance enrollment inventory.',
    )


def failure_console(value: dict) -> dict:
    """Admit the physical terminal packaged in the failure initrd."""
    require(
        isinstance(value, dict)
        and set(value) == {'schema', 'tty'}
        and type(value['schema']) is int
        and value['schema'] == 1,
        'Invalid failure console policy.',
    )
    require_build_terminal(value['tty'])
    return value
