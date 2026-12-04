#!/usr/bin/env python3
"""Exercise the gated backup candidate only on disposable virtual disks.

The qualification hook temporarily enables the candidate in its own signed,
non-exportable test initrd. No production configuration can enable it.
"""

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.executables import build_tool
from lanrith.build.recovery import recovery_build
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
    PROJECT,
    Guest,
    GuestHardware,
    ImageBuild,
    create_test_authority,
    install_recovery_probe,
    qualification_parser,
    recovery_configuration,
    regular,
    require_matching_base,
    run,
    write_passphrase_hash,
)
from tests.vm.recovery.qualify_backup_preflight_vm import BACKUP_UUID, backup_target
from tests.vm.recovery.qualify_recovery_console import (
    RecoveryTarget,
    encrypted_target,
    prepare_target_filesystem,
)

EXPECTED_TARGET_PARTITIONS = 2


def hook(value: dict, *, write_mode: bool) -> str:
    """Generate the backup hook with the selected fixture write behavior."""
    return (
        """#!/usr/bin/python3 -I
import hashlib, re, sys, time
from pathlib import Path

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.recovery import (
    recovery_backup_device as device,
    recovery_backup_files as files,
    recovery_backup_preflight as preflight,
    recovery_console,
    recovery_inputs,
)
from lanrith.contracts.release import release

value = """
        + repr(value)
        + """
write_mode = """
        + repr(write_mode)
        + """
secret = None
stage = 'binding'
try:
    release.require(
        str(Path(value['target_disk_by_id']).resolve(strict=True)) == '/dev/vdb'
        and str(Path(value['backup_disk_by_id']).resolve(strict=True)) == '/dev/vdc',
        'Synthetic test disk identities differ.',
    )
    stage = 'credential'
    secret = recovery_console.secret_from_tty(
        sys.stdin.buffer, sys.stdout, prompt='Offline recovery key: '
    )
    binding = {'image_id': 'lanrith', 'volume_uuid': value['state_uuid']}
    identity = files.BackupIdentity(**binding)
    if write_mode:

        def digest(path):
            result = hashlib.sha256()
            with open(path, 'rb', buffering=0) as stream:
                while chunk := stream.read(1024 * 1024):
                    result.update(chunk)
            return result.digest()

        before = digest('/dev/vdc')
        device.BACKUP_WRITE_QUALIFIED = True  # synthetic VM only; never a build or owner option
        stage = 'wrong-image'
        try:
            device.create(value, secret, image_id='other')
        except release.ReleaseError:
            pass
        else:
            raise release.ReleaseError('Synthetic wrong image was accepted.')
        release.require(digest('/dev/vdc') == before, 'Synthetic wrong image changed backup media.')
        stage = 'wrong-key'
        wrong = bytearray(
            b'aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh'
        )
        try:
            try:
                device.create(value, wrong, image_id='lanrith')
            except release.ReleaseError:
                pass
            else:
                raise release.ReleaseError('Synthetic wrong key was accepted.')
        finally:
            for index in range(len(wrong)):
                wrong[index] = 0
        release.require(digest('/dev/vdc') == before, 'Synthetic wrong key changed backup media.')
        stage = 'publish'
        result = device.create(value, secret, image_id='lanrith')
        release.require(
            result.get('authorized_to_restore') is False, 'Unexpected restore authority.'
        )
    else:
        stage = 'verify'
        result = preflight.inspect(value)
        release.require(
            result.get('authorized_to_write') is False, 'Unexpected preflight authority.'
        )
        with recovery_inputs.mounted('/dev/vdc1', 'ext4') as point:
            directory = point / 'lanrith-backups'
            names = [path.name for path in directory.iterdir()]
            release.require(len(names) == 1, 'Synthetic backup count differs.')
            from lanrith.runtime.recovery import recovery_restore_layout as layout

            with files.open_authenticated(directory, names[0], secret, identity=identity) as (
                payload,
                result,
            ):
                release.require(
                    result.get('authorized_to_restore') is False, 'Unexpected restore authority.'
                )
                header = layout.inspect_pinned(
                    payload,
                    expected_uuid=value['state_uuid'],
                    expected_measurement=bytes.fromhex(result['measurement_sha256']),
                )
                release.require(
                    header.get('authorized_to_restore') is False
                    and header.get('header_authenticated') is False
                    and header.get('data_offset') > 0,
                    'Unexpected header observation.',
                )
                checked = layout.verify_recovery_key_pinned(
                    payload,
                    secret,
                    expected_uuid=value['state_uuid'],
                    expected_measurement=bytes.fromhex(result['measurement_sha256']),
                )
                release.require(
                    checked.get('key_verified') is True
                    and checked.get('authorized_to_restore') is False,
                    'Unexpected recovery-key observation.',
                )
                wrong = bytearray(
                    b'aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh'
                )
                try:
                    try:
                        layout.verify_recovery_key_pinned(
                            payload,
                            wrong,
                            expected_uuid=value['state_uuid'],
                            expected_measurement=bytes.fromhex(result['measurement_sha256']),
                        )
                    except release.ReleaseError:
                        pass
                    else:
                        raise release.ReleaseError('Synthetic wrong recovery key was accepted.')
                finally:
                    for index in range(len(wrong)):
                        wrong[index] = 0

            def digest(path):
                value = hashlib.sha256()
                with open(path, 'rb', buffering=0) as stream:
                    while chunk := stream.read(1024 * 1024):
                        value.update(chunk)
                return value.digest()

            release.require(
                digest('/dev/vdb1') == digest(directory / names[0] / 'payload'),
                'Synthetic backup differs from the encrypted source.',
            )
    print(
        'Synthetic device backup ' + ('write' if write_mode else 'verify') + ' passed.', flush=True
    )
except Exception as error:
    category = (
        'release'
        if isinstance(error, release.ReleaseError)
        else ('os' if isinstance(error, OSError) else 'other')
    )
    allowed = {
        'runtime/recovery/recovery_backup_device.py',
        'runtime/recovery/recovery_backup_preflight.py',
        'runtime/recovery/recovery_backup_files.py',
        'runtime/recovery/recovery_backup_verity.py',
        'runtime/recovery/recovery_backup_auth.py',
        'runtime/recovery/recovery_restore_layout.py',
        'runtime/recovery/recovery_inputs.py',
        'runtime/factory/factory.py',
        'runtime/update/update.py',
    }
    location = 'unknown'
    trace = error.__traceback__
    while trace is not None:
        code = trace.tb_frame.f_code
        module = Path(code.co_filename).name
        if module in allowed and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', code.co_name):
            location = module + ':' + code.co_name + ':' + str(trace.tb_lineno)
        trace = trace.tb_next
    cause = error
    errno_code = 0
    for _ in range(4):
        if isinstance(cause, OSError) and type(cause.errno) is int and 1 <= cause.errno <= 4095:
            errno_code = cause.errno
            break
        cause = cause.__context__
        if cause is None:
            break
    print(
        'Synthetic device backup diagnostic: '
        + stage
        + ' '
        + category
        + ' '
        + location
        + ' errno='
        + str(errno_code),
        flush=True,
    )
    print(
        'Synthetic device backup ' + ('write' if write_mode else 'verify') + ' failed.', flush=True
    )
finally:
    if isinstance(secret, bytearray):
        for index in range(len(secret)):
            secret[index] = 0
while True:
    time.sleep(60)
"""
    )


class BackupBinding(NamedTuple):
    """Console credential and signed device binding for the backup workflow."""

    credential: Path
    binding: dict


def assembly(
    inputs: ImageBuild,
    backup: BackupBinding,
    sequence: int,
    *,
    write_mode: bool,
    console_backup: bool = False,
) -> Path:
    """Assemble the guest image for the backup stage of the restore workflow."""
    workspace = inputs.workspace / ('assembly-' + str(sequence))
    build.assembly(
        inputs.configuration,
        inputs.base,
        workspace,
        version='0.1.0',
        sequence=sequence,
        certificate=inputs.signing_directory / 'test.crt',
        private_key=inputs.signing_directory / 'test.key',
        initrd_base=inputs.initrd,
    )
    if console_backup:
        release.require(write_mode, 'Synthetic console backup requires write mode.')
        recovery_build.RESTORE_RECOVERY_BUILD_QUALIFIED = True  # disposable build only
        try:
            recovery_build.prepare(
                workspace,
                disk_by_id=backup.binding['target_disk_by_id'],
                credential=backup.credential,
                state_uuid=backup.binding['state_uuid'],
                features=recovery_build.RecoveryFeatures(offline_backup=backup.binding),
            )
        finally:
            recovery_build.RESTORE_RECOVERY_BUILD_QUALIFIED = False
    else:
        recovery_build.prepare(
            workspace,
            disk_by_id='/dev/disk/by-id/virtio-lanrith-state-test',
            credential=backup.credential,
        )
    initrd_root = workspace / 'mkosi.images/initrd/mkosi.extra'
    library = initrd_root / 'usr/lib/lanrith/lanrith'
    if console_backup:
        preflight_module = library / 'runtime/recovery/recovery_backup_preflight.py'
        preflight_source = preflight_module.read_text()
        release.require(
            preflight_source.count('READONLY_PREPARATION_QUALIFIED = False') == 1,
            'Synthetic disk protection gate differs.',
        )
        preflight_module.write_text(
            preflight_source.replace(
                'READONLY_PREPARATION_QUALIFIED = False', 'READONLY_PREPARATION_QUALIFIED = True'
            )
        )
        module = library / 'runtime/recovery/recovery_backup_device.py'
        source = module.read_text()
        release.require(
            source.count('BACKUP_WRITE_QUALIFIED = False') == 1, 'Synthetic backup gate differs.'
        )
        module.write_text(
            source.replace('BACKUP_WRITE_QUALIFIED = False', 'BACKUP_WRITE_QUALIFIED = True')
        )
        binary = initrd_root / 'usr/bin/lanrith-recovery'
        binary.write_text("""#!/usr/bin/python3 -I
import sys

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.recovery import recovery_console
from lanrith.contracts.release import release
from lanrith.runtime.update import update

release.require(
    all(
        update.command(['blockdev', '--getro', p]).strip() == '0' for p in ('/dev/vdb', '/dev/vdb1')
    ),
    'Synthetic target was not initially writable.',
)
print('Synthetic initially writable target observed.', flush=True)
sys.exit(recovery_console.main())
""")
        binary.chmod(0o755)
        build.run(workspace)
        return workspace / 'output' / f'lanrith_{sequence}.raw'
    for name in (
        'runtime/recovery/recovery_backup_preflight.py',
        'runtime/recovery/recovery_backup_auth.py',
        'runtime/recovery/recovery_backup_files.py',
        'runtime/recovery/recovery_backup_device.py',
        'runtime/recovery/recovery_backup_verity.py',
        'runtime/recovery/recovery_restore_layout.py',
    ):
        (library / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PROJECT / 'lanrith' / name, library / name)
    install_recovery_probe(
        initrd_root, 'lanrith-synthetic-device-backup', hook(backup.binding, write_mode=write_mode)
    )
    build.run(workspace)
    return workspace / 'output' / f'lanrith_{sequence}.raw'


RESTORE_SUCCESS = 'Synthetic offline restore passed.'
RESTORE_FAILURE = 'Synthetic offline restore failed.'
RESTORE_INTERRUPT = 'Synthetic restore interruption checkpoint.'


def restore_hook(binding: dict, *, interrupt: bool = False) -> str:
    """Generate the restore hook with optional interruption after the configured step."""
    return (
        """#!/usr/bin/python3 -I
import hashlib, os, re, sys, time
from pathlib import Path

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.recovery import (
    recovery_restore as workflow,
    recovery_restore_target as target,
    recovery_restore_transaction as transaction,
)
from lanrith.runtime.recovery import recovery_console
from lanrith.contracts.release import release
from lanrith.runtime.update import update

value = """
        + repr(binding)
        + """
interrupt = """
        + repr(interrupt)
        + """
secret = None
stage = 'binding'
try:
    release.require(
        Path(value['target_disk_by_id']).resolve(strict=True) == Path('/dev/vdb')
        and Path(value['backup_disk_by_id']).resolve(strict=True) == Path('/dev/vdc'),
        'Synthetic disks differ.',
    )
    update.command(['blockdev', '--setro', '/dev/vdb'])
    update.command(['blockdev', '--setro', '/dev/vdb1'])
    stage = 'credential'
    secret = recovery_console.secret_from_tty(
        sys.stdin.buffer, sys.stdout, prompt='Offline recovery key: '
    )

    def digest(path):
        result = hashlib.sha256()
        with open(path, 'rb', buffering=0) as stream:
            while chunk := stream.read(1024 * 1024):
                result.update(chunk)
        return result.digest()

    before = digest('/dev/vdb')
    workflow.RESTORE_WORKFLOW_QUALIFIED = True  # synthetic test only
    workflow.BACKUP_FRESHNESS_QUALIFIED = True  # no production freshness proof
    target.TARGET_CLAIM_QUALIFIED = True  # synthetic test only
    transaction.RESTORE_WRITE_QUALIFIED = True  # synthetic test only
    names = []
    from lanrith.runtime.recovery import recovery_inputs

    with recovery_inputs.mounted('/dev/vdc1', 'ext4') as point:
        names = [p.name for p in (point / 'lanrith-backups').iterdir()]
    release.require(len(names) == 1, 'Synthetic backup count differs.')
    stage = 'wrong-key'
    wrong = bytearray(b'aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh')
    try:
        try:
            workflow.restore(
                value, names[0], wrong, image_id='lanrith', confirm=lambda name, measurement: name
            )
        except release.ReleaseError:
            pass
        else:
            raise release.ReleaseError('Synthetic wrong key was accepted.')
    finally:
        for i in range(len(wrong)):
            wrong[i] = 0
    release.require(digest('/dev/vdb') == before, 'Wrong key changed synthetic target.')
    stage = 'restore'
    original_copy = transaction.restore_pinned

    def check_other_partition(*args, **kwargs):
        release.require(
            update.command(['blockdev', '--getro', '/dev/vdb2']).strip() == '1',
            'Synthetic non-target partition is not read-only.',
        )
        return original_copy(*args, **kwargs)

    transaction.restore_pinned = check_other_partition
    if interrupt:

        def interrupted_body(source, destination, start, end):
            data = os.pread(source, 4096, start)
            release.require(
                len(data) == 4096 and os.pwrite(destination, data, start) == 4096,
                'Synthetic interruption setup failed.',
            )
            os.fsync(destination)
            print("""
        + repr(RESTORE_INTERRUPT)
        + """, flush=True)
            while True:
                time.sleep(60)

        transaction.copy_verified_range = interrupted_body
    result = workflow.restore(
        value, names[0], secret, image_id='lanrith', confirm=lambda name, measurement: name
    )
    release.require(
        result.get('authorized_to_boot') is False
        and update.command(['blockdev', '--getro', '/dev/vdb1']).strip() == '1',
        'Synthetic restore returned unexpected authority or write state.',
    )
    print("""
        + repr(RESTORE_SUCCESS)
        + """, flush=True)
except Exception as error:
    category = (
        'release'
        if isinstance(error, release.ReleaseError)
        else ('os' if isinstance(error, OSError) else 'other')
    )
    allowed = {
        'runtime/recovery/recovery_restore.py',
        'runtime/recovery/recovery_restore_target.py',
        'runtime/recovery/recovery_restore_transaction.py',
        'runtime/recovery/recovery_restore_layout.py',
        'runtime/recovery/recovery_backup_preflight.py',
        'runtime/recovery/recovery_backup_files.py',
        'runtime/recovery/recovery_backup_verity.py',
        'runtime/recovery/recovery_backup_auth.py',
        'runtime/recovery/recovery_inputs.py',
        'runtime/factory/factory.py',
        'runtime/update/update.py',
    }
    location = 'unknown'
    trace = error.__traceback__
    while trace is not None:
        code = trace.tb_frame.f_code
        module = Path(code.co_filename).name
        if module in allowed and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}', code.co_name):
            location = module + ':' + code.co_name + ':' + str(trace.tb_lineno)
        trace = trace.tb_next
    number = (
        error.errno
        if isinstance(error, OSError) and type(error.errno) is int and 1 <= error.errno <= 4095
        else 0
    )
    print(
        'Synthetic offline restore diagnostic: '
        + stage
        + ' '
        + category
        + ' '
        + location
        + ' errno='
        + str(number),
        flush=True,
    )
    print("""
        + repr(RESTORE_FAILURE)
        + """, flush=True)
finally:
    if isinstance(secret, bytearray):
        for i in range(len(secret)):
            secret[i] = 0
while True:
    time.sleep(60)
"""
    )


def restore_assembly(
    inputs: ImageBuild,
    backup: BackupBinding,
    *,
    interrupt: bool = False,
    sequence: int = 34,
    console_mode: bool = False,
) -> Path:
    """Assemble the restore guest with its binding and selected restore hook."""
    workspace = inputs.workspace / ('assembly-' + str(sequence))
    build.assembly(
        inputs.configuration,
        inputs.base,
        workspace,
        version='0.1.0',
        sequence=sequence,
        certificate=inputs.signing_directory / 'test.crt',
        private_key=inputs.signing_directory / 'test.key',
        initrd_base=inputs.initrd,
    )
    if console_mode:
        recovery_build.RESTORE_RECOVERY_BUILD_QUALIFIED = True  # disposable build only
        try:
            recovery_build.prepare(
                workspace,
                disk_by_id=backup.binding['target_disk_by_id'],
                credential=backup.credential,
                state_uuid=backup.binding['state_uuid'],
                features=recovery_build.RecoveryFeatures(offline_backup=backup.binding),
            )
        finally:
            recovery_build.RESTORE_RECOVERY_BUILD_QUALIFIED = False
    else:
        recovery_build.prepare(
            workspace,
            disk_by_id='/dev/disk/by-id/virtio-lanrith-state-test',
            credential=backup.credential,
        )
    root = workspace / 'mkosi.images/initrd/mkosi.extra'
    library = root / 'usr/lib/lanrith/lanrith'
    if console_mode:
        # The builder supplies these modules. Open gates only inside this signed,
        # non-exportable synthetic initrd; production source remains unchanged.
        replacements = {
            'runtime/recovery/recovery_backup_preflight.py': ('READONLY_PREPARATION_QUALIFIED',),
            'runtime/recovery/recovery_restore.py': (
                'RESTORE_WORKFLOW_QUALIFIED',
                'BACKUP_FRESHNESS_QUALIFIED',
            ),
            'runtime/recovery/recovery_restore_target.py': ('TARGET_CLAIM_QUALIFIED',),
            'runtime/recovery/recovery_restore_transaction.py': ('RESTORE_WRITE_QUALIFIED',),
        }
        for name, constants in replacements.items():
            module = library / name
            source = module.read_text()
            for constant in constants:
                old = constant + ' = False'
                release.require(source.count(old) == 1, 'Synthetic restore gate differs.')
                source = source.replace(old, constant + ' = True')
            module.write_text(source)
        binary = root / 'usr/bin/lanrith-recovery'
        binary.write_text("""#!/usr/bin/python3 -I
import sys

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.recovery import recovery_console, recovery_inputs
from lanrith.contracts.release import release
from lanrith.runtime.update import update

release.require(
    all(
        update.command(['blockdev', '--getro', p]).strip() == '0' for p in ('/dev/vdb', '/dev/vdb1')
    ),
    'Synthetic target was not initially writable.',
)
print('Synthetic initially writable target observed.', flush=True)
with recovery_inputs.mounted('/dev/vdc1', 'ext4') as point:
    names = [p.name for p in (point / 'lanrith-backups').iterdir()]
release.require(len(names) == 1, 'Synthetic backup count differs.')
print('Synthetic backup ID: ' + names[0], flush=True)
sys.exit(recovery_console.main())
""")
        binary.chmod(0o755)
        build.run(workspace)
        return workspace / 'output' / f'lanrith_{sequence}.raw'
    for name in (
        'runtime/recovery/recovery_backup_preflight.py',
        'runtime/recovery/recovery_backup_auth.py',
        'runtime/recovery/recovery_backup_files.py',
        'runtime/recovery/recovery_backup_verity.py',
        'runtime/recovery/recovery_restore_layout.py',
        'runtime/recovery/recovery_restore_target.py',
        'runtime/recovery/recovery_restore_transaction.py',
        'runtime/recovery/recovery_restore.py',
    ):
        (library / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PROJECT / 'lanrith' / name, library / name)
    install_recovery_probe(
        root, 'lanrith-synthetic-offline-restore', restore_hook(backup.binding, interrupt=interrupt)
    )
    build.run(workspace)
    return workspace / 'output' / f'lanrith_{sequence}.raw'


def _restore_arguments() -> argparse.Namespace:
    parser = qualification_parser(__doc__)
    parser.add_argument(
        '--interrupt-body',
        action='store_true',
        help='kill only the disposable guest during the encrypted body copy',
    )
    parser.add_argument(
        '--console-restore',
        action='store_true',
        help='exercise the assembled console with test-only restore gates',
    )
    parser.add_argument(
        '--console-backup',
        action='store_true',
        help='exercise the assembled console with a test-only backup gate',
    )
    args = parser.parse_args()
    release.require(
        not (args.console_restore and args.interrupt_body), 'Synthetic test modes are exclusive.'
    )
    release.require(
        not args.console_backup or args.console_restore,
        'Synthetic console backup requires the console restore scenario.',
    )
    return args


def _prepare_restore_target(target: Path, binding: dict) -> tuple[dict, str]:
    added = subprocess.run(
        [build_tool('sfdisk'), '--no-reread', '--append', str(target)],
        check=False,
        input=b'start=266240,size=32768,type=0fc63daf-8483-4772-8e79-3d69d8477de4,name="synthetic-other"\n',
        capture_output=True,
        timeout=30,
    )
    release.require(added.returncode == 0, 'Synthetic second partition creation failed.')
    run('sfdisk', '--part-attrs', str(target), '2', 'GUID:59')
    with target.open('r+b', buffering=0) as stream:
        stream.seek(266240 * 512)
        stream.write(b'SYNTHETIC-OTHER-PARTITION')
        stream.flush()
        os.fsync(stream.fileno())
    table = json.loads(run('sfdisk', '--json', str(target)))['partitiontable']
    release.require(
        len(table['partitions']) == EXPECTED_TARGET_PARTITIONS
        and table['partitions'][0].get('name') == 'var'
        and table['partitions'][1].get('name') == 'synthetic-other',
        'Synthetic state GPT is ambiguous.',
    )
    release.require(
        table['partitions'][0]['uuid'].lower() == binding['state_partuuid'],
        'Synthetic state partition identity changed.',
    )
    target_hash = release.file_record(target)['sha256']
    return table, target_hash


def _check_backup_console(guest: Guest, backup: Path, before: str, key: bytearray) -> None:
    guest.expect(rb'Synthetic initially writable target observed\.')
    guest.expect(rb'Recovery passphrase: ')
    guest.serial.sendall(b'synthetic-passphrase\r')
    guest.expect(rb'Recovery console: .*backup')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'backup\r')
    guest.expect(rb'Type BACKUP to confirm: ')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'cancel\r')
    guest.expect(rb'Backup cancelled\.')
    release.require(
        release.file_record(backup)['sha256'] == before,
        'Declined backup changed synthetic media.',
    )
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'backup\r')
    guest.expect(rb'Type BACKUP to confirm: ')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'BACKUP\r')
    guest.expect(rb'Offline recovery key: ')
    guest.serial.sendall(
        b'aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh\r'
    )
    guest.expect(rb'Backup failed\.')
    release.require(
        release.file_record(backup)['sha256'] == before,
        'Wrong recovery key changed synthetic backup media.',
    )
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'backup\r')
    guest.expect(rb'Type BACKUP to confirm: ')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'BACKUP\r')
    guest.expect(rb'Offline recovery key: ')
    guest.serial.sendall(key + b'\r')
    guest.expect(
        rb'Backup created: backup-[0-9a-f]{32}\. Restore and freshness are '
        rb'not established\.'
    )
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'exit\r')


def _check_backup_device(guest: Guest, key: bytearray, report: dict) -> None:
    event = guest.expect_any(
        [
            rb'Offline recovery key: ',
            rb'Synthetic device backup (?:write|verify) failed\.',
        ]
    )
    release.require(event == 0, 'Synthetic device backup failed before key prompt.')
    guest.serial.sendall(key + b'\r')
    event = guest.expect_any(
        [
            rb'Synthetic device backup (?:write|verify) passed\.',
            rb'Synthetic device backup (?:write|verify) failed\.',
        ]
    )
    if event != 0:
        report['diagnostic'] = json.loads(guest.last_diagnostic)
    release.require(event == 0, 'Synthetic device backup fixture failed.')


def _read_backup_identifier(guest: Guest) -> bytes:
    guest.expect(rb'Synthetic initially writable target observed\.')
    guest.expect(rb'Synthetic backup ID: ')
    deadline = time.monotonic() + 60
    found = None
    while time.monotonic() < deadline:
        found = re.search(rb'backup-[0-9a-f]{32}', guest.buffer)
        if found is not None:
            break
        time.sleep(0.1)
    release.require(found is not None, 'Synthetic backup identifier was not observed.')
    name = found.group(0)
    guest.expect(re.escape(name))
    return name


def _check_restore_console(guest: Guest, damaged_hash: str, target: Path, key: bytearray) -> None:
    name = _read_backup_identifier(guest)
    guest.expect(rb'Recovery passphrase: ')
    guest.serial.sendall(b'wrong-passphrase\r')
    guest.expect(rb'Authentication failed\.')
    guest.expect(rb'Recovery passphrase: ')
    guest.serial.sendall(b'synthetic-passphrase\r')
    guest.expect(rb'Recovery console: .*restore')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'restore\r')
    guest.expect(rb'Enter backup ID: ')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(name + b'\r')
    guest.expect(rb'Offline recovery key: ')
    guest.serial.sendall(
        b'aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh\r'
    )
    guest.expect(rb'Restore failed\.')
    release.require(
        release.file_record(target)['sha256'] == damaged_hash,
        'Wrong recovery key changed synthetic target.',
    )
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'restore\r')
    guest.expect(rb'Enter backup ID: ')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(name + b'\r')
    guest.expect(rb'Offline recovery key: ')
    guest.serial.sendall(key + b'\r')
    guest.expect(rb'Type the backup ID to confirm: ')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'cancel\r')
    guest.expect(rb'Restore failed\.')
    release.require(
        release.file_record(target)['sha256'] == damaged_hash,
        'Declined confirmation changed synthetic target.',
    )
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'restore\r')
    guest.expect(rb'Enter backup ID: ')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(name + b'\r')
    guest.expect(rb'Offline recovery key: ')
    guest.serial.sendall(key + b'\r')
    guest.expect(rb'Type the backup ID to confirm: ')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(name + b'\r')
    guest.expect(rb'Restore completed\. Boot compatibility is not established\.')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'exit\r')


def _check_restore_device(
    guest: Guest, key: bytearray, args: argparse.Namespace, report: dict
) -> None:
    event = guest.expect_any([rb'Offline recovery key: ', re.escape(RESTORE_FAILURE.encode())])
    release.require(event == 0, 'Synthetic restore failed before key prompt.')
    guest.serial.sendall(key + b'\r')
    if args.interrupt_body:
        event = guest.expect_any(
            [
                re.escape(RESTORE_INTERRUPT.encode()),
                re.escape(RESTORE_FAILURE.encode()),
            ]
        )
        if event != 0:
            report['diagnostic'] = json.loads(guest.last_diagnostic)
        release.require(
            event == 0,
            'Synthetic restore did not reach the interruption checkpoint.',
        )
        guest.process.kill()
        guest.process.wait(timeout=30)
    else:
        event = guest.expect_any(
            [
                re.escape(RESTORE_SUCCESS.encode()),
                re.escape(RESTORE_FAILURE.encode()),
            ]
        )
        if event != 0:
            report['diagnostic'] = json.loads(guest.last_diagnostic)
        release.require(event == 0, 'Synthetic offline restore failed.')


def _record_retry_result(report: dict) -> None:
    report.update(
        result='pass',
        scope='synthetic-restore-interruption-and-retry',
        checks=[
            'test-only-gate-override',
            'wrong-key-denied-before-write',
            'non-target-partition-readonly',
            'guest-killed-during-body-copy',
            'both-luks-headers-invalid',
            'backup-unchanged',
            'fresh-recovery-retry-restored-exact-target',
            'no-production-backup-or-restore-authority',
        ],
    )


def _record_console_restore(args: argparse.Namespace, report: dict) -> None:
    report.update(
        result='pass',
        scope='synthetic-assembled-console-restore',
        checks=[
            'test-only-gate-override',
            'assembled-console-policy-and-modules',
            'wrong-console-password-denied',
            'wrong-recovery-key-denied',
            'declined-confirmation-denied',
            'explicit-backup-id-confirmed',
            'exact-target-byte-recovery',
            'backup-unchanged',
            'no-production-backup-or-restore-authority',
        ],
    )
    if args.console_backup:
        report['checks'].extend(
            [
                'assembled-console-backup',
                'declined-backup-no-write',
                'wrong-backup-key-no-write',
                'confirmed-backup-verified-independently',
                'initially-writable-kernel-target-observed',
                'console-protects-writable-target',
            ]
        )


def _record_restore_result(report: dict) -> None:
    report.update(
        result='pass',
        checks=[
            'test-only-gate-override',
            'independent-bound-virtual-disks',
            'read-only-encrypted-source',
            'systemd-recovery-keyslot-validated',
            'wrong-image-no-media-write',
            'wrong-key-no-media-write',
            'authenticated-direct-device-copy',
            'immutable-payload',
            'sealed-header-observation',
            'enrolled-recovery-key-observation',
            'independent-read-only-verification',
            'source-unchanged',
            'verification-media-unchanged',
            'non-target-partition-readonly',
            'damaged-header-restored',
            'wrong-key-denied-before-write',
            'exact-target-byte-recovery',
            'backup-unchanged',
            'no-production-backup-or-restore-authority',
        ],
    )


class _RestoreFixture(NamedTuple):
    """Image inputs, disks and recovery key for the disposable restore guests."""

    images: ImageBuild
    binding: BackupBinding
    target: Path
    backup: Path
    key: bytearray


def _restore_workspace() -> tuple[argparse.Namespace, Path, Path, Path, dict]:
    args = _restore_arguments()
    base, initrd, work = regular(args.base), regular(args.initrd_base), args.work
    matched = require_matching_base(base)
    release.require(
        work.is_absolute() and work.parent.resolve() == work.parent and not work.exists(),
        'Qualification requires a new disposable workspace.',
    )
    release.require(
        shutil.disk_usage(work.parent).free >= 16 * 1024**3,
        'Synthetic restore qualification requires at least 16 GiB free.',
    )
    work.mkdir(mode=0o700)
    report = {
        'schema': 1,
        'scope': 'synthetic-gated-offline-restore-only',
        'result': 'fail',
        'branch_overlay_files_matched': matched,
        'physical_homelab_qualified': False,
        'production_backup_authorized': False,
        'restore_authorized': False,
        'independent_repair_media_admitted': False,
        'simulated_interruption': args.interrupt_body,
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    return args, base, initrd, work, report


def _damage_encrypted_target(offset: int, target: Path, target_hash: str) -> tuple[int, str]:
    with target.open('r+b', buffering=0) as stream:
        stream.seek(offset)
        header = stream.read(16)
        release.require(header[:8] == b'LUKS\xba\xbe\x00\x02', 'Synthetic LUKS header differs.')
        metadata_size = int.from_bytes(header[8:16], 'big')
        release.require(
            metadata_size
            in (16384, 32768, 65536, 131072, 262144, 524288, 1048576, 2097152, 4194304),
            'Synthetic metadata geometry differs.',
        )
        for position in (offset, offset + metadata_size):
            stream.seek(position)
            stream.write(bytes(4096))
        # Damage one encrypted payload byte too, so recovery must
        # restore both metadata and data rather than only headers.
        stream.seek(offset + 32 * 1024 * 1024)
        byte = stream.read(1)
        release.require(len(byte) == 1, 'Synthetic encrypted payload is truncated.')
        stream.seek(offset + 32 * 1024 * 1024)
        stream.write(bytes([byte[0] ^ 1]))
        stream.flush()
        os.fsync(stream.fileno())
    release.require(
        release.file_record(target)['sha256'] != target_hash,
        'Synthetic damage was not applied.',
    )
    damaged_hash = release.file_record(target)['sha256']
    return metadata_size, damaged_hash


def _check_retry_console(retry: Guest, key: bytearray, report: dict) -> None:
    try:
        sys.stdout.write('Restore VM: retrying after synthetic interruption.\n')
        sys.stdout.flush()
        retry.start()
        event = retry.expect_any([rb'Offline recovery key: ', re.escape(RESTORE_FAILURE.encode())])
        release.require(event == 0, 'Synthetic restore retry failed before key prompt.')
        retry.serial.sendall(key + b'\r')
        event = retry.expect_any(
            [re.escape(RESTORE_SUCCESS.encode()), re.escape(RESTORE_FAILURE.encode())]
        )
        if event != 0:
            report['diagnostic'] = json.loads(retry.last_diagnostic)
        release.require(event == 0, 'Synthetic restore retry failed.')
    finally:
        retry.close()


def _check_interrupted_headers(
    target: Path, offset: int, metadata_size: int
) -> tuple[bytes, bytes]:
    with target.open('rb', buffering=0) as stream:
        stream.seek(offset)
        primary = stream.read(4096)
        stream.seek(offset + metadata_size)
        secondary = stream.read(4096)
    return primary, secondary


def _check_backup_modes(
    fixture: _RestoreFixture, args: argparse.Namespace, report: dict, target_hash: str
) -> None:
    for write_mode, sequence in ((True, 32), (False, 33)):
        release.require(
            shutil.disk_usage(fixture.images.workspace).free >= 8 * 1024**3,
            'Synthetic restore qualification is low on workspace space.',
        )
        image = assembly(
            fixture.images,
            fixture.binding,
            sequence=sequence,
            write_mode=write_mode,
            console_backup=args.console_backup and write_mode,
        )
        image_hash, before = (
            release.file_record(image)['sha256'],
            release.file_record(fixture.backup)['sha256'],
        )
        guest = Guest(
            fixture.images.workspace / ('guest-write' if write_mode else 'guest-verify'),
            fixture.images.signing_directory,
            image,
            hardware=GuestHardware(
                tpm=False,
                disk_readonly=True,
                extra_disk=fixture.target,
                extra_disk_readonly=not (args.console_backup and write_mode),
                backup_disk=fixture.backup,
                backup_disk_readonly=not write_mode,
            ),
        )
        try:
            sys.stdout.write(
                (
                    str(
                        'Device backup VM: '
                        + ('writing' if write_mode else 'verifying')
                        + ' the synthetic fixture.'
                    )
                )
                + '\n'
            )
            sys.stdout.flush()
            guest.start()
            if args.console_backup and write_mode:
                _check_backup_console(guest, fixture.backup, before, fixture.key)
            else:
                _check_backup_device(guest, fixture.key, report)
        finally:
            guest.close()
        after = release.file_record(fixture.backup)['sha256']
        release.require(
            release.file_record(fixture.target)['sha256'] == target_hash
            and release.file_record(image)['sha256'] == image_hash
            and (after != before if write_mode else after == before),
            'Synthetic device backup changed a protected disk.',
        )
        shutil.rmtree(fixture.images.workspace / ('assembly-' + str(sequence)))
        shutil.rmtree(fixture.images.workspace / ('guest-write' if write_mode else 'guest-verify'))


def _retry_interrupted_restore(
    fixture: _RestoreFixture, report: dict, target_hash: str, backup_hash: str
) -> None:
    shutil.rmtree(fixture.images.workspace / 'assembly-34')
    shutil.rmtree(fixture.images.workspace / 'guest-restore')
    release.require(
        shutil.disk_usage(fixture.images.workspace).free >= 8 * 1024**3,
        'Synthetic retry qualification is low on workspace space.',
    )
    retry_image = restore_assembly(fixture.images, fixture.binding, sequence=35)
    retry_hash = release.file_record(retry_image)['sha256']
    retry = Guest(
        fixture.images.workspace / 'guest-retry',
        fixture.images.signing_directory,
        retry_image,
        hardware=GuestHardware(
            tpm=False,
            disk_readonly=True,
            extra_disk=fixture.target,
            extra_disk_readonly=False,
            backup_disk=fixture.backup,
            backup_disk_readonly=True,
        ),
    )
    _check_retry_console(retry, fixture.key, report)
    release.require(
        release.file_record(fixture.target)['sha256'] == target_hash
        and release.file_record(fixture.backup)['sha256'] == backup_hash
        and release.file_record(retry_image)['sha256'] == retry_hash,
        'Synthetic retry did not recover exact original bytes.',
    )


def _run_restore_console(
    guest: Guest,
    fixture: _RestoreFixture,
    damaged_hash: str,
    args: argparse.Namespace,
    report: dict,
) -> None:
    try:
        sys.stdout.write('Restore VM: recovering a deliberately damaged synthetic target.\n')
        sys.stdout.flush()
        guest.start()
        if args.console_restore:
            _check_restore_console(guest, damaged_hash, fixture.target, fixture.key)
        else:
            _check_restore_device(guest, fixture.key, args, report)
    finally:
        guest.close()


def main() -> None:
    """Exercise the gated restore sequence on disposable backup and target media."""
    args, base, initrd, work, report = _restore_workspace()
    key = None
    try:
        with tempfile.TemporaryDirectory(
            prefix='lanrith-device-backup.', dir='/dev/shm'
        ) as private:
            secret = Path(private)
            create_test_authority(secret, '/CN=Lanrith Disposable Device Backup')
            credential = secret / 'recovery.hash'
            write_passphrase_hash(credential, b'synthetic-passphrase')
            target, state_uuid, key = encrypted_target(work, synthetic_key=True)
            table = json.loads(run('sfdisk', '--json', str(target)))['partitiontable']
            release.require(len(table['partitions']) == 1, 'Synthetic state GPT is ambiguous.')
            backup = backup_target(work, partition_mib=512, prepopulate=True)
            binding = {
                'schema': 1,
                'target_disk_by_id': '/dev/disk/by-id/virtio-lanrith-state-test',
                'state_partuuid': table['partitions'][0]['uuid'].lower(),
                'state_uuid': state_uuid,
                'backup_disk_by_id': '/dev/disk/by-id/virtio-lanrith-backup-test',
                'backup_partuuid': BACKUP_UUID,
            }
            value = recovery_configuration('/dev/disk/by-id/virtio-unused-target')
            value['administration']['root_access'] = 'disabled'
            image_inputs = ImageBuild(value, base, initrd, work, secret)
            enrolled = prepare_target_filesystem(
                image_inputs,
                RecoveryTarget(target=target, state_uuid=state_uuid, recovery_key=key),
                credential=credential,
                enroll_systemd=True,
            )
            for index in range(len(key)):
                key[index] = 0
            key = enrolled
            # These are disposable initializer artifacts, no longer used after
            # its guest has closed. Keep the target and evidence, not image copies.
            shutil.rmtree(work / 'fixture-assembly')
            shutil.rmtree(work / 'fixture-guest')
            # A second independent partition verifies that restore protects
            # non-target partitions while the parent disk is writable.
            table, target_hash = _prepare_restore_target(target, binding)
            fixture = _RestoreFixture(
                image_inputs,
                BackupBinding(credential=credential, binding=binding),
                target,
                backup,
                key,
            )
            _check_backup_modes(fixture, args, report, target_hash)
            # Corrupt only the disposable target's LUKS headers after preserving
            # its authenticated independent backup and original whole-disk hash.
            offset = table['partitions'][0]['start'] * table['sectorsize']
            metadata_size, damaged_hash = _damage_encrypted_target(offset, target, target_hash)
            release.require(
                shutil.disk_usage(work).free >= 8 * 1024**3,
                'Synthetic restore qualification is low on workspace space.',
            )
            image = restore_assembly(
                image_inputs,
                BackupBinding(credential=credential, binding=binding),
                interrupt=args.interrupt_body,
                console_mode=args.console_restore,
            )
            image_hash, backup_hash = (
                release.file_record(image)['sha256'],
                release.file_record(backup)['sha256'],
            )
            guest = Guest(
                work / 'guest-restore',
                secret,
                image,
                hardware=GuestHardware(
                    tpm=False,
                    disk_readonly=True,
                    extra_disk=target,
                    extra_disk_readonly=False,
                    backup_disk=backup,
                    backup_disk_readonly=True,
                ),
            )
            _run_restore_console(guest, fixture, damaged_hash, args, report)
            if args.interrupt_body:
                primary, secondary = _check_interrupted_headers(target, offset, metadata_size)
                release.require(
                    primary == bytes(4096)
                    and secondary == bytes(4096)
                    and release.file_record(target)['sha256'] != target_hash
                    and release.file_record(backup)['sha256'] == backup_hash
                    and release.file_record(image)['sha256'] == image_hash,
                    'Synthetic interrupted restore safety observation failed.',
                )
                # The same target and independent backup must remain usable
                # by a fresh recovery boot after the abrupt interruption.
                _retry_interrupted_restore(fixture, report, target_hash, backup_hash)
                _record_retry_result(report)
                return
            release.require(
                release.file_record(target)['sha256'] == target_hash
                and release.file_record(backup)['sha256'] == backup_hash
                and release.file_record(image)['sha256'] == image_hash,
                'Synthetic restore did not recover exact original target bytes.',
            )
            if args.console_restore:
                _record_console_restore(args, report)
                return
            _record_restore_result(report)
    finally:
        if key is not None:
            for index in range(len(key)):
                key[index] = 0
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic gated offline restore passed.\n')


if __name__ == '__main__':
    main()
