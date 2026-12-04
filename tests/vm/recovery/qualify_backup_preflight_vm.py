#!/usr/bin/env python3
"""Inspect synthetic offline backup disks without authorizing or performing writes."""

import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.executables import build_tool
from lanrith.build.recovery import recovery_build
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
    PROJECT,
    Guest,
    GuestHardware,
    create_test_authority,
    install_recovery_probe,
    qualification_parser,
    qualification_workspace,
    recovery_configuration,
    run,
    write_passphrase_hash,
)
from tests.vm.recovery.qualify_recovery_console import encrypted_target

BACKUP_UUID = '12345678-1234-1234-1234-123456789abe'


def backup_target(work: Path, *, partition_mib: int = 256, prepopulate: bool = False) -> Path:
    """Create an independent synthetic ext4 partition on a disposable disk."""
    partition, disk = work / 'synthetic-backup-partition', work / 'synthetic-backup.raw'
    with partition.open('xb') as stream:
        stream.truncate(partition_mib * 1024 * 1024)
    if prepopulate:
        initial = work / 'synthetic-backup-initial'
        initial.mkdir(mode=0o700)
        (initial / 'lanrith-backups').mkdir(mode=0o700)
        run('mkfs.ext4', '-q', '-F', '-O', 'verity', '-d', str(initial), str(partition))
    else:
        run('mkfs.ext4', '-q', '-F', str(partition))
    with disk.open('xb') as stream:
        stream.truncate((partition_mib + 64) * 1024 * 1024)
    table = (
        'label: gpt\nunit: sectors\n\n'
        f'start=2048,size={partition_mib * 2048},type=0fc63daf-8483-4772-8e79-3d69d8477de4,'
        'uuid=12345678-1234-1234-1234-123456789abe,name="lanrith-backup"\n'
    ).encode()
    result = subprocess.run(
        [build_tool('sfdisk'), '--no-reread', str(disk)],
        check=False,
        input=table,
        capture_output=True,
        timeout=30,
    )
    release.require(result.returncode == 0, 'Synthetic backup GPT creation failed.')
    with partition.open('rb') as source, disk.open('r+b') as target:
        target.seek(2048 * 512)
        shutil.copyfileobj(source, target, 1024 * 1024)
        target.flush()
        os.fsync(target.fileno())
    partition.unlink()
    return disk


def hook(value: dict) -> str:
    """Generate the guest hook that checks read-only backup preflight."""
    return (
        """#!/usr/bin/python3 -I
import sys, time

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.recovery import recovery_backup_preflight as preflight
from lanrith.contracts.release import release

value = """
        + repr(value)
        + """
try:
    observed = preflight.inspect(value)
    release.require(
        observed.get('authorized_to_write') is False
        and observed.get('authorized_to_restore') is False,
        'Unexpected observation.',
    )
    for changed in (
        {'state_uuid': '12345678-1234-1234-1234-123456789abc'},
        {'backup_disk_by_id': '/dev/disk/by-id/virtio-lanrith-qa-disk'},
        {'backup_disk_by_id': value['target_disk_by_id']},
        {'backup_partuuid': '12345678-1234-1234-1234-123456789abf'},
    ):
        try:
            preflight.inspect({**value, **changed})
        except (release.ReleaseError, OSError, ValueError):
            pass
        else:
            raise release.ReleaseError('Unsafe preflight was accepted.')
    print('Synthetic backup preflight passed.', flush=True)
except Exception:
    print('Synthetic backup preflight failed.', flush=True)
while True:
    time.sleep(60)
"""
    )


def preflight_assembly(base: Path, initrd: Path, work: Path, secret: Path) -> Path:
    """Prepare the signed recovery image workspace for an offline filesystem probe."""
    value = recovery_configuration('/dev/disk/by-id/virtio-unused-target')
    value['administration']['root_access'] = 'disabled'
    assembly = work / 'assembly'
    build.assembly(
        value,
        base,
        assembly,
        version='0.1.0',
        sequence=32,
        certificate=secret / 'test.crt',
        private_key=secret / 'test.key',
        initrd_base=initrd,
    )
    recovery_build.prepare(
        assembly,
        disk_by_id='/dev/disk/by-id/virtio-lanrith-state-test',
        credential=secret / 'recovery.hash',
    )
    return assembly


def preflight_binding(state_partuuid: str, state_uuid: str) -> dict:
    """Bind the recovery probe to its disposable state and backup partitions."""
    return {
        'schema': 1,
        'target_disk_by_id': '/dev/disk/by-id/virtio-lanrith-state-test',
        'state_partuuid': state_partuuid,
        'state_uuid': state_uuid,
        'backup_disk_by_id': '/dev/disk/by-id/virtio-lanrith-backup-test',
        'backup_partuuid': BACKUP_UUID,
    }


def main() -> None:
    """Inspect backup preflight results on synthetic disks and verify their read-only state."""
    parser = qualification_parser(__doc__)
    args = parser.parse_args()
    base, initrd, work, matched = qualification_workspace(args)
    report = {
        'schema': 1,
        'scope': 'synthetic-offline-backup-preflight-only',
        'result': 'fail',
        'branch_overlay_files_matched': matched,
        'physical_homelab_qualified': False,
        'backup_or_restore_authorized': False,
        'independent_repair_media_admitted': False,
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    key = None
    try:
        with tempfile.TemporaryDirectory(
            prefix='lanrith-backup-preflight.', dir='/dev/shm'
        ) as private:
            secret = Path(private)
            create_test_authority(secret, '/CN=Lanrith Disposable Backup Preflight')
            credential = secret / 'recovery.hash'
            write_passphrase_hash(credential, b'synthetic-passphrase')
            target, state_uuid, key = encrypted_target(work, synthetic_key=True)
            table = json.loads(run('sfdisk', '--json', str(target)))['partitiontable']
            release.require(len(table['partitions']) == 1, 'Synthetic state GPT is ambiguous.')
            state_partuuid = table['partitions'][0]['uuid'].lower()
            backup = backup_target(work)
            target_hash, backup_hash = (
                release.file_record(target)['sha256'],
                release.file_record(backup)['sha256'],
            )
            assembly = preflight_assembly(base, initrd, work, secret)
            initrd_root = assembly / 'mkosi.images/initrd/mkosi.extra'
            library = initrd_root / 'usr/lib/lanrith/lanrith'
            shutil.copyfile(
                PROJECT / 'lanrith/runtime/recovery/recovery_backup_preflight.py',
                library / 'runtime/recovery/recovery_backup_preflight.py',
            )
            binding = preflight_binding(state_partuuid, state_uuid)
            install_recovery_probe(initrd_root, 'lanrith-synthetic-backup-preflight', hook(binding))
            build.run(assembly)
            recovery = assembly / 'output/lanrith_32.raw'
            recovery_hash = release.file_record(recovery)['sha256']
            guest = Guest(
                work / 'guest',
                secret,
                recovery,
                hardware=GuestHardware(
                    tpm=False,
                    disk_readonly=True,
                    extra_disk=target,
                    extra_disk_readonly=True,
                    backup_disk=backup,
                ),
            )
            try:
                sys.stdout.write('Backup preflight VM: checking independent virtual disks.\n')
                sys.stdout.flush()
                guest.start()
                event = guest.expect_any(
                    [
                        rb'Synthetic backup preflight passed\.',
                        rb'Synthetic backup preflight failed\.',
                    ]
                )
                release.require(event == 0, 'Synthetic backup preflight failed.')
            finally:
                guest.close()
            release.require(
                release.file_record(target)['sha256'] == target_hash
                and release.file_record(backup)['sha256'] == backup_hash
                and release.file_record(recovery)['sha256'] == recovery_hash,
                'Synthetic preflight changed a read-only disk.',
            )
            report.update(
                result='pass',
                checks=[
                    'secure-boot-recovery-root',
                    'independent-bound-disks',
                    'luks-uuid-and-ext4-observation',
                    'wrong-uuid-denied',
                    'disk-alias-denied',
                    'wrong-partition-denied',
                    'read-only-disks-unchanged',
                    'no-write-or-restore-authorization',
                ],
            )
    finally:
        if key is not None:
            for index in range(len(key)):
                key[index] = 0
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic backup preflight passed.\n')


if __name__ == '__main__':
    main()
