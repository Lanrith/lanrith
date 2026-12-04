#!/usr/bin/env python3
"""Observe a damaged synthetic LUKS target without granting restore authority."""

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
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
    PROJECT,
    Guest,
    GuestHardware,
    create_test_authority,
    install_recovery_probe,
    qualification_parser,
    qualification_workspace,
    run,
    write_passphrase_hash,
)
from tests.vm.recovery.qualify_backup_preflight_vm import preflight_assembly, preflight_binding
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
        run('mkfs.ext4', '-q', '-F', '-d', str(initial), str(partition))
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
    """Generate the guest hook for the offline restore preflight checks."""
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
    observed = preflight.inspect_restore(value)
    release.require(
        observed.get('authorized_to_write') is False
        and observed.get('authorized_to_restore') is False
        and observed.get('header_authenticated') is False
        and observed.get('backup_authenticated') is False,
        'Unexpected observation.',
    )
    for changed in (
        {'state_partuuid': '12345678-1234-1234-1234-123456789abc'},
        {'backup_disk_by_id': '/dev/disk/by-id/virtio-lanrith-qa-disk'},
        {'backup_disk_by_id': value['target_disk_by_id']},
        {'backup_partuuid': '12345678-1234-1234-1234-123456789abf'},
    ):
        try:
            preflight.inspect_restore({**value, **changed})
        except (release.ReleaseError, OSError, ValueError):
            pass
        else:
            raise release.ReleaseError('Unsafe preflight was accepted.')
    print('Synthetic restore preflight passed.', flush=True)
except Exception:
    print('Synthetic restore preflight failed.', flush=True)
while True:
    time.sleep(60)
"""
    )


def _install_preflight_probe(assembly: Path, state_partuuid: str, state_uuid: str) -> None:
    initrd_root = assembly / 'mkosi.images/initrd/mkosi.extra'
    library = initrd_root / 'usr/lib/lanrith/lanrith'
    shutil.copyfile(
        PROJECT / 'lanrith/runtime/recovery/recovery_backup_preflight.py',
        library / 'runtime/recovery/recovery_backup_preflight.py',
    )
    binding = preflight_binding(state_partuuid, state_uuid)
    install_recovery_probe(initrd_root, 'lanrith-synthetic-backup-preflight', hook(binding))


def _check_damaged_state(guest: Guest) -> None:
    try:
        sys.stdout.write(
            'Restore preflight VM: checking damaged synthetic state and independent media.\n'
        )
        sys.stdout.flush()
        guest.start()
        event = guest.expect_any(
            [
                rb'Synthetic restore preflight passed\.',
                rb'Synthetic restore preflight failed\.',
            ]
        )
        release.require(event == 0, 'Synthetic restore preflight failed.')
    finally:
        guest.close()


def main() -> None:
    """Observe the damaged test target and verify the restore preflight result."""
    parser = qualification_parser(__doc__)
    args = parser.parse_args()
    base, initrd, work, matched = qualification_workspace(args)
    report = {
        'schema': 1,
        'scope': 'synthetic-damaged-header-restore-preflight-only',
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
            # Corrupt only the new synthetic partition, after binding its GPT.
            # This deliberately damages both LUKS2 metadata copies.
            release.require(
                target == work / 'synthetic-encrypted-target.raw'
                and target.is_file()
                and not target.is_symlink(),
                'Synthetic restore target is unsafe.',
            )
            with target.open('r+b') as stream:
                stream.seek(2048 * 512)
                stream.write(bytes(16 * 1024 * 1024))
                stream.flush()
                os.fsync(stream.fileno())
            header = work / 'synthetic-damaged-header'
            with target.open('rb') as stream:
                stream.seek(2048 * 512)
                header.write_bytes(stream.read(16 * 1024 * 1024))
            probe = subprocess.run(
                [build_tool('cryptsetup'), 'isLuks', str(header)],
                check=False,
                capture_output=True,
                timeout=30,
            )
            release.require(probe.returncode != 0, 'Synthetic LUKS header was not damaged.')
            header.unlink()
            target_hash, backup_hash = (
                release.file_record(target)['sha256'],
                release.file_record(backup)['sha256'],
            )
            assembly = preflight_assembly(base, initrd, work, secret)
            _install_preflight_probe(assembly, state_partuuid, state_uuid)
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
            _check_damaged_state(guest)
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
                    'damaged-luks-header',
                    'bound-gpt-and-ext4-observation',
                    'wrong-partuuid-denied',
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
    sys.stdout.write('Synthetic restore preflight passed.\n')


if __name__ == '__main__':
    main()
