#!/usr/bin/env python3
"""Exercise compiled backup/restore admission and the independently kept receipt."""

import argparse
import datetime as dt
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.recovery import recovery_build
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
    Guest,
    GuestHardware,
    ImageBuild,
    create_test_authority,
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

MIN_LUKS_METADATA_BYTES = 16_384


def command(guest: Guest, text: bytes) -> None:
    """Run the admitted-backup fixture command with its selected process options."""
    guest.expect(rb'recovery> ')
    guest.serial.sendall(text + b'\r')


def observed(guest: Guest, pattern: bytes, timeout: int = 600) -> bytes:
    """Read a public receipt without persisting any raw serial transcript."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        match = re.search(pattern, guest.buffer)
        if match:
            value = match.group(1)
            guest.expect(pattern)
            return value
        release.require(guest.process.poll() is None, 'Disposable recovery guest stopped.')
        time.sleep(0.2)
    raise release.ReleaseError(
        'Disposable recovery receipt was not observed: ' + guest.diagnostic()
    )


def _read_backup_receipt(guest: Guest, key: bytearray) -> tuple[bytes, bytes]:
    sys.stdout.write(
        'Admitted recovery VM: creating an authenticated backup through the standard menu.\n'
    )
    sys.stdout.flush()
    guest.start()
    guest.expect(rb'Recovery passphrase: ')
    guest.serial.sendall(b'disposable-recovery-passphrase\r')
    command(guest, b'backup')
    guest.expect(rb'Type BACKUP to confirm: ')
    command(guest, b'BACKUP')
    guest.expect(rb'Offline recovery key: ')
    guest.serial.sendall(key + b'\r')
    name = observed(guest, rb'Backup created: (backup-[0-9a-f]{32})\.')
    receipt = observed(
        guest,
        rb'Keep this receipt separately from the backup media\. SHA-256: ([0-9a-f]{64})',
    )
    guest.close()
    return name, receipt


def _damage_disposable_state(target: Path, table: dict) -> str:
    offset = table['partitions'][0]['start'] * table['sectorsize']
    with target.open('r+b', buffering=0) as stream:
        stream.seek(offset)
        header = stream.read(16)
        release.require(header[:8] == b'LUKS\xba\xbe\x00\x02', 'Disposable LUKS geometry differs.')
        metadata_size = int.from_bytes(header[8:16], 'big')
        release.require(
            MIN_LUKS_METADATA_BYTES <= metadata_size <= 4 * 1024 * 1024,
            'Disposable metadata size differs.',
        )
        for position in (offset, offset + metadata_size):
            stream.seek(position)
            stream.write(bytes(4096))
        stream.seek(offset + 32 * 1024 * 1024)
        previous = stream.read(1)
        stream.seek(offset + 32 * 1024 * 1024)
        stream.write(bytes([previous[0] ^ 1]))
        stream.flush()
        os.fsync(stream.fileno())
    return release.file_record(target)['sha256']


def _check_restore_receipts(
    guest: Guest, backup_receipt: tuple[bytes, bytes], key: bytearray, target: Path, damaged: str
) -> None:
    name, receipt = backup_receipt

    for correct in (False, True):
        command(guest, b'restore')
        guest.expect(rb'Enter backup ID: ')
        command(guest, name)
        guest.expect(rb'Offline recovery key: ')
        guest.serial.sendall(key + b'\r')
        guest.expect(rb'Enter the SHA-256 from your separately stored backup receipt: ')
        command(guest, receipt if correct else b'0' * 64)
        if not correct:
            guest.expect(rb'Restore failed\.')
            release.require(
                release.file_record(target)['sha256'] == damaged,
                'Wrong receipt changed state.',
            )
        else:
            guest.expect(rb'Type the backup ID to confirm: ')
            command(guest, name)
            guest.expect(rb'Restore completed\.', timeout=900)


def _prepare_backup_workspace(args: argparse.Namespace) -> tuple[Path, Path, Path]:
    base, initrd, work = regular(args.base), regular(args.initrd_base), args.work
    require_matching_base(base)
    release.require(
        work.is_absolute()
        and work.parent.resolve() == work.parent
        and not work.exists()
        and not args.result.exists()
        and shutil.disk_usage(work.parent).free > 12 * 1024**3,
        'Use a fresh disposable qualification workspace.',
    )
    work.mkdir(mode=0o700)
    return base, initrd, work


def _verify_restored_backup(
    target: Path, original: str, backup: Path, backup_hash: str, report: dict
) -> None:
    release.require(
        release.file_record(target)['sha256'] == original
        and release.file_record(backup)['sha256'] == backup_hash,
        'Restore did not recover exact encrypted bytes or changed its backup.',
    )
    report.update(
        result='pass',
        checks=[
            'root-disabled-signed-recovery',
            'compiled-backup-and-restore-policy',
            'no-gate-overrides',
            'initially-writable-target-protected',
            'encrypted-state-backup-with-receipt',
            'backup-source-unchanged',
            'both-LUKS-headers-and-payload-damaged',
            'wrong-receipt-denied-with-no-writes',
            'confirmed-restore-with-independent-receipt',
            'exact-encrypted-state-bytes-restored',
            'backup-unchanged',
        ],
    )


def _backup_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('base', 'initrd-base', 'work', 'result'):
        parser.add_argument('--' + name, type=Path, required=True)
    return parser.parse_args()


def _create_backup_credentials(secret: Path) -> Path:
    create_test_authority(secret, '/CN=Disposable admitted backup test')
    credential = secret / 'recovery.hash'
    write_passphrase_hash(credential, b'disposable-recovery-passphrase')
    return credential


def main() -> None:
    """Verify backup and restore admission with the receipt kept outside the test media."""
    args = _backup_arguments()
    base, initrd, work = _prepare_backup_workspace(args)
    report = {
        'schema': 1,
        'scope': 'compiled-recovery-backup-and-receipt-restore',
        'result': 'fail',
        'qualification_gates_overridden': False,
        'physical_hardware_qualified': False,
        'checks': [],
    }
    guest = key = None
    try:
        with tempfile.TemporaryDirectory(prefix='lanrith-backup-qa.', dir='/dev/shm') as temporary:
            secret = Path(temporary)
            credential = _create_backup_credentials(secret)
            target, state_uuid, key = encrypted_target(work, synthetic_key=True)
            value = recovery_configuration(
                '/dev/disk/by-id/virtio-unused-target',
                root_mib=3072,
                state_mib=4096,
                tpm='disabled',
            )
            value['administration']['root_access'] = 'disabled'
            enrolled = prepare_target_filesystem(
                ImageBuild(value, base, initrd, work, secret),
                RecoveryTarget(target=target, state_uuid=state_uuid, recovery_key=key),
                credential=credential,
                enroll_systemd=True,
            )
            for index in range(len(key)):
                key[index] = 0
            key = enrolled
            shutil.rmtree(work / 'fixture-assembly')
            table = json.loads(run('sfdisk', '--json', str(target)))['partitiontable']
            backup = backup_target(work, partition_mib=512, prepopulate=True)
            binding = {
                'schema': 1,
                'target_disk_by_id': '/dev/disk/by-id/virtio-lanrith-state-test',
                'state_partuuid': table['partitions'][0]['uuid'].lower(),
                'state_uuid': state_uuid,
                'backup_disk_by_id': '/dev/disk/by-id/virtio-lanrith-backup-test',
                'backup_partuuid': BACKUP_UUID,
            }
            assembly = work / 'recovery-assembly'
            build.assembly(
                value,
                base,
                assembly,
                version='0.1.0',
                sequence=40,
                certificate=secret / 'test.crt',
                private_key=secret / 'test.key',
                initrd_base=initrd,
            )
            recovery_build.prepare(
                assembly,
                disk_by_id=binding['target_disk_by_id'],
                credential=credential,
                state_uuid=state_uuid,
                features=recovery_build.RecoveryFeatures(
                    offline_backup=binding, operations=['backup', 'restore']
                ),
            )
            build.run(assembly)
            image = assembly / 'output/lanrith_40.raw'
            original = release.file_record(target)['sha256']
            guest = Guest(
                work / 'backup-guest',
                secret,
                image,
                hardware=GuestHardware(
                    tpm=False,
                    disk_readonly=True,
                    extra_disk=target,
                    extra_disk_readonly=False,
                    backup_disk=backup,
                    backup_disk_readonly=False,
                ),
            )
            backup_receipt = _read_backup_receipt(guest, key)
            release.require(
                release.file_record(target)['sha256'] == original, 'Backup changed encrypted state.'
            )
            backup_hash = release.file_record(backup)['sha256']
            damaged = _damage_disposable_state(target, table)
            guest = Guest(
                work / 'restore-guest',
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
            sys.stdout.write(
                'Admitted recovery VM: checking receipt denial and exact encrypted-state '
                'restoration.\n'
            )
            sys.stdout.flush()
            guest.start()
            guest.expect(rb'Recovery passphrase: ')
            guest.serial.sendall(b'disposable-recovery-passphrase\r')
            _check_restore_receipts(guest, backup_receipt, key, target, damaged)
            guest.close()
            _verify_restored_backup(target, original, backup, backup_hash, report)
    finally:
        if guest is not None:
            if report['result'] != 'pass':
                report['diagnostic'] = json.loads(guest.diagnostic())
            guest.close()
        if key is not None:
            for index in range(len(key)):
                key[index] = 0
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))


if __name__ == '__main__':
    main()
