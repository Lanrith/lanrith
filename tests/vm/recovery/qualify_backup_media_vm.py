#!/usr/bin/env python3
"""Exercise a synthetic backup fixture on separate virtual media only.

The writable operation is a test-only initrd hook with fixed disposable VM
devices. It is not a recovery command and does not authorize production writes.
"""

import datetime as dt
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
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
    qualification_workspace,
    recovery_configuration,
    run,
    write_passphrase_hash,
)
from tests.vm.recovery.qualify_backup_preflight_vm import BACKUP_UUID, backup_target
from tests.vm.recovery.qualify_recovery_console import encrypted_target


def hook(value: dict, *, write_mode: bool) -> str:
    """Generate the guest hook for the offline backup media checks."""
    return (
        """#!/usr/bin/python3 -I
import hashlib, json, os, shutil, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.recovery import (
    recovery_backup_files as files,
    recovery_backup_preflight as preflight,
)
from lanrith.contracts.release import release
from lanrith.runtime.update import update

value = """
        + repr(value)
        + """
write_mode = """
        + repr(write_mode)
        + """
point = None
secret = bytearray(b'synthetic-state-key')
try:
    observation = preflight.inspect(value)
    release.require(
        observation.get('authorized_to_write') is False
        and observation.get('authorized_to_restore') is False,
        'Unexpected preflight authority.',
    )
    target = Path(value['target_disk_by_id']).resolve(strict=True)
    destination = Path(value['backup_disk_by_id']).resolve(strict=True)
    release.require(
        str(target) == '/dev/vdb' and str(destination) == '/dev/vdc',
        'Synthetic test disk identities differ.',
    )
    state = '/dev/vdb1'
    media = '/dev/vdc1'
    release.require(
        update.command(['blockdev', '--getro', str(target)]).strip() == '1'
        and update.command(['blockdev', '--getro', state]).strip() == '1',
        'Synthetic state is not read-only.',
    )
    point = Path(tempfile.mkdtemp(prefix='synthetic-backup-media.', dir='/run'))
    options = ('rw' if write_mode else 'ro,noload') + ',nodev,nosuid,noexec'
    update.command(['mount', '-t', 'ext4', '-o', options, '--', media, str(point)])
    release.require(point.is_mount(), 'Synthetic backup medium did not mount.')
    observed = json.loads(
        update.command(
            [
                'findmnt',
                '--uniq',
                '--json',
                '--target',
                str(point),
                '--output',
                'SOURCE,FSTYPE,TARGET,OPTIONS',
            ]
        )
    )['filesystems']
    release.require(
        len(observed) == 1
        and observed[0]['target'] == str(point)
        and observed[0]['fstype'] == 'ext4'
        and Path(observed[0]['source']).resolve() == Path(media)
        and (
            {'nodev', 'nosuid', 'noexec', 'rw' if write_mode else 'ro'}
            <= set(observed[0]['options'].split(','))
        ),
        'Synthetic backup mount differs.',
    )
    directory = point / 'synthetic-backups'
    binding = {'image_id': 'lanrith', 'volume_uuid': value['state_uuid']}
    identity = files.BackupIdentity(**binding)
    if write_mode:
        directory.mkdir(mode=0o700)
        source = Path('/run/synthetic-encrypted-state-copy')
        with open(state, 'rb', buffering=0) as src, source.open('xb') as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)
            dst.flush()
            os.fsync(dst.fileno())
        release.require(
            source.stat().st_size == observation['state_size'], 'Synthetic state copy size differs.'
        )
        good = create_fixture(directory, source, secret, **binding)
        bad = create_fixture(directory, source, secret, **binding)
        release.require(
            not files.inspect(directory, good, secret, identity=identity)['authorized_to_restore'],
            'Synthetic backup granted restore authority.',
        )
        with (directory / bad / 'payload').open('r+b') as stream:
            stream.seek(32 * 1024 * 1024)
            original = stream.read(1)
            release.require(len(original) == 1, 'Synthetic backup is truncated.')
            stream.seek(32 * 1024 * 1024)
            stream.write(bytes([original[0] ^ 1]))
            stream.flush()
            os.fsync(stream.fileno())
        source.unlink()
    else:
        names = sorted(path.name for path in directory.iterdir())
        release.require(len(names) == 2, 'Synthetic backup count differs.')
        good = []
        rejected = []
        for name in names:
            try:
                result = files.inspect(directory, name, secret, identity=identity)
            except release.ReleaseError:
                rejected.append(name)
            else:
                release.require(
                    result['authorized_to_restore'] is False, 'Unexpected restore authority.'
                )
                good.append(name)
        release.require(len(good) == len(rejected) == 1, 'Synthetic tamper check differs.')
        try:
            files.inspect(directory, good[0], bytearray(b'wrong-synthetic-key'), identity=identity)
        except release.ReleaseError:
            pass
        else:
            raise release.ReleaseError('Synthetic backup accepted a wrong key.')

        def digest(path):
            value = hashlib.sha256()
            with open(path, 'rb', buffering=0) as stream:
                while chunk := stream.read(1024 * 1024):
                    value.update(chunk)
            return value.digest()

        release.require(
            digest(state) == digest(directory / good[0] / 'payload'),
            'Synthetic backup differs from the encrypted state.',
        )
    update.command(['umount', '--', str(point)])
    release.require(not point.is_mount(), 'Synthetic backup remains mounted.')
    point.rmdir()
    point = None
    print(
        'Synthetic backup media ' + ('write' if write_mode else 'verify') + ' passed.', flush=True
    )
except Exception:
    print(
        'Synthetic backup media ' + ('write' if write_mode else 'verify') + ' failed.', flush=True
    )
finally:
    for index in range(len(secret)):
        secret[index] = 0
    if point is not None and point.is_mount():
        try:
            update.command(['umount', '--', str(point)])
        except Exception:
            pass
while True:
    time.sleep(60)
"""
    )


def assembly(
    inputs: ImageBuild,
    credential: Path,
    binding: dict,
    sequence: int,
    *,
    write_mode: bool,
) -> Path:
    """Build the recovery guest with the selected backup media and credential bindings."""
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
    recovery_build.prepare(
        workspace, disk_by_id='/dev/disk/by-id/virtio-lanrith-state-test', credential=credential
    )
    initrd_root = workspace / 'mkosi.images/initrd/mkosi.extra'
    library = initrd_root / 'usr/lib/lanrith/lanrith'
    for name in (
        'runtime/recovery/recovery_backup_preflight.py',
        'runtime/recovery/recovery_backup_auth.py',
        'runtime/recovery/recovery_backup_files.py',
    ):
        (library / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PROJECT / 'lanrith' / name, library / name)
    install_recovery_probe(
        initrd_root, 'lanrith-synthetic-backup-media', hook(binding, write_mode=write_mode)
    )
    build.run(workspace)
    return workspace / 'output' / f'lanrith_{sequence}.raw'


def main() -> None:
    """Exercise backup and media handling with a synthetic payload in the disposable guest."""
    parser = qualification_parser(__doc__)
    args = parser.parse_args()
    base, initrd, work, matched = qualification_workspace(args)
    report = {
        'schema': 1,
        'scope': 'synthetic-backup-media-fixture-only',
        'result': 'fail',
        'branch_overlay_files_matched': matched,
        'physical_homelab_qualified': False,
        'production_backup_authorized': False,
        'restore_authorized': False,
        'independent_repair_media_admitted': False,
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    key = None
    try:
        with tempfile.TemporaryDirectory(prefix='lanrith-backup-media.', dir='/dev/shm') as private:
            secret = Path(private)
            create_test_authority(secret, '/CN=Lanrith Disposable Backup Media')
            credential = secret / 'recovery.hash'
            write_passphrase_hash(credential, b'synthetic-passphrase')
            target, state_uuid, key = encrypted_target(work, synthetic_key=True)
            table = json.loads(run('sfdisk', '--json', str(target)))['partitiontable']
            release.require(len(table['partitions']) == 1, 'Synthetic state GPT is ambiguous.')
            backup = backup_target(work, partition_mib=512)
            target_hash, empty_hash = (
                release.file_record(target)['sha256'],
                release.file_record(backup)['sha256'],
            )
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
            for write_mode, sequence in ((True, 32), (False, 33)):
                image = assembly(
                    ImageBuild(value, base, initrd, work, secret),
                    credential,
                    binding,
                    sequence,
                    write_mode=write_mode,
                )
                image_hash = release.file_record(image)['sha256']
                before = release.file_record(backup)['sha256']
                guest = Guest(
                    work / ('guest-write' if write_mode else 'guest-verify'),
                    secret,
                    image,
                    hardware=GuestHardware(
                        tpm=False,
                        disk_readonly=True,
                        extra_disk=target,
                        extra_disk_readonly=True,
                        backup_disk=backup,
                        backup_disk_readonly=not write_mode,
                    ),
                )
                try:
                    sys.stdout.write(
                        (
                            str(
                                'Backup media VM: '
                                + ('writing' if write_mode else 'verifying')
                                + ' the synthetic fixture.'
                            )
                        )
                        + '\n'
                    )
                    sys.stdout.flush()
                    guest.start()
                    event = guest.expect_any(
                        [
                            rb'Synthetic backup media (?:write|verify) passed\.',
                            rb'Synthetic backup media (?:write|verify) failed\.',
                        ]
                    )
                    release.require(event == 0, 'Synthetic backup media fixture failed.')
                finally:
                    guest.close()
                after = release.file_record(backup)['sha256']
                release.require(
                    release.file_record(target)['sha256'] == target_hash
                    and release.file_record(image)['sha256'] == image_hash
                    and (after != before if write_mode else after == before),
                    'Synthetic backup media changed unexpectedly.',
                )
                if write_mode:
                    release.require(after != empty_hash, 'Synthetic backup media remained empty.')
            report.update(
                result='pass',
                checks=[
                    'test-only-separate-virtual-backup-media',
                    'read-only-encrypted-source',
                    'authenticated-synthetic-copy',
                    'wrong-key-rejected',
                    'tampered-copy-rejected',
                    'independent-read-only-verification',
                    'source-unchanged',
                    'verification-media-unchanged',
                    'no-production-backup-or-restore-authority',
                ],
            )
    finally:
        if key is not None:
            for index in range(len(key)):
                key[index] = 0
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic backup media fixture passed.\n')


if __name__ == '__main__':
    main()
