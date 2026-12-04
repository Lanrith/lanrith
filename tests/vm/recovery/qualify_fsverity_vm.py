#!/usr/bin/env python3
"""Exercise fs-verity only on a newly created disposable virtual filesystem."""

import datetime as dt
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
    PROJECT,
    Guest,
    GuestHardware,
    create_test_authority,
    install_recovery_probe,
    qualification_parser,
    qualification_workspace,
)
from tests.vm.recovery.qualify_backup_preflight_vm import backup_target, preflight_assembly

HOOK = """#!/usr/bin/python3 -I
import os, sys, time
from pathlib import Path

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.factory import factory
from lanrith.runtime.recovery import recovery_backup_verity as verity
from lanrith.contracts.release import release
from lanrith.runtime.update import update

point = Path('/run/synthetic-fsverity')
mounted = False
fd = None
try:
    factory.secure_boot()
    recovery_disk, _ = factory.verified_root('/sysroot')
    target = Path('/dev/disk/by-id/virtio-lanrith-state-test').resolve(strict=True)
    release.require(
        str(target) == '/dev/vdb' and str(target) != recovery_disk,
        'Synthetic disk identity differs.',
    )
    point.mkdir(mode=0o700)
    update.command(
        ['mount', '-t', 'ext4', '-o', 'rw,nodev,nosuid,noexec', '--', '/dev/vdb1', str(point)]
    )
    mounted = True
    payload = point / 'lanrith-backups' / 'synthetic-payload'
    with payload.open('xb') as stream:
        stream.write(b'synthetic encrypted fixture')
        stream.flush()
        os.fsync(stream.fileno())
    payload.chmod(0o600)
    fd = os.open(payload, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        measurement = verity.enable(fd)
    except release.ReleaseError as error:
        cause = error.__context__
        number = (
            cause.errno
            if isinstance(cause, OSError) and type(cause.errno) is int and 1 <= cause.errno <= 4095
            else 0
        )
        print('Synthetic fsverity errno: ' + str(number), flush=True)
        raise
    release.require(
        len(measurement) == 32 and verity.measure(fd) == measurement,
        'Synthetic fsverity measurement differs.',
    )
    try:
        writable = os.open(payload, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        pass
    else:
        os.close(writable)
        raise release.ReleaseError('Synthetic verity payload remained writable.')
    os.close(fd)
    fd = None
    update.command(['umount', '--', str(point)])
    mounted = False
    point.rmdir()
    print('Synthetic fsverity passed.', flush=True)
except Exception:
    print('Synthetic fsverity failed.', flush=True)
finally:
    if fd is not None:
        os.close(fd)
    if mounted:
        try:
            update.command(['umount', '--', str(point)])
        except Exception:
            pass
while True:
    time.sleep(60)
"""


def main() -> None:
    """Check fs-verity behavior on a freshly created disposable filesystem."""
    parser = qualification_parser(__doc__)
    args = parser.parse_args()
    base, initrd, work, matched = qualification_workspace(args)
    report = {
        'schema': 1,
        'scope': 'synthetic-fsverity-filesystem-only',
        'result': 'fail',
        'branch_overlay_files_matched': matched,
        'physical_homelab_qualified': False,
        'backup_or_restore_authorized': False,
        'independent_repair_media_admitted': False,
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    try:
        with tempfile.TemporaryDirectory(prefix='lanrith-fsverity.', dir='/dev/shm') as private:
            secret = Path(private)
            create_test_authority(secret, '/CN=Lanrith Disposable Verity Fixture')
            salt = bytes.fromhex('42' * 16)
            digest = hashlib.scrypt(
                b'synthetic-passphrase',
                salt=salt,
                n=32768,
                r=8,
                p=1,
                dklen=32,
                maxmem=64 * 1024 * 1024,
            )
            credential = secret / 'recovery.hash'
            credential.write_text('scrypt:32768:8:1:' + salt.hex() + ':' + digest.hex() + '\n')
            credential.chmod(0o600)
            disk = backup_target(work, partition_mib=256, prepopulate=True)
            assembly = preflight_assembly(base, initrd, work, secret)
            root = assembly / 'mkosi.images/initrd/mkosi.extra'
            library = root / 'usr/lib/lanrith/lanrith'
            for name in (
                'runtime/recovery/recovery_backup_auth.py',
                'runtime/recovery/recovery_backup_verity.py',
            ):
                (library / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(PROJECT / 'lanrith' / name, library / name)
            install_recovery_probe(root, 'lanrith-synthetic-fsverity', HOOK)
            build.run(assembly)
            image = assembly / 'output/lanrith_32.raw'
            image_hash = release.file_record(image)['sha256']
            guest = Guest(
                work / 'guest',
                secret,
                image,
                hardware=GuestHardware(
                    tpm=False, disk_readonly=True, extra_disk=disk, extra_disk_readonly=False
                ),
            )
            try:
                sys.stdout.write('fs-verity VM: checking the disposable filesystem.\n')
                sys.stdout.flush()
                guest.start()
                event = guest.expect_any(
                    [rb'Synthetic fsverity passed\.', rb'Synthetic fsverity failed\.']
                )
                if event != 0:
                    report['diagnostic'] = json.loads(guest.last_diagnostic)
                release.require(event == 0, 'Synthetic fs-verity filesystem test failed.')
            finally:
                guest.close()
            release.require(
                release.file_record(image)['sha256'] == image_hash,
                'Synthetic recovery image changed.',
            )
            report.update(
                result='pass',
                checks=[
                    'secure-boot-recovery-root',
                    'disposable-ext4-verity',
                    'enable-and-measure',
                    'write-rejected',
                    'recovery-image-unchanged',
                    'no-restore-authority',
                ],
            )
    finally:
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic fs-verity filesystem test passed.\n')


if __name__ == '__main__':
    main()
