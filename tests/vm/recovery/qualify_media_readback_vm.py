#!/usr/bin/env python3
"""Exercise factory-media readback on a disposable read-only virtual device.

This tests the media verifier, not independent repair media, a physical USB,
or permission to install. Only synthetic signing material and disks are used.
"""

import datetime as dt
import hashlib
import shlex
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
    PROJECT,
    Guest,
    GuestHardware,
    ImageBuild,
    boot,
    create_test_authority,
    factory_medium,
    image,
    install_factory_guest,
    qualification_parser,
    qualification_workspace,
    root,
)
from tests.vm.recovery.fallback_fixture import serial_configuration

CHECK = """import importlib.util, json, os, re, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.contracts.release import release

spec = importlib.util.spec_from_file_location(
    'lanrith.build.media.media', '/run/lanrith-media-qualification.py'
)
media = importlib.util.module_from_spec(spec)
spec.loader.exec_module(media)
target = Path('/dev/disk/by-id/virtio-lanrith-readback').resolve(strict=True)
if target.parent != Path('/dev') or not re.fullmatch(r'[A-Za-z0-9_.-]+', target.name):
    raise RuntimeError('Synthetic media device is unsafe')
listing = json.loads(
    subprocess.run(
        ['lsblk', '--json', '--paths', '--output', 'NAME,TYPE,PARTLABEL', str(target)],
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout
)
pending = list(listing['blockdevices'])
matches = []
while pending:
    item = pending.pop()
    pending.extend(item.get('children', []))
    if item.get('type') == 'part' and item.get('partlabel') == 'lanrith-factory-media':
        matches.append(item['name'])
if len(matches) != 1:
    raise RuntimeError('Synthetic payload device is ambiguous')
point = Path(tempfile.mkdtemp(prefix='lanrith-test-release.', dir='/run'))
try:
    subprocess.run(
        [
            'mount',
            '-t',
            'ext4',
            '-o',
            'ro,noload,nodev,nosuid,noexec',
            '--',
            matches[0],
            str(point),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    if not point.is_mount():
        raise RuntimeError('Synthetic payload is not mounted')
    certificate = Path('/usr/share/lanrith/owner.crt')
    manifest = release.verify(point / 'release', certificate, purpose='factory', image_id='lanrith')
    media.verify(str(target), point / 'release', certificate, manifest)
finally:
    if point.is_mount():
        subprocess.run(['umount', '--', str(point)], check=True, capture_output=True, timeout=30)
        if point.is_mount():
            raise RuntimeError('Synthetic payload remains mounted')
    point.rmdir()
print('Synthetic media readback passed.')
"""


def main() -> None:
    """Read back factory media through the guest's read-only virtual device."""
    parser = qualification_parser(__doc__)
    args = parser.parse_args()
    base, initrd, work, matched = qualification_workspace(args)
    report = {
        'schema': 1,
        'scope': 'synthetic-factory-media-readback-only',
        'result': 'fail',
        'independent_repair_media_qualified': False,
        'physical_homelab_qualified': False,
        'branch_overlay_files_matched': matched,
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    try:
        with ExitStack() as resources:
            secret = Path(
                resources.enter_context(
                    tempfile.TemporaryDirectory(prefix='lanrith-media-vm.', dir='/dev/shm')
                )
            )
            create_test_authority(secret, '/CN=Lanrith Disposable Media VM')
            value = serial_configuration(resources, secret)
            assembly, identity, first = image(ImageBuild(value, base, initrd, work, secret), 9)
            disk = work / 'installed.raw'
            with disk.open('xb') as stream:
                stream.truncate(40 * 1024**3)
            medium = factory_medium(assembly, identity, first, work, secret)
            before = release.file_record(medium)['sha256']
            guest = Guest(
                work / 'guest',
                secret,
                disk,
                hardware=GuestHardware(medium=medium, tpm=True, hotplug_port=True),
            )
            try:
                sys.stdout.write('Media VM: installing synthetic accepted image.\n')
                sys.stdout.flush()
                install_factory_guest(guest)
                boot(guest, first=True)
                # Attach the same synthetic medium only after boot to avoid
                # duplicate PARTUUIDs during root discovery. QEMU enforces RO.
                guest.control(
                    'blockdev-add',
                    {
                        'node-name': 'lanrith-media-file',
                        'driver': 'file',
                        'filename': str(medium),
                        'read-only': True,
                    },
                )
                guest.control(
                    'blockdev-add',
                    {
                        'node-name': 'lanrith-media-raw',
                        'driver': 'raw',
                        'file': 'lanrith-media-file',
                        'read-only': True,
                    },
                )
                guest.control(
                    'device_add',
                    {
                        'driver': 'virtio-blk-pci',
                        'id': 'lanrith-readback-device',
                        'drive': 'lanrith-media-raw',
                        'serial': 'lanrith-readback',
                        'bus': 'lanrith-hotplug-port',
                    },
                )
                root(guest, 'udevadm settle --timeout=30')
                module = (PROJECT / 'lanrith/build/media/media.py').read_bytes()
                upload_command = 'sudo sh -c ' + shlex.quote(
                    'umask 077; cat > /run/lanrith-media-qualification.py'
                )
                sent = subprocess.run(
                    guest.ssh_arguments(upload_command),
                    check=False,
                    input=module,
                    capture_output=True,
                    env=guest.environment,
                    timeout=60,
                )
                release.require(sent.returncode == 0, 'Synthetic verifier upload failed.')
                uploaded_hash = root(
                    guest, 'sha256sum /run/lanrith-media-qualification.py'
                ).stdout.split()[0]
                release.require(
                    uploaded_hash == hashlib.sha256(module).hexdigest().encode('ascii'),
                    'Synthetic verifier changed during upload.',
                )
                sys.stdout.write('Media VM: verifying the read-only virtual medium.\n')
                sys.stdout.flush()
                result = root(guest, 'python3 -I -c ' + shlex.quote(CHECK), timeout=900)
                release.require(
                    b'Synthetic media readback passed.' in result.stdout,
                    'Synthetic media verifier did not complete.',
                )
                guest.poweroff()
                release.require(
                    release.file_record(medium)['sha256'] == before,
                    'Synthetic read-only media bytes changed.',
                )
                report.update(
                    result='pass',
                    checks=[
                        'signed-factory-install',
                        'post-boot-read-only-hotplug',
                        'signed-factory-release',
                        'real-block-device-readback',
                        'restricted-payload-mount',
                        'media-bytes-unchanged',
                    ],
                )
            finally:
                guest.close()
    finally:
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic factory-media readback VM passed.\n')


if __name__ == '__main__':
    main()
