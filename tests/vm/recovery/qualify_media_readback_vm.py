#!/usr/bin/env python3
"""Exercise factory-media readback on a disposable read-only virtual device.

This tests the media verifier, not independent repair media, a physical USB,
or permission to install. Only synthetic signing material and disks are used.
"""

import datetime as dt
import shlex
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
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

CHECK = """import hashlib, os, sys
from pathlib import Path
size, expected = int(sys.argv[1]), sys.argv[2]
target = Path('/dev/disk/by-id/virtio-lanrith-readback').resolve(strict=True)
assert target.parent == Path('/dev') and target.is_block_device()
digest = hashlib.sha256()
with target.open('rb', buffering=0) as stream:
    while size:
        block = stream.read(min(1024**2, size))
        if not block:
            raise RuntimeError('Truncated synthetic medium')
        digest.update(block)
        size -= len(block)
if digest.hexdigest() != expected:
    raise RuntimeError('Synthetic medium differs from the signed provisioner')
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
                boot(guest)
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
                result = root(
                    guest,
                    shlex.join(['python3', '-I', '-c', CHECK, str(medium.stat().st_size), before]),
                    timeout=900,
                )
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
