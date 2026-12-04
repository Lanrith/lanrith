#!/usr/bin/env python3
"""Observe a bound fallback in a synthetic signed initrd on real VM devices.

The test-only initrd hook invokes the observer. It does not select a fallback,
establish policy compatibility or authorize boot, and is not a repair image.
"""

import datetime as dt
import json
import sys
import tempfile
import time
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
from tests.vm.recovery.fallback_fixture import (
    accept_factory_install,
    damage_fallback_root,
    prepare_candidate,
    serial_configuration,
    stage_candidate,
)

SECTOR_BYTES = 512
UPDATED_SEQUENCE = 10
MIN_ROOT_SECTORS = 2


HOOK = """#!/usr/bin/python3 -I
import json, os, sys
from pathlib import Path

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.boot import early_failure

identity = json.loads(Path('/usr/share/lanrith/initrd-failure.json').read_bytes())
result = early_failure.observe_failed_boot(identity)
if result.get('authorized_to_boot') is not False or result.get('sequence') != 9:
    raise RuntimeError('Unexpected synthetic observation')
with open('/dev/ttyS0', 'w') as console:
    print('Synthetic bound fallback observation passed.', file=console, flush=True)
"""


def _check_candidate_boot(guest: Guest, before: bytes, report: dict) -> None:
    boot(guest)
    release.require(
        b'Synthetic bound fallback observation passed.' in guest.buffer,
        'Synthetic initrd observation marker was not observed.',
    )
    current = json.loads(guest.ssh('lanrith-runtime status').stdout)
    release.require(
        current['deployment_sequence'] == UPDATED_SEQUENCE,
        'Synthetic candidate did not boot.',
    )
    after = root(guest, 'sha256sum /var/lib/lanrith/bound-probe; cat /etc/machine-id').stdout
    release.require(before == after, 'Synthetic persistent state or identity changed.')
    guest.poweroff()
    report.update(
        result='pass',
        checks=[
            'signed-factory-install',
            'signed-bound-candidate',
            'initrd-esp-and-fallback-partition-observation',
            'candidate-boot',
            'state-preserved',
            'no-boot-authorization',
        ],
    )


def _install_observation_hook(overlay: Path) -> None:
    hook = overlay / 'usr/bin/lanrith-test-bound-observation'
    hook.write_text(HOOK)
    hook.chmod(0o755)
    unit = overlay / 'usr/lib/systemd/system/lanrith-factory.service'
    with unit.open('a') as stream:
        stream.write('ExecStartPre=/usr/bin/lanrith-test-bound-observation\n')


def _check_corruption_hold(guest: Guest, report: dict) -> None:
    guest.start()
    guest.expect(rb'Fallback partition differs from binding\.')
    guest.expect(rb'Automatic fallback unavailable; holding for recovery\.')
    time.sleep(10)
    release.require(
        guest.process.poll() is None,
        'Synthetic rejection did not remain in recovery hold.',
    )
    report.update(
        result='pass',
        checks=[
            'signed-factory-install',
            'signed-bound-candidate',
            'confirmed-fallback-byte-corruption',
            'initrd-rejected-corrupted-fallback',
            'recovery-hold-observed',
            'no-boot-authorization',
        ],
    )


def main() -> None:
    """Observe the signed fallback binding from the test initrd on its virtual devices."""
    parser = qualification_parser(__doc__)
    parser.add_argument(
        '--corrupt-fallback',
        action='store_true',
        help='Corrupt only the disposable accepted root and require recovery hold',
    )
    args = parser.parse_args()
    base, initrd, work, matched_files = qualification_workspace(args)
    report = {
        'schema': 1,
        'scope': 'synthetic-bound-initrd-observation-only',
        'result': 'fail',
        'physical_homelab_qualified': False,
        'automatic_fallback_qualified': False,
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    report['branch_overlay_files_matched'] = matched_files
    try:
        with ExitStack() as resources:
            secret = Path(
                resources.enter_context(
                    tempfile.TemporaryDirectory(prefix='lanrith-bound-vm.', dir='/dev/shm')
                )
            )
            create_test_authority(secret, '/CN=Lanrith Disposable Bound VM')
            value = serial_configuration(resources, secret)
            image_inputs = ImageBuild(value, base, initrd, work, secret)
            assembly, identity, first = image(image_inputs, 9)
            disk = work / 'installed.raw'
            with disk.open('xb') as stream:
                stream.truncate(40 * 1024**3)
            medium = factory_medium(assembly, identity, first, work, secret)
            guest = Guest(
                work / 'guest', secret, disk, hardware=GuestHardware(medium=medium, tpm=True)
            )
            try:
                sys.stdout.write('Bound VM: installing synthetic accepted image.\n')
                sys.stdout.flush()
                install_factory_guest(guest)
                esp_uuid = accept_factory_install(guest)
                root(guest, 'printf synthetic-bound-state > /var/lib/lanrith/bound-probe')
                before = root(
                    guest, 'sha256sum /var/lib/lanrith/bound-probe; cat /etc/machine-id'
                ).stdout
                second, candidate, overlay = prepare_candidate(image_inputs, first, esp_uuid)
                _install_observation_hook(overlay)
                stage_candidate(guest, image_inputs, second, candidate)
                if args.corrupt_fallback:
                    # The VM is stopped and this is the new, disposable regular
                    # file created above. Change one byte in the accepted root,
                    # after verifying it against the signed prior release.
                    damage_fallback_root(disk, work, first, secret)
                    report['fault'] = 'one-signed-fallback-root-byte-corrupted'
                sys.stdout.write('Bound VM: booting candidate and observing fallback.\n')
                sys.stdout.flush()
                if args.corrupt_fallback:
                    _check_corruption_hold(guest, report)
                    return
                _check_candidate_boot(guest, before, report)
            finally:
                guest.close()
    finally:
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic bound initrd observation passed.\n')


if __name__ == '__main__':
    main()
