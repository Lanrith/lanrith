#!/usr/bin/env python3
"""Exercise gated fallback after a synthetic initrd failure on disposable disks.

A nonexportable test image overrides both qualification constants. This drill
never grants fallback authority to production images or proves TPM compatibility.
"""

import datetime as dt
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.contracts.release import release
from tests.support.recovery.fallback import stall_failed_boot
from tests.vm.platform.vm import (
    Guest,
    GuestHardware,
    ImageBuild,
    create_test_authority,
    factory_medium,
    image,
    install_factory_guest,
    qualification_parser,
    qualification_workspace,
)
from tests.vm.recovery.fallback_fixture import (
    accept_factory_install,
    boot_accepted_fallback,
    damage_fallback_root,
    expect_rejected_root,
    expect_stalled_verifier,
    prepare_candidate,
    seed_fallback_state,
    serial_configuration,
    stage_candidate,
)

SECTOR_BYTES = 512
INITIAL_SEQUENCE = 9
MIN_ROOT_SECTORS = 2


def _inject_candidate_failure(overlay: Path, *, stall_fallback: bool) -> None:
    # Override only this disposable signed test image; the source and
    # normal builds retain their hard-disabled gates.
    module = overlay / 'usr/lib/lanrith/lanrith/runtime/boot/early_failure.py'
    source = module.read_text()
    release.require(
        source.count('FALLBACK_AUTHENTICATION_QUALIFIED = False') == 1
        and source.count('ROLLBACK_COMPATIBILITY_QUALIFIED = False') == 1,
        'Synthetic qualification gates differ.',
    )
    source = source.replace(
        'FALLBACK_AUTHENTICATION_QUALIFIED = False',
        'FALLBACK_AUTHENTICATION_QUALIFIED = True',
    )
    source = source.replace(
        'ROLLBACK_COMPATIBILITY_QUALIFIED = False',
        'ROLLBACK_COMPATIBILITY_QUALIFIED = True',
    )
    if stall_fallback:
        source = stall_failed_boot(source)
        factory_module = overlay / 'usr/lib/lanrith/lanrith/runtime/factory/factory.py'
        factory_source = factory_module.read_text()
        release.require(
            factory_source.count('FALLBACK_DEADLINE_SECONDS = 900') == 1,
            'Synthetic fallback deadline differs.',
        )
        factory_module.write_text(
            factory_source.replace(
                'FALLBACK_DEADLINE_SECONDS = 900', 'FALLBACK_DEADLINE_SECONDS = 3', 1
            )
        )
        failure_unit = overlay / 'usr/lib/systemd/system/lanrith-initrd-failure.service'
        failure_text = failure_unit.read_text()
        release.require(
            failure_text.count('ExecStart=/usr/bin/lanrith-factory failed') == 1,
            'Synthetic failure unit differs.',
        )
        failure_unit.write_text(
            failure_text.replace(
                'ExecStart=/usr/bin/lanrith-factory failed',
                'ExecStart=/usr/bin/false',
                1,
            )
        )
    module.write_text(source)
    unit = overlay / 'usr/lib/systemd/system/lanrith-factory.service'
    with unit.open('a') as stream:
        stream.write('ExecStartPre=/usr/bin/false\n')


def main() -> None:
    """Exercise the selected fallback gates after an injected initrd failure."""
    parser = qualification_parser(__doc__)
    parser.add_argument(
        '--corrupt-fallback',
        action='store_true',
        help='Corrupt only the disposable accepted root and require recovery hold',
    )
    parser.add_argument(
        '--stall-fallback',
        action='store_true',
        help='Stall only the disposable fallback verifier and require bounded recovery hold',
    )
    args = parser.parse_args()
    release.require(
        not (args.corrupt_fallback and args.stall_fallback), 'Synthetic fault modes are exclusive.'
    )
    base, initrd, work, matched_files = qualification_workspace(args)
    report = {
        'schema': 1,
        'scope': 'synthetic-gated-initrd-fallback-only',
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
                state_before, before = seed_fallback_state(guest)
                second, candidate, overlay = prepare_candidate(image_inputs, first, esp_uuid)
                _inject_candidate_failure(overlay, stall_fallback=args.stall_fallback)
                stage_candidate(guest, image_inputs, second, candidate)
                if args.corrupt_fallback:
                    # The VM is stopped and this is the new, disposable regular
                    # file created above. Change one byte in the accepted root,
                    # after verifying it against the signed prior release.
                    damage_fallback_root(disk, work, first, secret)
                    report['fault'] = 'one-signed-fallback-root-byte-corrupted'
                sys.stdout.write('Fallback VM: injecting initrd failure into signed candidate.\n')
                sys.stdout.flush()
                guest.start()
                if args.stall_fallback:
                    expect_stalled_verifier(guest, report)
                    return
                if args.corrupt_fallback:
                    expect_rejected_root(guest, report)
                    return
                boot_accepted_fallback(guest, report, before, state_before)
                report.update(
                    result='pass',
                    checks=[
                        'test-only-gate-override',
                        'signed-factory-install',
                        'signed-bound-candidate',
                        'injected-initrd-failure',
                        'actual-handler-verified-fallback',
                        'guest-requested-reboot',
                        'accepted-prior-image-booted',
                        'state-preserved',
                        'ssh-identity-retained',
                        'dhcp-lease-retained',
                        'persistent-journal-retained',
                    ],
                )
            finally:
                guest.close()
    finally:
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic gated initrd fallback passed.\n')


if __name__ == '__main__':
    main()
