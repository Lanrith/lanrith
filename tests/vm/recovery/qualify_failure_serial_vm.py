#!/usr/bin/env python3
"""Exercise gated fallback after a synthetic initrd failure on disposable disks.

A nonexportable test image overrides both qualification constants. This drill
never grants fallback authority to production images or proves TPM compatibility.
"""

import argparse
import datetime as dt
import json
import shutil
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build.recovery import recovery_failure_build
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
    regular,
    require_matching_base,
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


def console_hook(*, automatic: bool) -> str:
    """Separate automatic-fallback drills from manual serial-selection drills."""
    if type(automatic) is not bool:
        msg = 'Invalid synthetic console mode.'
        raise ValueError(msg)
    if automatic:
        return (
            '_automatic=console.automatic_fallback\n'
            'def _observed_automatic():\n'
            " print('VM automatic console fallback entered',flush=True)\n"
            ' return _automatic()\n'
            'console.automatic_fallback=_observed_automatic\n'
        )
    return 'console.automatic_fallback=lambda: False  # Manual-selection fixture only.\n'


def synthetic_state_override() -> str:
    """Isolate console handoff; this deliberately does not test TPM compatibility."""
    return (
        '\n# Synthetic VM only: state compatibility is not qualified by this drill.\n'
        'def observe_rollback_compatibility(installed):\n'
        " return {'scope':'rollback-compatibility-observation','authorized_to_boot':False}\n"
    )


def _configure_stalled_fallback(overlay: Path, args: argparse.Namespace) -> None:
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
    source += synthetic_state_override()
    if args.stall_fallback:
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
    module.write_text(source)


def _install_failure_console(overlay: Path, args: argparse.Namespace) -> None:
    entry = overlay / 'usr/bin/lanrith-failure-console'
    entry.write_text("""#!/usr/bin/python3 -I
import re, sys
from pathlib import Path

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.recovery import (
    recovery_failure_console as console,
    recovery_select,
)
from lanrith.contracts.release import release

original = recovery_select.select_bound


def diagnosed(*args, **kwargs):
    try:
        return original(*args, **kwargs)
    except Exception as error:
        category = (
            'release'
            if isinstance(error, release.ReleaseError)
            else ('os' if isinstance(error, OSError) else 'other')
        )
        allowed = {
            'runtime/recovery/recovery_select.py',
            'runtime/boot/early_failure.py',
            'runtime/recovery/recovery_inputs.py',
            'runtime/update/repair.py',
            'runtime/factory/factory.py',
            'runtime/update/update.py',
            'contracts/release/release.py',
        }
        location = 'unknown'
        trace = error.__traceback__
        while trace is not None:
            code = trace.tb_frame.f_code
            module = Path(code.co_filename).name
            if module in allowed and re.fullmatch(
                r'[A-Za-z_][A-Za-z0-9_]{0,63}', code.co_name
            ):
                location = module + ':' + code.co_name + ':' + str(trace.tb_lineno)
            trace = trace.tb_next
        number = 0
        cause = error
        for _ in range(4):
            if (
                isinstance(cause, OSError)
                and type(cause.errno) is int
                and 1 <= cause.errno <= 4095
            ):
                number = cause.errno
                break
            cause = cause.__cause__ or cause.__context__
            if cause is None:
                break
        command = 'unknown'
        if isinstance(error, release.ReleaseError):
            match = re.fullmatch(
                r'Update command (?:could not start|failed): '
                r'(bootctl|cryptsetup|dd|dmsetup|findmnt|lsblk|mount|sfdisk|sync|systemctl|udevadm|umount)',
                str(error),
            )
            if match:
                command = match.group(1)
        print(
            'Synthetic serial selection diagnostic: '
            + category
            + ' '
            + location
            + ' errno='
            + str(number)
            + ' command='
            + command,
            flush=True,
        )
        raise


recovery_select.select_bound = diagnosed
sys.exit(console.main())
""")
    entry_text = entry.read_text()
    release.require(
        entry_text.count('sys.exit(console.main())') == 1,
        'Synthetic console entry differs.',
    )
    hook = console_hook(automatic=args.automatic_console)
    entry.write_text(
        entry_text.replace('sys.exit(console.main())', hook + 'sys.exit(console.main())')
    )
    selector = overlay / 'usr/lib/lanrith/lanrith/runtime/recovery/recovery_select.py'
    selector_text = selector.read_text()
    release.require(
        selector_text.count('OPERATOR_SELECTION_QUALIFIED = False') == 1,
        'Synthetic selection gate differs.',
    )
    selector.write_text(
        selector_text.replace(
            'OPERATOR_SELECTION_QUALIFIED = False',
            'OPERATOR_SELECTION_QUALIFIED = True',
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
            'ExecStart=/usr/bin/lanrith-factory failed', 'ExecStart=/usr/bin/false', 1
        )
    )
    unit = overlay / 'usr/lib/systemd/system/lanrith-factory.service'
    with unit.open('a') as stream:
        stream.write('ExecStartPre=/usr/bin/false\n')


def _check_automatic_denial(args: argparse.Namespace, guest: Guest, report: dict) -> None:
    diagnostic = (
        rb'Automatic fallback diagnostic: verification '
        rb'early_failure\.py:observe_bound_fallback:[0-9]+'
        if args.corrupt_fallback
        else rb'Automatic fallback diagnostic: os factory\.py:expired:[0-9]+'
    )
    guest.expect(diagnostic)
    guest.expect(rb'Recovery passphrase: ')
    guest.serial.sendall(b'wrong-passphrase\r')
    guest.expect(rb'Authentication failed\.')
    guest.expect(rb'Recovery passphrase: ')
    guest.serial.sendall(b'disposable-passphrase\r')
    guest.expect(rb'Failure recovery: status, fallback, reboot, exit\.')
    guest.expect(rb'failure-recovery> ')
    guest.serial.sendall(b'reboot\r')
    guest.expect(rb'Select a fallback in this session before rebooting\.')
    time.sleep(10)
    release.require(
        guest.process.poll() is None,
        'Rejected automatic fallback unexpectedly rebooted.',
    )
    fault_checks = (
        [
            'confirmed-fallback-byte-corruption',
            'automatic-fallback-rejected-corruption',
        ]
        if args.corrupt_fallback
        else [
            'test-only-stalled-verifier',
            'test-only-short-deadline',
            'automatic-fallback-deadline',
        ]
    )
    report.update(
        result='pass',
        checks=[
            'test-only-gate-override',
            'synthetic-state-compatibility-override',
            'signed-factory-install',
            'signed-bound-candidate',
            'automatic-console-fallback-entered',
            *fault_checks,
            'serial-authentication-wrong-secret-denied',
            'authenticated-menu-available',
            'reboot-without-selection-denied',
            'recovery-hold-observed',
        ],
    )


def _select_console_fallback(guest: Guest, report: dict) -> None:
    event = guest.expect_any([rb'Recovery passphrase: ', rb'Entering emergency mode'])
    release.require(event == 0, 'Synthetic failure console did not prompt.')
    guest.serial.sendall(b'wrong-passphrase\r')
    guest.expect(rb'Authentication failed\.')
    guest.expect(rb'Recovery passphrase: ')
    guest.serial.sendall(b'disposable-passphrase\r')
    guest.expect(rb'Failure recovery: status, fallback, reboot, exit\.')
    guest.expect(rb'failure-recovery> ')
    guest.serial.sendall(b'fallback\r')
    event = guest.expect_any(
        [
            rb'Type the deployment number to confirm: ',
            rb'Fallback selection failed\.',
        ]
    )
    if event != 0:
        report['diagnostic'] = json.loads(guest.last_diagnostic)
    release.require(event == 0, 'Synthetic serial fallback preflight failed.')
    guest.serial.sendall(b'9\r')
    event = guest.expect_any([rb'Fallback selected once\.', rb'Fallback selection failed\.'])
    if event != 0:
        report['diagnostic'] = json.loads(guest.last_diagnostic)
    release.require(event == 0, 'Synthetic serial fallback selection failed.')
    guest.expect(rb'failure-recovery> ')
    release.require(
        guest.process.poll() is None,
        'Synthetic serial selection rebooted without request.',
    )
    guest.serial.sendall(b'reboot\r')


def _parse_scenario() -> argparse.Namespace:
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
    parser.add_argument(
        '--automatic-console',
        action='store_true',
        help='Exercise automatic fallback from the authenticated serial emergency entry',
    )
    args = parser.parse_args()
    release.require(
        not (args.corrupt_fallback and args.stall_fallback), 'Synthetic fault modes are exclusive.'
    )
    return args


def _prepare_failure_scenario() -> tuple[argparse.Namespace, Path, Path, Path, dict]:
    args = _parse_scenario()
    base, initrd, work = regular(args.base), regular(args.initrd_base), args.work
    matched_files = require_matching_base(base)
    release.require(
        work.is_absolute() and work.parent.resolve() == work.parent and not work.exists(),
        'Qualification requires a new disposable workspace.',
    )
    release.require(
        shutil.disk_usage(work.parent).free >= (32 + 25 + 4) * 1024**3,
        'Serial qualification requires the full 32 GiB disk budget, reserve and margin.',
    )
    work.mkdir(mode=0o700)
    report = {
        'schema': 1,
        'scope': 'synthetic-failed-initrd-serial-fallback-only',
        'result': 'fail',
        'physical_homelab_qualified': False,
        'automatic_fallback_qualified': False,
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    report['branch_overlay_files_matched'] = matched_files
    return args, base, initrd, work, report


def _check_automatic_console(args: argparse.Namespace, guest: Guest, report: dict) -> None:
    if args.automatic_console:
        event = guest.expect_any(
            [rb'VM automatic console fallback entered', rb'Recovery passphrase: ']
        )
        release.require(event == 0, 'Synthetic automatic console fallback did not start.')
        if args.corrupt_fallback or args.stall_fallback:
            _check_automatic_denial(args, guest, report)
            return
    else:
        _select_console_fallback(guest, report)
    if args.stall_fallback:
        expect_stalled_verifier(guest, report)
        return


def _check_fallback_result(
    args: argparse.Namespace, guest: Guest, report: dict, before: dict, state_before: str
) -> None:
    if args.corrupt_fallback:
        expect_rejected_root(guest, report)
        return
    boot_accepted_fallback(guest, report, before, state_before)
    selection_checks = (
        ['automatic-console-fallback-entered']
        if args.automatic_console
        else [
            'serial-authentication-wrong-secret-denied',
            'serial-confirmed-one-shot-fallback',
            'explicit-operator-reboot',
        ]
    )
    report.update(
        result='pass',
        checks=[
            'test-only-gate-override',
            'signed-factory-install',
            'signed-bound-candidate',
            'synthetic-state-compatibility-override',
            'injected-initrd-failure',
            *selection_checks,
            'accepted-prior-image-booted',
            'state-preserved',
            'ssh-identity-retained',
            'dhcp-lease-retained',
            'persistent-journal-retained',
        ],
    )


def main() -> None:
    """Run the selected serial fallback scenario after the synthetic initrd failure."""
    args, base, initrd, work, report = _prepare_failure_scenario()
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
                stream.truncate(32 * 1024**3)
            medium = factory_medium(assembly, identity, first, work, secret)
            guest = Guest(
                work / 'guest', secret, disk, hardware=GuestHardware(medium=medium, tpm=True)
            )
            try:
                sys.stdout.write('Bound VM: installing synthetic accepted image.\n')
                sys.stdout.flush()
                install_factory_guest(guest)
                # Preserve the independent signed release, but remove test-only
                # factory image copies after the installer has shut down.
                medium.unlink()
                shutil.rmtree(work / 'factory')
                shutil.rmtree(assembly)
                esp_uuid = accept_factory_install(guest)
                state_before, before = seed_fallback_state(guest)
                second, candidate, overlay = prepare_candidate(image_inputs, first, esp_uuid)
                # Override only this disposable signed test image; the source and
                # normal builds retain their hard-disabled gates.
                _configure_stalled_fallback(overlay, args)

                recovery_failure_build.FAILURE_CONSOLE_BUILD_QUALIFIED = (
                    True  # synthetic image only
                )
                recovery_failure_build.prepare(
                    second,
                    credential=secret / 'serial.hash',
                    tty='ttyS0',
                    layout=recovery_failure_build.FailureImageLayout(base=base, initrd_base=initrd),
                )
                # Test-only bounded diagnostics: never print exception text,
                # input, credentials or raw console data.
                _install_failure_console(overlay, args)
                update = stage_candidate(guest, image_inputs, second, candidate)
                shutil.rmtree(second)
                shutil.rmtree(update)
                if args.corrupt_fallback:
                    # The VM is stopped and this is the new, disposable regular
                    # file created above. Change one byte in the accepted root,
                    # after verifying it against the signed prior release.
                    damage_fallback_root(disk, work, first, secret)
                    report['fault'] = 'one-signed-fallback-root-byte-corrupted'
                sys.stdout.write('Fallback VM: injecting initrd failure into signed candidate.\n')
                sys.stdout.flush()
                guest.start()
                _check_automatic_console(args, guest, report)
                _check_fallback_result(args, guest, report, before, state_before)
            finally:
                guest.close()
    finally:
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic serial fallback passed.\n')


if __name__ == '__main__':
    main()
