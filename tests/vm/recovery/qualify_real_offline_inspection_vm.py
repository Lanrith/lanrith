#!/usr/bin/env python3
"""Inspect a real signed synthetic router slot from an experimental recovery VM.

The recovery image is not admitted repair media. This uses disposable disks,
does not select a slot, and does not qualify root-disabled or physical systems.
"""

import argparse
import datetime as dt
import json
import os
import shutil
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.recovery import recovery_build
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
    recovery_configuration,
    run,
    start_ssh_agent,
    write_passphrase_hash,
)
from tests.vm.recovery.qualify_offline_inputs_vm import SOURCE_UUID, attach_release_input

SECTOR_BYTES = 512
INITIAL_SEQUENCE = 9


def _prepare_inspection_scenario() -> tuple[argparse.Namespace, Path, Path, Path, dict]:
    parser = qualification_parser(__doc__)
    parser.add_argument(
        '--root-disabled', action='store_true', help='exercise root-disabled recovery image'
    )
    args = parser.parse_args()
    base, initrd, work, matched = qualification_workspace(args)
    report = {
        'schema': 1,
        'scope': 'synthetic-real-slot-serial-inspection-only',
        'result': 'fail',
        'independent_repair_media_admitted': False,
        'physical_homelab_qualified': False,
        'root_disabled_qualified': False,
        'root_disabled_real_slot_tested': False,
        'branch_overlay_files_matched': matched,
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    return args, base, initrd, work, report


def _accept_factory_slot(args: argparse.Namespace, guest: Guest) -> None:
    try:
        sys.stdout.write('Real-slot VM: installing the signed synthetic router.\n')
        sys.stdout.flush()
        install_factory_guest(guest)
        boot(guest, first=True, root_access=not args.root_disabled)
        if args.root_disabled:
            status = json.loads(guest.ssh('lanrith-image status', agent=False).stdout)
            release.require(
                (status.get('accepted') or {}).get('deployment_sequence') == INITIAL_SEQUENCE,
                'Synthetic root-disabled image was not accepted.',
            )
            guest.control('system_powerdown')
            guest.wait_shutdown()
            guest.close()
        else:
            guest.ssh('sudo lanrith-runtime accept 9')
            guest.poweroff()
    finally:
        guest.close()


def _target_esp_uuid(target: Path) -> str:
    table = json.loads(run('sfdisk', '--json', str(target)))['partitiontable']
    esps = [
        row
        for row in table['partitions']
        if row.get('type', '').lower() == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
    ]
    release.require(
        len(esps) == 1 and isinstance(esps[0].get('uuid'), str),
        'Synthetic target ESP is ambiguous.',
    )
    return esps[0]['uuid'].lower()


def _check_signed_root_partition(target: Path, artifact: dict) -> list:
    table = json.loads(run('sfdisk', '--json', str(target)))['partitiontable']
    roots = [part for part in table['partitions'] if part.get('name') == 'l_9_root']
    expected_uuid = artifact['name'].removeprefix('lanrith_9_').removesuffix('.root.raw')
    release.require(
        table.get('sectorsize') == SECTOR_BYTES
        and len(roots) == 1
        and roots[0].get('uuid', '').lower() == expected_uuid
        and roots[0].get('type', '').lower() == '4f68bce3-e8cd-4db1-96e7-fbcaf984b709',
        'Synthetic accepted root differs from its signed identity.',
    )
    return roots


def _damage_signed_fixture(
    artifact: dict, first: Path, roots: list, *, tampered: bool, target: Path
) -> None:
    if tampered:
        with (first / artifact['name']).open('rb') as signed:
            signed.seek(1024)
            expected = signed.read(1)
        with target.open('r+b') as disk:
            offset = roots[0]['start'] * 512 + 1024
            disk.seek(offset)
            actual = disk.read(1)
            release.require(
                len(actual) == 1 and actual == expected,
                'Synthetic root byte differs before fault injection.',
            )
            disk.seek(offset)
            disk.write(bytes([actual[0] ^ 1]))
            disk.flush()
            os.fsync(disk.fileno())


def _inspect_guest_slot(*, tampered: bool, guest: Guest) -> None:
    sys.stdout.write(
        (str('Real-slot VM: inspecting ' + ('tampered' if tampered else 'valid') + ' signed slot.'))
        + '\n'
    )
    sys.stdout.flush()
    guest.start()
    guest.expect(rb'Recovery passphrase: ')
    guest.serial.sendall(b'disposable-recovery-passphrase\r')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'inspect\r')
    event = guest.expect_any(
        [
            rb'Signed slot inspection passed for deployment 9\.',
            rb'Slot inspection failed\.',
        ]
    )
    release.require(event == (1 if tampered else 0), 'Synthetic real-slot inspection differed.')
    guest.expect(rb'recovery> ')
    guest.serial.sendall(b'exit\r')
    guest.expect(rb'Recovery session ended\. Restart verified recovery media\.')


def _record_slot_result(report: dict, args: argparse.Namespace) -> None:
    report.update(
        result='pass',
        checks=[
            'signed-factory-install',
            'signed-experimental-recovery-boot',
            'authenticated-serial-menu',
            'full-signed-router-release',
            'bound-readonly-release-and-target',
            'real-installed-slot-observation',
            'tampered-slot-denied',
            'read-only-disks-unchanged',
            'no-boot-authorization',
        ],
    )
    report['root_disabled_real_slot_tested'] = args.root_disabled


def _create_factory_target(work: Path) -> Path:
    target = work / 'synthetic-target.raw'
    with target.open('xb') as stream:
        stream.truncate(40 * 1024**3)
    return target


def _inspection_configuration(args: argparse.Namespace, secret: Path) -> dict:
    value = recovery_configuration('/dev/disk/by-id/virtio-lanrith-qa-disk')
    value['administration']['serial'] = (
        {'enabled': False} if args.root_disabled else {'enabled': True, 'tty': 'ttyS0'}
    )
    if args.root_disabled:
        value['administration']['root_access'] = 'disabled'
    value['administration']['authorized_keys'] = [(secret / 'ssh.pub').read_text().strip()]
    return value


def main() -> None:
    """Inspect the signed router slot from the experimental recovery image."""
    args, base, initrd, work, report = _prepare_inspection_scenario()
    try:
        with ExitStack() as resources:
            secret = Path(
                resources.enter_context(
                    tempfile.TemporaryDirectory(prefix='lanrith-real-offline.', dir='/dev/shm')
                )
            )
            create_test_authority(secret, '/CN=Lanrith Disposable Offline Slot')
            run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(secret / 'ssh'))
            credential = secret / 'serial.hash'
            write_passphrase_hash(credential, b'disposable-recovery-passphrase')
            start_ssh_agent(resources, secret)
            value = _inspection_configuration(args, secret)
            assembly, identity, first = image(ImageBuild(value, base, initrd, work, secret), 9)
            target = _create_factory_target(work)
            medium = factory_medium(assembly, identity, first, work, secret)
            guest = Guest(
                work / 'router-guest',
                secret,
                target,
                hardware=GuestHardware(medium=medium, tpm=True),
            )
            _accept_factory_slot(args, guest)
            esp_uuid = _target_esp_uuid(target)
            # The accepted release is retained; installer output is no longer
            # needed and removing it leaves space for the independent image.
            medium.unlink()
            shutil.rmtree(work / 'factory')
            shutil.rmtree(assembly)
            sys.stdout.write('Real-slot VM: building the experimental recovery image.\n')
            sys.stdout.flush()
            recovery = work / 'recovery-assembly'
            build.assembly(
                value,
                base,
                recovery,
                version='0.1.0',
                sequence=32,
                certificate=secret / 'test.crt',
                private_key=secret / 'test.key',
                serial_hash=None if args.root_disabled else credential,
                initrd_base=initrd,
            )
            recovery_build.prepare(
                recovery,
                disk_by_id='/dev/disk/by-id/virtio-lanrith-state-test',
                credential=credential,
                features=recovery_build.RecoveryFeatures(
                    offline_inputs={
                        'release_disk_by_id': '/dev/disk/by-id/virtio-lanrith-qa-disk',
                        'release_partition_uuid': SOURCE_UUID,
                        'target_esp_uuid': esp_uuid,
                    }
                ),
            )
            build.run(recovery)
            recovery_disk = recovery / 'output/lanrith_32.raw'
            attach_release_input(work, recovery_disk, first)
            recovery_hash = release.file_record(recovery_disk)['sha256']
            manifest = release.verify(
                first,
                secret / 'test.crt',
                policy=release.ReleasePolicy(purpose='update', image_id='lanrith'),
            )
            artifact = next(item for item in manifest['artifacts'] if item['role'] == 'root')
            roots = _check_signed_root_partition(target, artifact)
            for tampered in (False, True):
                _damage_signed_fixture(artifact, first, roots, tampered=tampered, target=target)
                before = release.file_record(target)['sha256']
                guest = Guest(
                    work / ('recovery-tampered' if tampered else 'recovery-valid'),
                    secret,
                    recovery_disk,
                    hardware=GuestHardware(
                        tpm=False, disk_readonly=True, extra_disk=target, extra_disk_readonly=True
                    ),
                )
                try:
                    _inspect_guest_slot(tampered=tampered, guest=guest)
                finally:
                    guest.close()
                release.require(
                    release.file_record(target)['sha256'] == before
                    and release.file_record(recovery_disk)['sha256'] == recovery_hash,
                    'Synthetic inspection changed a read-only disk.',
                )
            _record_slot_result(report, args)
    finally:
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic real-slot serial inspection passed.\n')


if __name__ == '__main__':
    main()
