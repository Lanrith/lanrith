#!/usr/bin/env python3
"""Repair a corrupted fresh installation through the supported recovery menu."""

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
from lanrith.build.media import media
from lanrith.build.recovery import recovery_build
from lanrith.build.release.signing import sign
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
    Guest,
    GuestHardware,
    ImageBuild,
    boot,
    create_test_authority,
    image,
    recovery_configuration,
    regular,
    require_matching_base,
    root,
    run,
    start_ssh_agent,
    write_passphrase_hash,
)
from tests.vm.recovery.qualify_offline_inputs_vm import SOURCE_UUID, attach_release_input


class KeyCapturingGuest(Guest):
    """Keep only this disposable guest's generated key in volatile test memory."""

    recovery_key = None

    retain_recovery_copy = True


def partition_hashes(disk: Path, rows: list[dict]) -> dict | None:
    """Hash each partition's byte range in the fixture disk and index it by UUID."""
    with disk.open('rb', buffering=0) as stream:
        return {
            part['uuid']: media.digest_range(stream, part['start'] * 512, part['size'] * 512).hex()
            for part in rows
        }


def _accept_installed_slot(original: KeyCapturingGuest) -> tuple[bytes, str]:
    sys.stdout.write(
        'Slot repair VM: creating and accepting the disposable measured installation.\n'
    )
    sys.stdout.flush()
    boot(original, first=True)
    original.ssh('sudo lanrith-runtime accept 9')
    root(original, 'printf preserved-state > /var/lib/lanrith/slot-repair-probe')
    logical_before = root(
        original, 'sha256sum /var/lib/lanrith/slot-repair-probe; cat /etc/machine-id'
    ).stdout
    program = (
        'import sys,json;sys.path.insert(0,"/usr/lib/lanrith");from '
        'lanrith.runtime.factory import factory;'
        'v=json.load(open("/usr/share/lanrith/installed.json"));d,s,l=factory.state_metadata(v);'
        'from lanrith.runtime.update.update import '
        'command;print(command(["cryptsetup","luksUUID",s]).strip())'
    )
    state_uuid = (
        root(original, 'python3 -I -c ' + __import__('shlex').quote(program))
        .stdout.decode()
        .strip()
    )
    original.poweroff()
    return logical_before, state_uuid


def _damage_installed_slot(disk: Path) -> tuple[list, list, dict]:
    rows = json.loads(run('sfdisk', '--json', str(disk)))['partitiontable']['partitions']
    esps = [
        part
        for part in rows
        if part.get('type', '').lower() == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
    ]
    roots = [part for part in rows if part.get('name') == 'l_9_root']
    release.require(len(esps) == len(roots) == 1, 'Disposable installed partitions are ambiguous.')
    root_offset = roots[0]['start'] * 512 + 1024
    with disk.open('r+b') as stream:
        stream.seek(root_offset)
        previous = stream.read(1)
        stream.seek(root_offset)
        stream.write(bytes([previous[0] ^ 1]))
        stream.flush()
        os.fsync(stream.fileno())
    damaged = partition_hashes(disk, rows)
    return rows, esps, damaged


def _repair_with_recovery_key(
    recovery: Guest, original: KeyCapturingGuest, disk: Path, rows: list, damaged: dict
) -> None:
    sys.stdout.write('Slot repair VM: authenticating to the independent recovery image.\n')
    sys.stdout.flush()
    recovery.start()
    recovery.expect(rb'Recovery passphrase: ')
    recovery.serial.sendall(b'disposable-recovery-passphrase\r')
    recovery.expect(rb'recovery> ')
    recovery.serial.sendall(b'repair\r')
    recovery.expect(rb'Offline recovery key: ')
    recovery.serial.sendall(b'incorrect-offline-key\r')
    recovery.expect(rb'OS slot repair failed\.', timeout=900)
    release.require(partition_hashes(disk, rows) == damaged, 'Incorrect key changed the target.')
    recovery.expect(rb'recovery> ')
    recovery.serial.sendall(b'repair\r')
    recovery.expect(rb'Offline recovery key: ')
    recovery.serial.sendall(original.recovery_key + b'\r')
    recovery.expect(rb'Type the deployment number: ', timeout=900)
    recovery.serial.sendall(b'9\r')
    recovery.expect(rb'OS slot repaired\.', timeout=1200)
    recovery.close()


def _verify_untouched_partitions(disk: Path, rows: list, damaged: dict) -> None:
    restored = partition_hashes(disk, rows)
    selected = {
        part['uuid']
        for part in rows
        if part.get('type', '').lower() == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
        or part.get('name') in ('l_9_root', 'l_9_verity', 'l_9_verity_sig')
    }
    release.require(
        all(
            restored[part['uuid']] == damaged[part['uuid']]
            for part in rows
            if part['uuid'] not in selected
        ),
        'OS repair changed encrypted state or the other slot.',
    )
    release.require(
        json.loads(run('sfdisk', '--json', str(disk)))['partitiontable']['partitions'] == rows,
        'OS repair changed GPT.',
    )


def _verify_repaired_boot(
    recovery: Guest, original: KeyCapturingGuest, logical_before: bytes
) -> None:
    for name in ('vars.fd',):
        shutil.copyfile(recovery.work / name, original.work / name)
    shutil.rmtree(original.work / 'tpm-state')
    shutil.copytree(recovery.work / 'tpm-state', original.work / 'tpm-state')
    boot(original)
    release.require(
        root(original, 'sha256sum /var/lib/lanrith/slot-repair-probe; cat /etc/machine-id').stdout
        == logical_before,
        'Repaired boot lost persistent state or identity.',
    )
    original.poweroff()


def _build_repair_disk(
    inputs: ImageBuild, credential: Path, state_uuid: str, esp_uuid: str
) -> Path:
    repair_value = json.loads(json.dumps(inputs.configuration))
    repair_value['administration']['root_access'] = 'disabled'
    repair_value['administration']['serial'] = {'enabled': False}
    recovery_work = inputs.workspace / 'recovery-assembly'
    identity = build.assembly(
        repair_value,
        inputs.base,
        recovery_work,
        version='0.1.0',
        sequence=99,
        certificate=inputs.signing_directory / 'test.crt',
        private_key=inputs.signing_directory / 'test.key',
        initrd_base=inputs.initrd,
    )
    recovery_build.prepare(
        recovery_work,
        disk_by_id='/dev/disk/by-id/virtio-lanrith-state-test',
        credential=credential,
        state_uuid=state_uuid,
        features=recovery_build.RecoveryFeatures(
            operations=['repair'],
            offline_inputs={
                'release_disk_by_id': '/dev/disk/by-id/virtio-lanrith-qa-disk',
                'release_partition_uuid': SOURCE_UUID,
                'target_esp_uuid': esp_uuid,
            },
        ),
    )
    build.run(recovery_work)
    exported = inputs.workspace / 'recovery-release'
    build.recovery_payload(recovery_work, identity, exported)
    sign(exported, inputs.signing_directory / 'test.key')
    release.verify(
        exported,
        inputs.signing_directory / 'test.crt',
        policy=release.ReleasePolicy(purpose='recovery', image_id='lanrith'),
    )
    shutil.rmtree(exported)
    return recovery_work / 'output/lanrith_99.raw'


def main() -> None:
    """Corrupt a disposable installation and repair its slot through the recovery menu."""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('base', 'initrd-base', 'work', 'disk-directory', 'result'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    base, initrd, work = regular(args.base), regular(args.initrd_base), args.work
    require_matching_base(base)
    release.require(
        work.is_absolute()
        and work.parent.resolve() == work.parent
        and not work.exists()
        and args.disk_directory.is_dir()
        and args.disk_directory.resolve() == args.disk_directory
        and not args.result.exists(),
        'Use fresh disposable repair qualification paths.',
    )
    work.mkdir(mode=0o700)
    report = {
        'schema': 1,
        'scope': 'authenticated-state-preserving-OS-slot-repair',
        'result': 'fail',
        'qualification_gates_overridden': False,
        'physical_hardware_qualified': False,
        'checks': [],
    }
    original = recovery = None
    try:
        with ExitStack() as resources:
            secret = Path(
                resources.enter_context(
                    tempfile.TemporaryDirectory(prefix='lanrith-slot-qa.', dir='/dev/shm')
                )
            )
            create_test_authority(secret, '/CN=Disposable OS repair test')
            run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(secret / 'ssh'))
            start_ssh_agent(resources, secret)
            credential = secret / 'recovery.hash'
            write_passphrase_hash(credential, b'disposable-recovery-passphrase')
            value = recovery_configuration(
                '/dev/disk/by-id/virtio-lanrith-qa-disk',
                root_mib=3072,
                state_mib=4096,
                tpm='required',
            )
            value['administration']['authorized_keys'] = [(secret / 'ssh.pub').read_text().strip()]
            inputs = ImageBuild(value, base, initrd, work, secret)
            assembly, _, first = image(inputs, 9)
            disk = args.disk_directory / 'slot-repair-qualification.raw'
            release.require(
                not disk.exists() and not disk.is_symlink(), 'Disposable target already exists.'
            )
            shutil.copyfile(assembly / 'output/lanrith_9.raw', disk)
            with disk.open('r+b') as stream:
                stream.truncate(12 * 1024**3)
            shutil.rmtree(assembly)
            original = KeyCapturingGuest(
                work / 'original-guest', secret, disk, hardware=GuestHardware(tpm=True)
            )
            logical_before, state_uuid = _accept_installed_slot(original)
            rows, esps, damaged = _damage_installed_slot(disk)
            recovery_disk = _build_repair_disk(
                inputs, credential, state_uuid, esps[0]['uuid'].lower()
            )
            attach_release_input(work, recovery_disk, first)
            recovery = Guest(
                work / 'recovery-guest',
                secret,
                recovery_disk,
                hardware=GuestHardware(
                    tpm=True, disk_readonly=True, extra_disk=disk, extra_disk_readonly=False
                ),
            )
            shutil.copyfile(original.work / 'vars.fd', recovery.work / 'vars.fd')
            shutil.copytree(original.work / 'tpm-state', recovery.work / 'tpm-state')
            _repair_with_recovery_key(recovery, original, disk, rows, damaged)
            _verify_untouched_partitions(disk, rows, damaged)
            _verify_repaired_boot(recovery, original, logical_before)
            report.update(
                result='pass',
                checks=[
                    'fresh-PCR-7-11-15-installation',
                    'one-OS-slot-corrupted',
                    'root-disabled-independent-recovery',
                    'incorrect-state-key-denied-with-no-writes',
                    'confirmed-signed-slot-repair',
                    'GPT-and-encrypted-state-unchanged',
                    'other-slot-unchanged',
                    'repaired-image-booted-with-retained-state-and-identity',
                ],
            )
    finally:
        for guest in (original, recovery):
            if guest is not None:
                if report['result'] != 'pass':
                    report['diagnostic'] = json.loads(guest.diagnostic())
                guest.close()
        if original is not None and original.recovery_key is not None:
            for index in range(len(original.recovery_key)):
                original.recovery_key[index] = 0
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))


if __name__ == '__main__':
    main()
