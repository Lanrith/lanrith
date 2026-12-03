#!/usr/bin/env python3
"""Exercise fresh measured boot and a real authenticated fallback without gate overrides."""

import datetime as dt
import json
import shutil
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.release.signing import sign
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
    Guest,
    GuestHardware,
    ImageBuild,
    boot,
    create_test_authority,
    image,
    qualification_parser,
    recovery_configuration,
    regular,
    require_matching_base,
    root,
    run,
    start_ssh_agent,
    upload,
    write_passphrase_hash,
)

INITIAL_SEQUENCE = 9


def _accept_fresh_boot(guest: Guest, report: dict) -> tuple[bytes, list[dict]]:
    sys.stdout.write('Fresh recovery VM: starting the signed installed image.\n')
    sys.stdout.flush()
    boot(guest, first=True)
    guest.ssh('sudo lanrith-runtime accept 9')
    root(guest, 'printf synthetic-persistent-state > /var/lib/lanrith/fresh-recovery-probe')
    before = root(
        guest, 'sha256sum /var/lib/lanrith/fresh-recovery-probe; cat /etc/machine-id'
    ).stdout
    program = (
        'import sys,json;sys.path.insert(0,"/usr/lib/lanrith");'
        'from lanrith.runtime.update import update; from lanrith.runtime.boot import '
        'early_unlock;'
        'v=json.load(open("/usr/share/lanrith/installed.json"));'
        'assert v["tpm_policy"]["direct_pcrs"]==[7,15];'
        'assert v["tpm_policy"]["signed_pcrs"]==[11];'
        'assert early_unlock.observation(v)["late_unseal_denied"] is True;'
        'print(json.dumps(update.geometry("/dev/vda")))'
    )
    rows = json.loads(root(guest, 'python3 -I -c ' + __import__('shlex').quote(program)).stdout)
    esp = [row for row in rows if row.get('type') == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b']
    release.require(len(esp) == 1, 'Synthetic boot ESP is ambiguous.')
    report['checks'].append('fresh-PCR-7-11-15-boot-and-late-unseal-denial')
    return before, esp


def _check_fallback_boot(guest: Guest, before: bytes, report: dict) -> None:
    sys.stdout.write(
        'Fresh recovery VM: starting the signed candidate with an injected initrd failure.\n'
    )
    sys.stdout.flush()
    guest.start()
    deadline = time.monotonic() + 600
    while guest.process.poll() is None and time.monotonic() < deadline:
        if (
            b'Recovery passphrase: ' in guest.buffer
            or b'Automatic fallback unavailable' in guest.buffer
        ):
            msg = 'Candidate held instead of returning to the verified fallback.'
            raise release.ReleaseError(msg)
        time.sleep(0.5)
    release.require(
        guest.process.poll() is not None,
        'Failed candidate did not request a bounded reboot.',
    )
    report['diagnostic'] = json.loads(guest.diagnostic())
    release.require(
        any(item.get('reason') == 'guest-reset' for item in report['diagnostic']['qmp_events']),
        'Candidate stopped without a guest reset.',
    )
    guest.close()
    boot(guest)
    status = json.loads(guest.ssh('sudo lanrith-runtime status').stdout)
    release.require(
        status['deployment_sequence'] == INITIAL_SEQUENCE, 'Fallback booted another image.'
    )
    after = root(
        guest, 'sha256sum /var/lib/lanrith/fresh-recovery-probe; cat /etc/machine-id'
    ).stdout
    release.require(after == before, 'Fallback changed persistent state or identity.')
    guest.poweroff()


def _stage_failed_candidate(inputs: ImageBuild, guest: Guest, first: Path, esp: list[dict]) -> None:
    second = inputs.workspace / 'image-10'
    candidate = build.assembly(
        inputs.configuration,
        inputs.base,
        second,
        version='0.1.0',
        sequence=10,
        certificate=inputs.signing_directory / 'test.crt',
        private_key=inputs.signing_directory / 'test.key',
        initrd_base=inputs.initrd,
        recovery_hash=inputs.signing_directory / 'serial.hash',
        fallback_release=first,
        fallback_disk_by_id='/dev/disk/by-id/virtio-lanrith-qa-disk',
        fallback_esp_uuid=esp[0]['uuid'],
    )
    unit = second / 'mkosi.images/initrd/mkosi.extra/usr/lib/systemd/system/lanrith-factory.service'
    with unit.open('a') as stream:
        stream.write('ExecStartPre=/usr/bin/false\n')
    build.run(second)
    update = inputs.workspace / 'update-10'
    build.update_payload(second, candidate, update)
    sign(update, inputs.signing_directory / 'test.key')
    uploaded = upload(guest, update)
    guest.ssh('sudo lanrith-runtime promote ' + uploaded, timeout=900)
    guest.poweroff()
    shutil.rmtree(second)
    shutil.rmtree(update)


def main() -> None:
    """Boot a fresh measured image and exercise its authenticated fallback."""
    parser = qualification_parser(__doc__)
    parser.add_argument(
        '--disk-directory',
        type=Path,
        required=True,
        help='Bounded scratch filesystem for the disposable virtual disk',
    )
    args = parser.parse_args()
    base, initrd, work = regular(args.base), regular(args.initrd_base), args.work
    require_matching_base(base)
    release.require(
        work.is_absolute()
        and not work.exists()
        and work.parent.resolve() == work.parent
        and shutil.disk_usage(work.parent).free > 12 * 1024**3
        and not args.result.exists()
        and args.disk_directory.is_absolute()
        and args.disk_directory.resolve() == args.disk_directory
        and args.disk_directory.is_dir()
        and shutil.disk_usage(args.disk_directory).free > 32 * 1024**3,
        'Qualification requires fresh bounded VM storage and evidence.',
    )
    work.mkdir(mode=0o700)
    report = {
        'schema': 1,
        'scope': 'fresh-install-measured-boot-recovery',
        'result': 'fail',
        'qualification_gates_overridden': False,
        'state_compatibility_stubbed': False,
        'physical_hardware_qualified': False,
        'checks': [],
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
    }
    guest = None
    try:
        with ExitStack() as resources:
            secret = Path(
                resources.enter_context(
                    tempfile.TemporaryDirectory(prefix='lanrith-fresh-qa.', dir='/dev/shm')
                )
            )
            create_test_authority(secret, '/CN=Disposable fresh recovery test')
            run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(secret / 'ssh'))
            start_ssh_agent(resources, secret)
            write_passphrase_hash(secret / 'serial.hash', b'disposable-recovery-passphrase')
            value = recovery_configuration(
                '/dev/disk/by-id/virtio-lanrith-qa-disk',
                root_mib=3072,
                state_mib=4096,
                tpm='required',
            )
            value['administration']['authorized_keys'] = [(secret / 'ssh.pub').read_text().strip()]
            inputs = ImageBuild(value, base, initrd, work, secret)
            first_assembly, _, first = image(inputs, 9)
            disk = args.disk_directory / 'fresh-recovery-qualification.raw'
            release.require(
                not disk.exists() and not disk.is_symlink(), 'Disposable disk already exists.'
            )
            shutil.copyfile(first_assembly / 'output/lanrith_9.raw', disk)
            with disk.open('r+b') as stream:
                stream.truncate(12 * 1024**3)
            shutil.rmtree(first_assembly)
            guest = Guest(work / 'guest', secret, disk, hardware=GuestHardware(tpm=True))
            before, esp = _accept_fresh_boot(guest, report)
            _stage_failed_candidate(inputs, guest, first, esp)
            _check_fallback_boot(guest, before, report)
            report['checks'] += [
                'normal-build-path-with-bound-fallback',
                'injected-initrd-failure',
                'authenticated-fallback-and-real-state-contract',
                'accepted-prior-image-reboot',
                'persistent-state-retained',
            ]
            report['result'] = 'pass'
    finally:
        if guest is not None:
            if report['result'] != 'pass':
                report['diagnostic'] = json.loads(guest.diagnostic())
            guest.close()
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))


if __name__ == '__main__':
    main()
