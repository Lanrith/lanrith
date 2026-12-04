#!/usr/bin/env python3
"""Qualify an experimental root-disabled image on a disposable VM disk."""

import datetime as dt
import json
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.release.signing import sign
from lanrith.compiler import render as config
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
    regular,
    require_matching_base,
    run,
    start_ssh_agent,
    upload,
    write_passphrase_hash,
)

INITIAL_SEQUENCE = 9
UPDATED_SEQUENCE = 10


def diagnostic_image(inputs: ImageBuild, *, diagnose: bool) -> tuple:
    """Include synthetic, fixed-category SSH diagnostics before signing."""
    assembly = inputs.workspace / 'image-9'
    identity = build.assembly(
        inputs.configuration,
        inputs.base,
        assembly,
        version='0.1.0',
        sequence=9,
        certificate=inputs.signing_directory / 'test.crt',
        private_key=inputs.signing_directory / 'test.key',
        initrd_base=inputs.initrd,
    )
    if diagnose:
        tree = assembly / 'mkosi.extra'
        dropin = tree / 'etc/systemd/system/ssh.service.d/99-qualification.conf'
        dropin.parent.mkdir(parents=True, exist_ok=True)
        dropin.write_text('[Unit]\nOnFailure=lanrith-ssh-diagnostic.service\n')
        helper = tree / 'usr/lib/lanrith/qualification-ssh-diagnostic'
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_text(
            """import subprocess

r = subprocess.run(
    ['journalctl', '--no-pager', '-b', '-u', 'ssh.service'],
    capture_output=True,
    text=True,
    timeout=20,
)
s = r.stdout.lower()
for category, text in (
    ('no-hostkey', 'no hostkeys available'),
    ('hostkey-load', 'unable to load host key'),
    ('permission', 'permission denied'),
    ('operation', 'operation not permitted'),
    ('bad-config', 'bad configuration option'),
    ('privsep', 'privilege separation'),
    ('missing-file', 'no such file or directory'),
    ('status-203', 'status=203/exec'),
    ('status-226', 'status=226/namespace'),
    ('namespace', 'failed to set up mount namespacing'),
    ('status-255', 'status=255'),
    ('core-dump', 'core-dump'),
    ('upload-path', '/var/tmp/lanrith-update'),
    ('hostkey-path', '/var/lib/lanrith/ssh-host-keys'),
    ('sshd-path', '/usr/sbin/sshd'),
    ('sshd-runtime-path', '/run/sshd'),
    ('config-path', '/etc/ssh'),
    ('sshd-session', 'sshd-session'),
    ('library', 'error while loading shared libraries'),
    ('fatal', 'fatal:'),
    ('sandbox', 'sandbox'),
    ('seccomp', 'seccomp'),
    ('chroot', 'chroot'),
    ('rexec', 'rexec'),
    ('exec-error', 'exec of'),
    ('error', 'error:'),
    ('failed', 'failed'),
    ('closed', 'closed'),
    ('signal', 'signal'),
    ('not-found', 'not found'),
    ('exit', 'exited'),
    ('refused', 'refused'),
    ('bad', 'bad '),
    ('uids', 'uids'),
    ('key-exchange', 'kex_exchange'),
    ('maxstartups', 'maxstartups'),
    ('broken-pipe', 'broken pipe'),
    ('invalid', 'invalid'),
    ('connection', 'connection'),
    ('preauth', 'preauth'),
    ('ssh-auth', 'sshd-auth'),
    ('signal-31', 'signal 31'),
    ('signal-11', 'signal 11'),
    ('signal-6', 'signal 6'),
    ('signal-4', 'signal 4'),
    ('signal-9', 'signal 9'),
    ('bad-syscall', 'bad system call'),
    ('sigsys', 'sigsys'),
    ('monitor', 'monitor'),
    ('authenticated', 'authenticated'),
    ('killed', 'killed'),
    ('recv-error', 'ssh_msg_recv'),
):
    if text in s:
        print('LANRITH_QA_SSH_' + category, flush=True)
print('LANRITH_QA_SSH_failure', flush=True)
"""
        )
        unit = tree / 'usr/lib/systemd/system/lanrith-ssh-diagnostic.service'
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text(
            '[Unit]\nDescription=Synthetic SSH failure category\nAfter=ssh.service\n'
            '[Service]\nType=oneshot\nStandardOutput=journal+console\n'
            'ExecStart=/usr/bin/python3 -I /usr/lib/lanrith/qualification-ssh-diagnostic\n'
        )
        probe = tree / 'usr/lib/systemd/system/lanrith-ssh-session-diagnostic.service'
        probe.write_text(
            '[Unit]\nDescription=Synthetic SSH session failure category\nAfter=ssh.service\n'
            '[Service]\nType=oneshot\nExecStartPre=/bin/sleep 45\nStandardOutput=journal+console\n'
            'ExecStart=/usr/bin/python3 -I /usr/lib/lanrith/qualification-ssh-diagnostic\n'
        )
        wants = (
            tree / 'usr/lib/systemd/system/multi-user.target.wants/'
            'lanrith-ssh-session-diagnostic.service'
        )
        wants.parent.mkdir(parents=True, exist_ok=True)
        wants.symlink_to('../lanrith-ssh-session-diagnostic.service')
    build.run(assembly)
    update = inputs.workspace / 'update-9'
    build.update_payload(assembly, identity, update)
    sign(update, inputs.signing_directory / 'test.key')
    release.verify(
        update,
        inputs.signing_directory / 'test.crt',
        policy=release.ReleasePolicy(purpose='update', image_id='lanrith'),
    )
    return assembly, identity, update


def _install_guest(guest: Guest) -> None:
    sys.stdout.write('Rootless VM: installing signed synthetic image.\n')
    sys.stdout.flush()
    install_factory_guest(guest)


def _check_operator_boundary(guest: Guest) -> None:
    sys.stdout.write('Rootless VM: checking operator boundaries.\n')
    sys.stdout.flush()
    root_ssh = guest.ssh_arguments('id -u', agent=False)
    root_ssh[-2] = 'root@127.0.0.1'
    login = subprocess.run(
        root_ssh,
        check=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=guest.environment,
        timeout=30,
    )
    release.require(login.returncode != 0, 'Synthetic image accepted root SSH login.')
    probe = r"""set -eu
test "$(id -u)" -ne 0
! id -nG | tr ' ' '\n' | grep -qx sudo
test "$(awk -F: '$1 == "root" {print $7}' /etc/passwd)" = /usr/sbin/nologin
for path in /usr/bin/sudo /usr/bin/sudoedit /usr/bin/su /bin/su /etc/sudoers /etc/sudoers.d; do
  test ! -e "$path" && test ! -L "$path"
done
grep -qx 'AllowAgentForwarding no' /etc/ssh/sshd_config.d/00-lanrith.conf
test "$(systemctl show --property NoNewPrivileges --value ssh.service)" = yes
grep -Eq '^NoNewPrivs:[[:space:]]*1$' /proc/self/status
grep -Eq '^CapEff:[[:space:]]*0+$' /proc/self/status
for command in 'sudo -n id' 'su -c id' 'systemd-run --quiet --wait /usr/bin/id' \
  'systemctl restart ssh.service' 'lanrith-runtime accept 9'; do
  if sh -c "$command" >/dev/null 2>&1; then exit 77; fi
done
test ! -e /etc/lanrith/config.yaml
! find /usr/share/lanrith /usr/lib/lanrith -type f \
    \( -name '*.yaml' -o -name '*.yml' \) -print -quit |
  grep -q .
mkdir -m 0700 /var/tmp/lanrith-update/rootless-probe
rmdir /var/tmp/lanrith-update/rootless-probe
lanrith-image status >/dev/null
"""
    release.require(
        guest.ssh('sh -c ' + shlex.quote(probe), success=False).returncode == 0,
        'Synthetic rootless operator boundary failed.',
    )


def _wait_initial_acceptance(guest: Guest) -> None:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        status = json.loads(guest.ssh('lanrith-image status', agent=False).stdout)
        if (status.get('accepted') or {}).get('deployment_sequence') == INITIAL_SEQUENCE:
            break
        time.sleep(2)
    else:
        msg = 'Synthetic operator did not observe the accepted image.'
        raise release.ReleaseError(msg)


def _wait_update_acceptance(guest: Guest) -> None:
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        status = json.loads(guest.ssh('lanrith-image status', agent=False).stdout)
        if (status.get('operation') or {}).get('phase') == 'accepted':
            break
        time.sleep(2)
    else:
        msg = 'Synthetic operator update did not complete.'
        raise release.ReleaseError(msg)
    release.require(
        (status.get('accepted') or {}).get('deployment_sequence') == UPDATED_SEQUENCE,
        'Synthetic operator accepted the wrong image.',
    )


def _check_retained_state(guest: Guest, machine_identity: bytes, digest: str) -> None:
    release.require(
        guest.ssh('cat /etc/machine-id', agent=False).stdout == machine_identity,
        'Synthetic machine identity changed during the update.',
    )
    release.require(
        guest.ssh('cat /var/tmp/lanrith-update/qualification-state', agent=False).stdout
        == b'synthetic-persistent-state',
        'Synthetic operator state changed during the update.',
    )
    release.require(
        guest.ssh('lanrith-image trigger ' + digest, agent=False, success=False).returncode != 0,
        'Synthetic operator accepted a replay.',
    )


def _operator_configuration(secret: Path) -> dict:
    value = config.load(PROJECT / 'examples/minimal.yaml')
    value['hardware']['storage'] = {
        'root_mib': 6144,
        'state_mib': 16384,
        'esp_mib': 512,
        'target': '/dev/disk/by-id/virtio-lanrith-qa-disk',
    }
    value['hardware']['boot'] = {'secure_boot': True, 'console': 'ttyS0,115200n8'}
    value['administration']['root_access'] = 'disabled'
    value['administration']['serial'] = {'enabled': False}
    value['administration']['authorized_keys'] = [(secret / 'ssh.pub').read_text().strip()]
    return value


def _check_operator_update(inputs: ImageBuild, guest: Guest, report: dict) -> None:
    report['result'] = 'fail'
    machine_identity = guest.ssh('cat /etc/machine-id', agent=False).stdout
    guest.ssh(
        'printf synthetic-persistent-state > /var/tmp/lanrith-update/qualification-state',
        agent=False,
    )
    sys.stdout.write('Rootless VM: building and uploading the next signed image.\n')
    sys.stdout.flush()
    candidate_assembly, _, candidate = image(inputs, 10)
    shutil.rmtree(candidate_assembly)
    destination = upload(guest, candidate, operator=True)
    digest = destination.rsplit('/', 1)[1]
    triggered = guest.ssh(
        'lanrith-image trigger ' + digest, agent=False, success=False, timeout=1200
    )
    if triggered.returncode != 0 and guest.process.poll() is None:
        try:
            guest.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            status = json.loads(guest.ssh('lanrith-image status', agent=False).stdout)
            record = status.get('operation') or {}
            report['operator_phase'] = record.get('phase')
            report['operator_error'] = record.get('error')
            msg = 'Synthetic operator trigger returned before reboot.'
            raise release.ReleaseError(msg) from None
    guest.process.wait(timeout=180)
    guest.close()
    boot(guest, root_access=False)
    _wait_update_acceptance(guest)
    _check_retained_state(guest, machine_identity, digest)
    report['checks'] += [
        'signed-operator-upload',
        'operator-triggered-reboot',
        'ab-candidate-accepted',
        'operator-replay-rejected',
        'machine-identity-retained',
        'synthetic-operator-state-retained',
    ]
    report['synthetic_operator_update_passed'] = True
    report['result'] = 'pass'


def _initialize_operator_keys(resources: ExitStack, secret: Path) -> None:
    create_test_authority(secret, '/CN=Lanrith Disposable Rootless Test')
    run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(secret / 'ssh'))
    write_passphrase_hash(secret / 'serial.hash', b'disposable')
    start_ssh_agent(resources, secret)


def main() -> None:
    """Boot the root-disabled image and check its operator access policy."""
    parser = qualification_parser(__doc__)
    parser.add_argument('--direct', action='store_true', help='boot without factory installer')
    parser.add_argument('--diagnose', action='store_true', help='include synthetic SSH diagnostics')
    parser.add_argument(
        '--update', action='store_true', help='also exercise one signed operator A/B update'
    )
    args = parser.parse_args()
    base, initrd = regular(args.base), regular(args.initrd_base)
    matched = require_matching_base(base)
    work = args.work
    release.require(
        work.is_absolute() and work.parent.resolve() == work.parent and not work.exists(),
        'Qualification requires a new disposable workspace.',
    )
    work.mkdir(mode=0o700)
    report = {
        'schema': 1,
        'scope': (
            'synthetic-root-disabled-operator-update'
            if args.update
            else 'synthetic-root-disabled-first-boot-only'
        ),
        'result': 'fail',
        'synthetic_operator_update_passed': False,
        'physical_homelab_qualified': False,
        'direct_boot': args.direct,
        'test_only_diagnostics': args.diagnose,
        'automatic_fallback_qualified': False,
        'branch_overlay_files_matched': matched,
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'test_sha256': release.file_record(Path(__file__))['sha256'],
    }
    try:
        with ExitStack() as resources:
            secret = Path(
                resources.enter_context(
                    tempfile.TemporaryDirectory(prefix='lanrith-rootless.', dir='/dev/shm')
                )
            )
            _initialize_operator_keys(resources, secret)
            value = _operator_configuration(secret)
            assembly, identity, update = diagnostic_image(
                ImageBuild(value, base, initrd, work, secret), diagnose=args.diagnose
            )
            # The shared image fixture binds the successor to this disk's ESP.
            target = work / 'installed.raw'
            if args.direct:
                shutil.copyfile(assembly / 'output/lanrith_9.raw', target)
                with target.open('r+b') as stream:
                    stream.truncate(40 * 1024**3)
                medium = None
            else:
                with target.open('xb') as stream:
                    stream.truncate(40 * 1024**3)
                medium = factory_medium(assembly, identity, update, work, secret)
            guest = Guest(
                work / 'guest', secret, target, hardware=GuestHardware(medium=medium, tpm=True)
            )
            try:
                if not args.direct:
                    _install_guest(guest)
                boot(guest, first=True, root_access=False)
                _check_operator_boundary(guest)
                _wait_initial_acceptance(guest)
                report.update(
                    result='pass',
                    checks=([] if args.direct else ['signed-factory-install'])
                    + [
                        'secure-boot',
                        'root-disabled-first-boot',
                        'operator-ssh',
                        'root-ssh-denied',
                        'operator-status',
                        'no-sudo-or-su',
                        'session-no-new-privileges',
                        'session-effective-capabilities-empty',
                        'runtime-source-yaml-absent',
                    ],
                )
                if args.update:
                    _check_operator_update(
                        ImageBuild(value, base, initrd, work, secret), guest, report
                    )
            except release.ReleaseError:
                report['sanitized_observation'] = json.loads(guest.diagnostic())
                raise
            finally:
                guest.close()
    finally:
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Synthetic root-disabled first boot passed.\n')


if __name__ == '__main__':
    main()
