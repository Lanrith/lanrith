"""Initrd workload for qualify_firmware_transition.py, using only its signed fixture disks."""

import json
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from types import TracebackType
from unittest.mock import patch

sys.path.insert(0, '/fixture')
from lanrith.contracts.release import release
from lanrith.runtime.boot import early_unlock
from lanrith.runtime.factory import factory
from lanrith.runtime.recovery import firmware_recovery, recovery_authority, recovery_state
from lanrith.runtime.recovery import recovery_enrollment as enrollment
from lanrith.runtime.update import update

TRANSITION_TPM_TOKENS = 2
TRANSITION_KEYSLOTS = 3


def run(*args: str | bytes | Path) -> None:
    """Run a firmware transition command inside the qualification guest."""
    subprocess.run(args, check=True)


def _interrupt_before_barrier(profile: dict, target: str, secret: bytearray) -> None:
    native_command = update.command

    def interrupt_before_barrier(args: Sequence[str], **kwargs: int) -> str:
        if args[0] == '/usr/lib/systemd/systemd-pcrextend':
            msg = 'fixture interruption after replacement enrollment'
            raise InterruptedError(msg)
        return native_command(args, **kwargs)

    with patch.object(update, 'command', side_effect=interrupt_before_barrier):
        try:
            firmware_recovery.reenroll(profile, secret)
        except InterruptedError:
            pass
        else:
            msg = 'Expected fixture interruption.'
            raise AssertionError(msg)
    pending = enrollment.header(target)
    if not (
        len(early_unlock.tpm_tokens(pending)) == TRANSITION_TPM_TOKENS
        and enrollment.matches(target, '0', secret)
    ):
        raise AssertionError


def _interrupt_recovery(
    profile: dict, target: str, secret: bytearray, before: dict, old: str
) -> dict:
    _interrupt_before_barrier(profile, target, secret)
    native_private = enrollment.run_private

    def interrupt_retirement(args: Sequence[str], credential: bytearray) -> bool:
        if args[0] == 'luksKillSlot':
            msg = 'fixture power loss between predecessor token and keyslot writes'
            raise InterruptedError(msg)
        return native_private(args, credential)

    with patch.object(enrollment, 'run_private', side_effect=interrupt_retirement):
        try:
            firmware_recovery.reenroll(profile, secret)
        except InterruptedError:
            pass
        else:
            msg = 'Expected retirement interruption.'
            raise AssertionError(msg)
    pending = enrollment.header(target)
    if not (old not in pending['tokens'] and len(pending['keyslots']) == TRANSITION_KEYSLOTS):
        raise AssertionError
    if early_unlock.pcr15() != early_unlock.CLOSED:
        raise AssertionError
    if not (
        enrollment.matches(target, '0', secret)
        and before['keyslots']['0'] == pending['keyslots']['0']
    ):
        raise AssertionError
    return {'result': 'interrupted-retirement'}


def _check_wrong_recovery_key(target: str, profile: dict, before: dict) -> None:
    try:
        firmware_recovery.reenroll(profile, bytearray(b'-'.join([b'bbbbbbbb'] * 8)))
    except release.ReleaseError:
        pass
    else:
        msg = 'Wrong recovery key was accepted.'
        raise AssertionError(msg)
    if before != enrollment.header(target):
        raise AssertionError


def _recover(target: str, secret: bytearray, pcr7: str) -> dict:
    profile = json.loads(Path('/usr/share/lanrith/recovery-console.json').read_bytes())
    if not recovery_authority.permits('reenroll-tpm', profile):
        raise AssertionError
    before = enrollment.header(target)
    if pcr7 != profile['firmware_transition']['pcr7_sha256']:
        try:
            firmware_recovery.reenroll(profile, secret)
        except release.ReleaseError as error:
            if 'destination PCR 7' not in str(error):
                raise AssertionError from error
        else:
            msg = 'Unapproved destination was accepted.'
            raise AssertionError(msg)
        if before != enrollment.header(target):
            raise AssertionError
        return {'result': 'destination-refused'}
    _check_wrong_recovery_key(target, profile, before)
    old = profile['firmware_transition']['old_token']
    if old in before['tokens']:
        return _interrupt_recovery(profile, target, secret, before, old)
    firmware_recovery.reenroll(profile, secret)
    after = enrollment.header(target)
    if not (
        before['keyslots']['0'] == after['keyslots']['0']
        and enrollment.matches(target, '0', secret)
    ):
        raise AssertionError
    if update.command(['blockdev', '--getro', '/dev/vdb']).strip() != '1':
        raise AssertionError
    return {'result': 'recovered', 'pcr7': pcr7}


def _initialize_state(cfg: dict, target: str, secret: bytearray, public: Path) -> None:
    if cfg['mode'] != 'installed':
        raise AssertionError
    if not (
        enrollment.run_private(
            [
                'luksFormat',
                '--batch-mode',
                '--type=luks2',
                '--uuid',
                cfg['uuid'],
                '--pbkdf=pbkdf2',
                '--pbkdf-force-iterations=1000',
                '--key-file=-',
                target,
            ],
            secret,
        )
    ):
        raise AssertionError
    if not (
        enrollment.run_private(
            ['token', 'import', '--token-id', '0', '--json-file=-', target],
            release.canonical(enrollment.recovery_token('0')),
        )
    ):
        raise AssertionError
    args = [
        'systemd-cryptenroll',
        '--unlock-key-file=/proc/self/fd/0',
        '--tpm2-device=/dev/tpmrm0',
        '--tpm2-pcrs=7:sha256+15:sha256=' + early_unlock.ZERO,
        '--tpm2-pcrlock=',
        '--tpm2-public-key=' + str(public),
        '--tpm2-public-key-pcrs=11',
        '--tpm2-signature=' + firmware_recovery.SIGNATURE,
        target,
    ]
    subprocess.run(args, input=secret, check=True)
    if not enrollment.run_private(['open', '--key-file=-', target, 'fixture-state'], secret):
        raise AssertionError
    run('dmsetup', 'mknodes', 'fixture-state')
    run('mkfs.ext4', '-q', '/dev/mapper/fixture-state')
    run('mount', '-t', 'ext4', '/dev/mapper/fixture-state', '/mnt')
    Path('/mnt/retained').write_text('independent retained data')
    run('umount', '/mnt')
    run('cryptsetup', 'close', 'fixture-state')


def _mount_verified_root() -> str:
    cmdline = Path('/proc/cmdline').read_text().split()
    if 'rdinit=/firmware-test-init' not in cmdline:
        raise AssertionError
    factory.secure_boot()
    for node in ('vda', 'vdb'):
        if (Path('/sys/block') / node / 'serial').read_text().strip() != 'transition-' + node:
            raise AssertionError
    target = '/dev/vdb1'
    alias = Path('/dev/disk/by-id/virtio-transition-vdb')
    alias.parent.mkdir(parents=True, exist_ok=True)
    if not alias.exists():
        alias.symlink_to('/dev/vdb')
    if str(alias.resolve()) != '/dev/vdb':
        raise AssertionError
    roothash = next(arg.split('=')[1] for arg in cmdline if arg.startswith('qa_roothash='))
    run('veritysetup', 'open', '/dev/vda2', 'fixture-root', '/dev/vda3', roothash)
    run('dmsetup', 'mknodes', 'fixture-root')
    run('mount', '-t', 'ext4', '-o', 'ro,noload', '/dev/mapper/fixture-root', '/sysroot')
    if factory.verified_root('/sysroot')[0] != '/dev/vda':
        raise AssertionError
    return target


def main() -> dict:
    """Exercise the guest-side transition steps for the signed firmware fixture."""
    cfg = json.loads(Path('/test-config.json').read_bytes())
    target = _mount_verified_root()
    public = firmware_recovery.PUBLIC
    policy = early_unlock.policy(public.read_bytes())
    shutil.copyfile('/.extra/tpm2-pcr-signature.json', firmware_recovery.SIGNATURE)
    run('/usr/lib/systemd/systemd-pcrextend', '--bank=sha256', '--pcr=11', 'enter-initrd')
    early_unlock.in_initrd()
    pcr7 = early_unlock.kernel_text(Path('/sys/class/tpm/tpm0/pcr-sha256/7'), 256).lower()
    secret = bytearray(b'-'.join([b'vvvvvvvv'] * 8))
    if cfg['mode'] == 'recover':
        return _recover(target, secret, pcr7)
    if subprocess.run(['/usr/sbin/cryptsetup', 'isLuks', target], check=False).returncode:
        _initialize_state(cfg, target, secret, public)
    luks = enrollment.header(target)
    factory.enrollment_tokens(luks, tpm_required=True, policy=policy)
    ids = early_unlock.tpm_tokens(luks)
    if len(ids) != 1:
        raise AssertionError
    if not early_unlock.token_test(target, ids[0]):
        # Read the bound state using the offline key, through the production read-only recovery
        # path.
        with recovery_state.open_readonly('/dev/vdb', cfg['uuid'], secret) as point:
            if (point / 'retained').read_text() != 'independent retained data':
                raise AssertionError
        return {'result': 'denied-offline-access', 'pcr7': pcr7}
    run(
        'cryptsetup',
        'open',
        '--token-only',
        '--token-type=systemd-tpm2',
        '--token-id',
        ids[0],
        target,
        'var',
    )
    run('dmsetup', 'mknodes', 'var')
    run('mount', '-t', 'ext4', '-o', 'ro,noload', '/dev/mapper/var', '/mnt')
    if Path('/mnt/retained').read_text() != 'independent retained data':
        raise AssertionError
    run('umount', '/mnt')
    run('cryptsetup', 'close', 'var')
    run('/usr/lib/systemd/systemd-pcrextend', '--bank=sha256', '--pcr=15', early_unlock.BARRIER)
    if not (
        early_unlock.pcr15() == early_unlock.CLOSED and not early_unlock.token_test(target, ids[0])
    ):
        raise AssertionError
    return {
        'result': 'unlocked-then-denied',
        'pcr7': pcr7,
        'inventory': enrollment.inventory(luks),
        'old_token': ids[0],
        'old_slot': luks['tokens'][ids[0]]['keyslots'][0],
    }


def _guest_failure(
    kind: type[BaseException], error: BaseException, trace: TracebackType | None
) -> None:
    sys.__excepthook__(kind, error, trace)
    subprocess.run(['/bin/sh', '-c', 'dmesg | tail -18'], check=False)


if __name__ == '__main__':
    sys.excepthook = _guest_failure
    sys.stdout.write('FIRMWARE-TEST ' + json.dumps(main(), separators=(',', ':')) + '\n')
    sys.stdout.flush()
