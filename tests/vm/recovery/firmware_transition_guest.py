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
from lanrith.contracts.boot import pcr
from lanrith.contracts.release import release
from lanrith.runtime.boot import device
from lanrith.runtime.recovery import (
    firmware_recovery,
    recovery_authority,
    recovery_key,
    recovery_state,
    token_inspection,
)
from lanrith.runtime.update import update

TRANSITION_TPM_TOKENS = 2
TRANSITION_KEYSLOTS = 3


def run(*args: str | bytes | Path) -> None:
    """Run a firmware transition command inside the qualification guest."""
    subprocess.run(args, check=True)


def private_cryptsetup(args: list[str], secret: bytes | bytearray) -> bool:
    """Supply disposable fixture input to cryptsetup on stdin."""
    return (
        subprocess.run(
            ['/usr/sbin/cryptsetup', *args],
            input=secret,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=120,
        ).returncode
        == 0
    )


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
    pending = token_inspection.header(target)
    if not (
        len(token_inspection.tpm_tokens(pending)) == TRANSITION_TPM_TOKENS
        and recovery_key.matches(target, '0', secret)
    ):
        raise AssertionError


def _interrupt_recovery(
    profile: dict, target: str, secret: bytearray, before: dict, old: str
) -> dict:
    _interrupt_before_barrier(profile, target, secret)
    with patch.object(
        firmware_recovery, 'remove_slot', side_effect=InterruptedError('fixture power loss')
    ):
        try:
            firmware_recovery.reenroll(profile, secret)
        except InterruptedError:
            pass
        else:
            msg = 'Expected retirement interruption.'
            raise AssertionError(msg)
    pending = token_inspection.header(target)
    if not (old not in pending['tokens'] and len(pending['keyslots']) == TRANSITION_KEYSLOTS):
        raise AssertionError
    if token_inspection.pcr15() != token_inspection.CLOSED:
        raise AssertionError
    if not (
        recovery_key.matches(target, '0', secret)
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
    if before != token_inspection.header(target):
        raise AssertionError


def _recover(target: str, secret: bytearray, pcr7: str) -> dict:
    profile = json.loads(Path('/usr/share/lanrith/recovery-console.json').read_bytes())
    if not recovery_authority.permits('reenroll-tpm', profile):
        raise AssertionError
    before = token_inspection.header(target)
    if pcr7 != profile['firmware_transition']['pcr7_sha256']:
        try:
            firmware_recovery.reenroll(profile, secret)
        except release.ReleaseError as error:
            if 'destination PCR 7' not in str(error):
                raise AssertionError from error
        else:
            msg = 'Unapproved destination was accepted.'
            raise AssertionError(msg)
        if before != token_inspection.header(target):
            raise AssertionError
        return {'result': 'destination-refused'}
    _check_wrong_recovery_key(target, profile, before)
    old = profile['firmware_transition']['old_token']
    if old in before['tokens']:
        return _interrupt_recovery(profile, target, secret, before, old)
    firmware_recovery.reenroll(profile, secret)
    after = token_inspection.header(target)
    if not (
        before['keyslots']['0'] == after['keyslots']['0']
        and recovery_key.matches(target, '0', secret)
    ):
        raise AssertionError
    if update.command(['blockdev', '--getro', '/dev/vdb']).strip() != '1':
        raise AssertionError
    return {'result': 'recovered', 'pcr7': pcr7}


def _initialize_state(cfg: dict, target: str, secret: bytearray, public: Path) -> None:
    if cfg['mode'] != 'installed':
        raise AssertionError
    if not (
        private_cryptsetup(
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
        private_cryptsetup(
            ['token', 'import', '--token-id', '0', '--json-file=-', target],
            release.canonical({'type': 'systemd-recovery', 'keyslots': ['0']}),
        )
    ):
        raise AssertionError
    args = [
        'systemd-cryptenroll',
        '--unlock-key-file=/proc/self/fd/0',
        '--tpm2-device=/dev/tpmrm0',
        '--tpm2-pcrs=7:sha256+15:sha256=' + token_inspection.ZERO,
        '--tpm2-pcrlock=',
        '--tpm2-public-key=' + str(public),
        '--tpm2-public-key-pcrs=11',
        '--tpm2-signature=' + firmware_recovery.SIGNATURE,
        target,
    ]
    subprocess.run(args, input=secret, check=True)
    if not private_cryptsetup(['open', '--key-file=-', target, 'fixture-state'], secret):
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
    device.secure_boot()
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
    if device.verified_root('/sysroot')[0] != '/dev/vda':
        raise AssertionError
    return target


def main() -> dict:
    """Exercise the guest-side transition steps for the signed firmware fixture."""
    cfg = json.loads(Path('/test-config.json').read_bytes())
    target = _mount_verified_root()
    public = firmware_recovery.PUBLIC
    policy = pcr.policy(public.read_bytes())
    shutil.copyfile('/.extra/tpm2-pcr-signature.json', firmware_recovery.SIGNATURE)
    run('/usr/lib/systemd/systemd-pcrextend', '--bank=sha256', '--pcr=11', 'enter-initrd')
    token_inspection.in_initrd()
    pcr7 = token_inspection.kernel_text(Path('/sys/class/tpm/tpm0/pcr-sha256/7'), 256).lower()
    secret = bytearray(b'-'.join([b'vvvvvvvv'] * 8))
    if cfg['mode'] == 'recover':
        return _recover(target, secret, pcr7)
    if subprocess.run(['/usr/sbin/cryptsetup', 'isLuks', target], check=False).returncode:
        _initialize_state(cfg, target, secret, public)
    luks = token_inspection.header(target)
    token_inspection.enrollment_tokens(luks, tpm_required=True, policy=policy)
    ids = token_inspection.tpm_tokens(luks)
    if len(ids) != 1:
        raise AssertionError
    if not token_inspection.token_test(target, ids[0]):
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
    run('/usr/lib/systemd/systemd-pcrextend', '--bank=sha256', '--pcr=15', token_inspection.BARRIER)
    if not (
        token_inspection.pcr15() == token_inspection.CLOSED
        and not token_inspection.token_test(target, ids[0])
    ):
        raise AssertionError
    return {
        'result': 'unlocked-then-denied',
        'pcr7': pcr7,
        'inventory': token_inspection.inventory(luks),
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
