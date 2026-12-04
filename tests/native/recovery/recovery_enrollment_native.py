#!/usr/bin/env python3
"""Exercise recovery enrollment on disposable LUKS2 files; print only results."""

import contextlib
import json
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from functools import partial
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.contracts.release.release import ReleaseError, require
from lanrith.runtime.boot import early_unlock
from lanrith.runtime.factory import factory
from lanrith.runtime.recovery import recovery_enrollment as enrollment
from tests.support.checks import check_fixture


def must_stop(action: Callable[[], object]) -> None:
    """Require the selected invalid recovery operation to stop with a release error."""
    try:
        action()
    except ReleaseError:
        return
    msg = 'Invalid synthetic recovery operation succeeded.'
    raise AssertionError(msg)


def _prepare_enrollment_volume(device: str, manual: bytearray) -> tuple[str, dict]:
    with Path(device).open('wb') as stream:
        stream.truncate(48 * 1024**2)
    require(
        enrollment.run_private(
            [
                'luksFormat',
                '--batch-mode',
                '--type=luks2',
                '--pbkdf=pbkdf2',
                '--pbkdf-force-iterations=1000',
                '--key-file=-',
                device,
            ],
            manual,
        ),
        'Could not create disposable encrypted file.',
    )
    uuid = enrollment.volume_id(device)
    original = enrollment.inventory(enrollment.header(device))['keyslots']['0']
    return uuid, original


def _check_replacement_key(device: str, root: Path, installed: dict, manual: bytearray) -> None:
    with tempfile.TemporaryDirectory() as branch:
        state = Path(branch)
        other = str(state / 'luks2')
        shutil.copyfile(device, other)
        for name in (enrollment.INTENT, enrollment.AUTHORITY):
            shutil.copy2(root / name, state / name)
        third = bytearray(b'-'.join([b'ffffffff'] * 8))
        with (
            patch.object(enrollment, 'recorded_key', return_value=None),
            patch.object(enrollment, 'fresh_key', return_value=third.copy()),
            patch.object(enrollment, 'private_input', side_effect=lambda _: manual.copy()),
        ):
            enrollment.enroll(installed, other, state)
        result = enrollment.header(other)
        check_fixture(
            set(result['keyslots']) == {'0', '3'} and enrollment.matches(other, '0', manual)
        )
        check_fixture(
            enrollment.matches(other, '3', third) and enrollment.verified(state, other, result)
        )


def _install_legacy_token(device: str, manual: bytearray, old: bytearray, root: Path) -> None:
    with patch.object(enrollment, 'private_input', return_value=manual.copy()):
        enrollment.add_slot(device, enrollment.header(device), '1', old, tpm=False)
    require(
        enrollment.run_private(
            ['token', 'import', '--token-id', '0', '--json-file=-', device],
            json.dumps(enrollment.recovery_token('1')).encode(),
        ),
        'Fixture token failed.',
    )
    (root / enrollment.LEGACY).touch(mode=0o600)


def _check_verification_only(
    new: bytearray, old: bytearray, installed: dict, device: str, root: Path
) -> dict:
    with patch.object(enrollment, 'recorded_key', return_value=new.copy()):
        must_stop(lambda: enrollment.enroll(installed, device, root))
    check_fixture(
        not (root / enrollment.MARKER).exists() and (not (root / enrollment.INTENT).exists())
    )
    prior = enrollment.header(device)
    with patch.object(enrollment, 'recorded_key', return_value=old.copy()):
        enrollment.enroll(installed, device, root, verification_only=True)
    check_fixture(
        enrollment.verified(root, device, enrollment.header(device))
        and enrollment.header(device) == prior
    )
    (root / enrollment.MARKER).unlink()
    return prior


def _check_enrollment_artifacts(root: Path, old: bytearray, new: bytearray) -> None:
    for path in root.iterdir():
        check_fixture(
            path.name == 'luks2' or (new not in path.read_bytes() and old not in path.read_bytes())
        )


def _verify_final_slot(
    device: str, final: dict, manual: bytearray, old: bytearray, new: bytearray
) -> None:
    check_fixture(
        enrollment.matches(device, '0', manual) and not enrollment.matches(device, '2', old)
    )
    check_fixture(
        set(final['keyslots']) == {'0', '2'} and enrollment.recovery_slots(final) == {'1': '2'}
    )
    check_fixture(enrollment.matches(device, '2', new))


def main() -> None:
    """Rehearse enrollment transitions using only the disposable LUKS fixtures."""
    installed = {'boot': {'tpm': 'disabled'}}
    manual = bytearray(b'synthetic ordinary manual method')
    old = bytearray(b'-'.join([b'cccccccc'] * 8))
    new = bytearray(b'-'.join([b'dddddddd'] * 8))
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        device = str(root / 'luks2')
        uuid, original = _prepare_enrollment_volume(device, manual)
        _install_legacy_token(device, manual, old, root)
        prior = _check_verification_only(new, old, installed, device, root)

        # Stop after the fsynced intent. Restart with the durable record at each metadata boundary.
        class EnrollmentInterruptedError(Exception):
            pass

        try:
            with (
                patch.object(enrollment, 'recorded_key', return_value=None),
                patch.object(enrollment, 'fresh_key', return_value=new.copy()),
                patch.object(enrollment, 'step', side_effect=EnrollmentInterruptedError),
            ):
                enrollment.enroll(installed, device, root)
        except EnrollmentInterruptedError:
            pass
        check_fixture(
            (root / enrollment.INTENT).is_file() and (not (root / enrollment.MARKER).exists())
        )
        for phase in ('prior', 'added', 'tagged', 'untagged', 'retired'):
            intent = enrollment.load(root / enrollment.INTENT)
            authority = enrollment.journal_key(root)
            current = enrollment.header(device)
            check_fixture(enrollment.classify(intent, uuid, current, authority) == phase)
            check_fixture(
                current['keyslots']['0'] == prior['keyslots']['0']
                and enrollment.matches(device, '0', manual)
            )
            forged = {**intent, 'body': {**intent['body'], 'uuid': 'modified'}}
            must_stop(
                partial(
                    enrollment.step,
                    enrollment.EnrollmentVolume(device=device, uuid=uuid, luks=current),
                    enrollment.EnrollmentTransaction(
                        intent=forged, secret=new, authority=authority
                    ),
                    tpm=False,
                )
            )
            changed_prior = {**current, 'keyslots': {**current['keyslots'], '0': {}}}
            must_stop(
                partial(
                    enrollment.step,
                    enrollment.EnrollmentVolume(device=device, uuid=uuid, luks=changed_prior),
                    enrollment.EnrollmentTransaction(
                        intent=intent, secret=new, authority=authority
                    ),
                    tpm=False,
                )
            )
            if phase == 'tagged':
                # A committed but subsequently lost copy may be replaced on an explicit choice.
                # Retire both superseded recovery methods only after validating the third copy.
                _check_replacement_key(device, root, installed, manual)
            check_fixture(phase == 'retired' or enrollment.matches(device, '1', old))
            must_stop(
                partial(
                    enrollment.step,
                    enrollment.EnrollmentVolume(device=device, uuid=uuid, luks=current),
                    enrollment.EnrollmentTransaction(
                        intent=intent, secret=old, authority=authority
                    ),
                    tpm=False,
                )
            )
            wrong_uuid = '00000000-0000-0000-0000-000000000001'
            must_stop(
                partial(
                    enrollment.step,
                    enrollment.EnrollmentVolume(device=device, uuid=wrong_uuid, luks=current),
                    enrollment.EnrollmentTransaction(
                        intent=intent, secret=new, authority=authority
                    ),
                    tpm=False,
                )
            )
            changed = {
                **current,
                'keyslots': {**current['keyslots'], '31': current['keyslots']['0']},
            }
            must_stop(
                partial(
                    enrollment.step,
                    enrollment.EnrollmentVolume(device=device, uuid=uuid, luks=changed),
                    enrollment.EnrollmentTransaction(
                        intent=intent, secret=new, authority=authority
                    ),
                    tpm=False,
                )
            )
            check_fixture(
                enrollment.header(device) == current and (not (root / enrollment.MARKER).exists())
            )
            if phase == 'retired':
                break
            with patch.object(enrollment, 'private_input', return_value=manual.copy()):
                done = enrollment.step(
                    enrollment.EnrollmentVolume(device=device, uuid=uuid, luks=current),
                    enrollment.EnrollmentTransaction(
                        intent=intent, secret=new, authority=authority
                    ),
                    tpm=False,
                    directory=root,
                    repair_only=phase in ('added', 'untagged'),
                )
            check_fixture(not done)
        with patch.object(enrollment, 'recorded_key', return_value=new.copy()):
            enrollment.enroll(installed, device, root)
        final = enrollment.header(device)
        check_fixture(
            enrollment.verified(root, device, final) and (not (root / enrollment.INTENT).exists())
        )
        check_fixture(enrollment.inventory(final)['keyslots']['0'] == original)
        _verify_final_slot(device, final, manual, old, new)
        _check_enrollment_artifacts(root, old, new)
    sys.stdout.write(
        str(subprocess.check_output(['/usr/sbin/cryptsetup', '--version'], text=True).strip())
        + '\n'
    )
    sys.stdout.write(
        'PASS manual unlock, legacy verification, wrong copy, replacement, four command '
        'boundaries and slot-specific retry\n'
    )


def _prepare_tpm_volume(device: str, manual: bytearray) -> list:
    with Path(device).open('wb') as stream:
        stream.truncate(48 * 1024**2)
    require(
        enrollment.run_private(
            [
                'luksFormat',
                '--batch-mode',
                '--type=luks2',
                '--pbkdf=pbkdf2',
                '--pbkdf-force-iterations=1000',
                '--key-file=-',
                device,
            ],
            manual,
        ),
        'Could not create the synthetic TPM fixture.',
    )
    enrolled = subprocess.run(
        [
            '/usr/bin/systemd-cryptenroll',
            '--unlock-key-file=/proc/self/fd/0',
            '--tpm2-device=auto',
            '--tpm2-pcrs=7:sha256',
            '--tpm2-pcrlock=',
            '--tpm2-public-key-pcrs=',
            device,
        ],
        check=False,
        input=manual,
        stdout=subprocess.DEVNULL,
    )
    require(enrolled.returncode == 0, 'Could not enroll the synthetic TPM.')
    ids = early_unlock.tpm_tokens(enrollment.header(device))
    check_fixture(len(ids) == 1)
    return ids


def _check_initial_unseal(device: str, ids: list) -> None:
    if not early_unlock.token_test(device, ids[0]):
        sample = enrollment.header(device)['tokens'][ids[0]]
        sys.stdout.write(
            f'Test token direct PCRs {sample.get("tpm2-pcrs")!s} signed PCRs '
            f'{sample.get("tpm2_pubkey_pcrs")!s} bank {sample.get("tpm2-pcr-bank")!s}\n'
        )
        sys.stdout.flush()
        msg = 'Initial software TPM probe failed.'
        raise AssertionError(msg)
    enrollment.command(['cryptsetup', 'luksKillSlot', '--batch-mode', device, '0'])


def _prepare_guest_tpm() -> None:
    require(
        'rdinit=/fixture-init' in Path('/proc/cmdline').read_text(),
        'Requires the disposable fixture guest.',
    )
    subprocess.run(['/usr/sbin/modprobe', 'loop'], check=True)
    subprocess.run(['/usr/sbin/modprobe', 'dm-crypt'], check=True)
    subprocess.run(['/usr/sbin/modprobe', 'tpm_crb'], check=True)
    subprocess.run(
        ['/usr/bin/tpm2_pcrextend', '-T', 'device:/dev/tpmrm0', '7:sha256=' + ('42' * 32)],
        check=True,
    )


def tpm_retry() -> None:
    """Exercise TPM retry behavior in a disposable VM with its own mounts and loop disk."""
    _prepare_guest_tpm()
    installed = {'boot': {'tpm': 'required'}, 'state_directory': '/var/lib/lanrith'}
    manual = b'disposable-provisioning-credential'
    key = bytearray(b'-'.join([b'bbbbbbbb'] * 8))
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        device = str(root / 'encrypted')
        ids = _prepare_tpm_volume(device, manual)
        _check_initial_unseal(device, ids)
        name = 'test-recovery-native'
        mapper = '/dev/mapper/' + name
        point = root / 'state'
        point.mkdir()

        def open_fixture() -> None:
            enrollment.command(
                [
                    'cryptsetup',
                    'open',
                    '--token-only',
                    '--token-type=systemd-tpm2',
                    '--token-id=' + ids[0],
                    device,
                    name,
                ]
            )

        open_fixture()
        enrollment.command(['mkfs.ext4', '-q', mapper])
        enrollment.command(['mount', '-t', 'ext4', mapper, str(point)])
        directory = point / 'lib/lanrith'
        directory.mkdir(parents=True, mode=0o700)
        uuid, prior = enrollment.volume_id(device), enrollment.header(device)
        authority = enrollment.journal_key(directory, create=True)
        intent = enrollment.create_intent(uuid, prior, key, [], authority)
        enrollment.save(directory / enrollment.INTENT, intent)
        enrollment.step(
            enrollment.EnrollmentVolume(device=device, uuid=uuid, luks=prior),
            enrollment.EnrollmentTransaction(intent=intent, secret=key, authority=authority),
            tpm=True,
            directory=directory,
        )
        partial = enrollment.header(device)
        check_fixture(enrollment.classify(intent, uuid, partial, authority) == 'added')
        enrollment.command(['umount', str(point)])
        enrollment.command(['cryptsetup', 'close', name])

        class Console(contextlib.AbstractContextManager):
            def __exit__(self, *args: object) -> None:
                pass

            def write(self, status: str) -> None:
                pass

            def private(self, operation: Callable[[], object]) -> None:
                operation()

        with (
            patch.object(factory, 'Consoles', return_value=Console()),
            patch.object(factory, 'require_physical_input'),
        ):
            with patch.object(enrollment, 'recorded_key', return_value=bytearray(b'incorrect')):
                must_stop(lambda: enrollment.repair_partial(installed, device, partial))
            check_fixture(
                enrollment.header(device) == partial
                and not Path('/dev/mapper/lanrith-recovery-inspect').exists()
            )
            with patch.object(enrollment, 'recorded_key', return_value=key.copy()):
                enrollment.repair_partial(installed, device, partial)
        completed = enrollment.header(device)
        check_fixture(
            factory.state_tokens(installed, completed) and early_unlock.token_test(device, ids[0])
        )
        open_fixture()
        enrollment.command(['mount', '-t', 'ext4', mapper, str(point)])
        with patch.object(enrollment, 'recorded_key', return_value=key.copy()):
            enrollment.enroll(installed, device, directory)
        check_fixture(enrollment.verified(directory, device, enrollment.header(device)))
        enrollment.command(['umount', str(point)])
        enrollment.command(['cryptsetup', 'close', name])
        sys.stdout.write(
            'PASS software TPM, restricted ext4 intent inspection, wrong copy refusal, '
            'repair, offline key and unchanged TPM\n'
        )


if __name__ == '__main__':
    main()
    if sys.argv[1:] == ['--disposable-tpm']:
        tpm_retry()
