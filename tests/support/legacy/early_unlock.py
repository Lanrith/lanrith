"""Fixed initrd transaction for measured state unlock and its PCR 15 barrier."""

import hashlib
import json
import os
import re
import stat
from collections.abc import Callable
from pathlib import Path

from lanrith.contracts.boot import pcr
from lanrith.contracts.release.release import (
    MAX_DEPLOYMENT_SEQUENCE,
    ReleaseError,
    canonical,
    read,
    require,
)
from lanrith.runtime.recovery.token_inspection import native_probe, token_test
from lanrith.runtime.update.update import command
from tests.support.legacy import factory, recovery_enrollment, tpm_migration

__all__ = ['native_probe']

MIN_EFI_STRING_BYTES = 6


MAX_DEVICE_PATH_LENGTH = 4096
MAX_TOKEN_JSON_BYTES = 65_536
MAX_TPM_CREDENTIAL_BYTES = 4096
MAX_TOKEN_RESULT_BYTES = 16
MAX_LUKS_SLOT = 31
MAX_LEGACY_TOKENS = 4
MAX_TESTED_TOKENS = 32


ZERO = '0' * 64
BARRIER = 'lanrith-state-unlock-closed-v1'
BARRIER_DIGEST = hashlib.sha256(BARRIER.encode()).hexdigest()
CLOSED = hashlib.sha256(bytes(32) + bytes.fromhex(BARRIER_DIGEST)).hexdigest()
PCR = Path('/sys/class/tpm/tpm0/pcr-sha256/15')
OBSERVATION = Path('/run/lanrith/unlock/early-unlock.json')
SYSROOT = Path('/sysroot')


policy = pcr.policy


def kernel_text(path: Path, maximum: int) -> str:
    """Read a bounded ASCII value from a kernel interface."""
    # procfs/sysfs files report synthetic sizes; artifact-file validation is
    # intentionally unsuitable here. The path is fixed by the signed code.
    with path.open('rb') as stream:
        data = stream.read(maximum + 1)
    require(0 < len(data) <= maximum, 'Kernel observation exceeds its bound.')
    return data.decode('ascii').strip()


validate = pcr.validate


def pcr15() -> str:
    """Read the current SHA-256 value of PCR 15."""
    value = kernel_text(PCR, 256).lower()
    require(re.fullmatch(r'[0-9a-f]{64}', value), 'Cannot observe SHA-256 PCR 15.')
    return value


def in_initrd() -> None:
    """Verify the initrd environment and that the early unlock window is open."""
    require(
        os.geteuid() == 0 and Path('/etc/initrd-release').is_file(),
        'Measured state enrollment is restricted to the verified initrd.',
    )
    require(pcr15() == ZERO, 'The early TPM unlock window is already closed.')


def failure_identity(value: dict) -> dict:
    """Validate the minimal identity embedded in the signed failure initrd."""
    fields = {'image_id', 'deployment_sequence', 'uki_name'}
    require(
        isinstance(value, dict) and set(value) in (fields, fields | {'tpm_transition'}),
        'Invalid initrd failure identity.',
    )
    image = value['image_id']
    sequence = value['deployment_sequence']
    require(
        isinstance(image, str)
        and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', image)
        and type(sequence) is int
        and 1 <= sequence <= MAX_DEPLOYMENT_SEQUENCE
        and isinstance(value['uki_name'], str),
        'Invalid initrd failure image.',
    )
    safe = re.fullmatch(re.escape(image) + r'_[A-Za-z0-9._-]{1,160}\.efi', value['uki_name'])
    current = re.search(r'([1-9][0-9]{0,8})\.efi$', value['uki_name'])
    require(
        safe is not None and current is not None and int(current[1]) == sequence,
        'Invalid initrd failure image.',
    )
    if 'tpm_transition' in value:
        transition = value['tpm_transition']
        require(
            isinstance(transition, dict)
            and set(transition) == {'fallback'}
            and isinstance(transition['fallback'], dict)
            and set(transition['fallback']) == {'uki_name'}
            and isinstance(transition['fallback']['uki_name'], str),
            'Invalid initrd fallback binding.',
        )
        fallback = transition['fallback']['uki_name']
        safe = re.fullmatch(re.escape(image) + r'_[A-Za-z0-9._-]{1,160}\.efi', fallback)
        previous = re.search(r'([1-9][0-9]{0,8})\.efi$', fallback) if safe else None
        require(
            previous is not None and int(previous[1]) < sequence, 'Invalid initrd fallback image.'
        )
    return value


def failed_boot(installed: dict) -> None:
    """Return the failed boot candidate to the existing older default."""
    require(
        os.geteuid() == 0 and Path('/etc/initrd-release').is_file(),
        'Initrd failure handling is unavailable in normal userspace.',
    )
    root = Path('/sys/firmware/efi/efivars')
    vendor = '-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f'

    def entry(name: str) -> str:
        data = read(root / (name + vendor), 4096)
        require(
            len(data) >= MIN_EFI_STRING_BYTES and (len(data) - 4) % 2 == 0,
            'Malformed boot selection observation.',
        )
        return data[4:].decode('utf-16-le').rstrip('\0')

    selected, default = entry('LoaderEntrySelected'), entry('LoaderEntryDefault')
    stable = re.sub(r'\+[0-9]+(?:-[0-9]+)?(?=\.efi$)', '', selected)
    require(
        stable == installed['uki_name']
        and default != stable
        and re.fullmatch(
            re.escape(installed['image_id']) + r'_[A-Za-z0-9._-]{1,160}\.efi', default
        ),
        'Failed boot has no distinct accepted default.',
    )
    previous = re.search(r'([1-9][0-9]{0,8})\.efi$', default)
    require(
        previous is not None and int(previous[1]) < installed['deployment_sequence'],
        'Failed boot default is not an earlier image.',
    )
    bound = installed.get('tpm_transition', {}).get('fallback')
    require(
        bound is None or default == bound['uki_name'],
        'Failed migration default differs from its bound bridge.',
    )
    # The updater leaves the old default in place and selects a candidate for
    # one boot. Reboot consumes no new authority and never changes EFI entries.
    command(['systemctl', '--force', 'reboot'])


def tpm_tokens(luks: dict) -> list:
    """Collect the identifiers of TPM tokens in a LUKS header."""
    # An interrupted, image-bound retirement may leave its exact legacy token
    # with no keyslot. Classification validates that exceptional header first;
    # only live credentials can be probed or selected for opening the volume.
    return sorted(
        identifier
        for identifier, item in luks['tokens'].items()
        if item['type'] == 'systemd-tpm2' and item['keyslots']
    )


def record(installed: dict, identifiers: list[str], *, legacy: tuple = ()) -> None:
    """Record which tokens the installed image tested during early unlock."""
    directory = OBSERVATION.parent
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
        'Unsafe early-unlock observation directory.',
    )
    value = {
        'schema': 1,
        'scope': 'local-observation',
        'boot_id': kernel_text(Path('/proc/sys/kernel/random/boot_id'), 64),
        'image_id': installed['image_id'],
        'deployment_sequence': installed['deployment_sequence'],
        'policy': installed['tpm_policy'],
        'pcr15_before': ZERO,
        'pcr15_barrier': CLOSED,
        'tested_tokens': identifiers,
        'legacy_tokens': list(legacy),
        'late_unseal_denied': not legacy,
    }
    fd = os.open(OBSERVATION, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(canonical(value))
        stream.flush()
        os.fsync(stream.fileno())


def observation(installed: dict) -> dict:
    """Check current-boot evidence; it is not a hardware attestation."""
    validate(installed['tpm_policy'])
    info = OBSERVATION.lstat()
    require(
        stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
        'Unsafe early-unlock observation.',
    )
    value = json.loads(read(OBSERVATION, 16384))
    require(isinstance(value, dict), 'Malformed early-unlock observation.')
    legacy = value.get('legacy_tokens')
    prepare = installed.get('tpm_transition', {}).get('phase') in ('prepare', 'enroll')
    require(
        isinstance(legacy, list)
        and len(legacy) <= MAX_LEGACY_TOKENS
        and all(
            isinstance(item, str)
            and item in installed.get('tpm_transition', {}).get('legacy_tokens', {})
            for item in legacy
        )
        and len(set(legacy)) == len(legacy)
        and (prepare or not legacy),
        'Unexpected legacy unlock observation.',
    )
    require(
        set(value)
        == {
            'schema',
            'scope',
            'boot_id',
            'image_id',
            'deployment_sequence',
            'policy',
            'pcr15_before',
            'pcr15_barrier',
            'tested_tokens',
            'legacy_tokens',
            'late_unseal_denied',
        }
        and value['schema'] == 1
        and value['scope'] == 'local-observation'
        and value['boot_id'] == kernel_text(Path('/proc/sys/kernel/random/boot_id'), 64)
        and value['image_id'] == installed['image_id']
        and value['deployment_sequence'] == installed['deployment_sequence']
        and value['policy'] == installed['tpm_policy']
        and value['pcr15_before'] == ZERO
        and value['pcr15_barrier'] == CLOSED
        and value['late_unseal_denied'] is (not legacy)
        and isinstance(value['tested_tokens'], list)
        and (legacy or value['tested_tokens'])
        and len(value['tested_tokens']) <= MAX_TESTED_TOKENS
        and all(
            isinstance(item, str) and re.fullmatch(r'[0-9]|[12][0-9]|3[01]', item)
            for item in value['tested_tokens']
        )
        and pcr15() != ZERO,
        'The current boot lacks its measured-unlock boundary evidence.',
    )
    return value


def ensure_recovery_marker(installed: dict, root: Path, *, allow_enrollment: bool) -> Path:
    """Verify legacy acknowledgements privately, including before a bound migration."""
    require(type(allow_enrollment) is bool, 'Invalid recovery enrollment policy.')
    directory = root / installed['state_directory'].lstrip('/')
    marker = directory / recovery_enrollment.MARKER
    if not marker.exists():
        if not allow_enrollment:
            legacy = directory / recovery_enrollment.LEGACY
            require(legacy.exists(), 'Existing recovery enrollment is required for migration.')
            validate_existing_recovery_marker(legacy)
        factory.recovery(installed, root=str(root), verification_only=not allow_enrollment)
    return marker


def validate_existing_recovery_marker(marker: Path) -> None:
    """Check ownership and type before a migration can alter token slots."""
    directory = marker.parent.lstat()
    record = marker.lstat()
    require(
        stat.S_ISDIR(directory.st_mode)
        and directory.st_uid == 0
        and not directory.st_mode & 0o077
        and stat.S_ISREG(record.st_mode)
        and record.st_uid == 0
        and not record.st_mode & 0o077
        and record.st_nlink == 1,
        'Existing recovery enrollment is unsafe.',
    )


def _verify_migration_recovery(
    installed: dict, device: str, luks: dict, stage: Callable[[str], None]
) -> None:
    # A migration must never create a new recovery key or alter a TPM
    # token before proving the existing recovery ceremony was recorded.
    stage('recovery-preflight')
    marker = ensure_recovery_marker(installed, SYSROOT, allow_enrollment=False)

    require(
        recovery_enrollment.verified(marker.parent, device, luks),
        'Existing offline recovery verification is required.',
    )

    disk, active = factory.verified_root('/sysroot')
    stage('migration')
    tpm_migration.migrate(installed, device, disk, active)


def _open_state(device: str, token_id: str) -> None:
    command(
        [
            'cryptsetup',
            'open',
            '--type=luks2',
            '--token-only',
            '--token-type=systemd-tpm2',
            '--token-id=' + token_id,
            device,
            'var',
        ]
    )
    command(
        [
            'mount',
            '-t',
            'ext4',
            '-o',
            'nodev,nosuid,noexec',
            '/dev/mapper/var',
            str(SYSROOT / 'var'),
        ]
    )


def _check_late_unseal(
    installed: dict, luks: dict, identifiers: list[str], device: str, stage: Callable[[str], None]
) -> None:
    legacy = []
    if 'tpm_transition' in installed:
        state = tpm_migration.classify(installed, luks)
        identifiers, legacy = state['strong'], state['legacy']
    stage('late-unseal-check')
    require(
        all(not token_test(device, item) for item in identifiers),
        'An enrolled TPM token still unlocks after the PCR 15 barrier.',
    )
    # Prepare and enrollment retain these PCR 7-only tokens for rollback.
    # Confirm they remain usable rather than merely recording their metadata.
    active_legacy = [item for item in legacy if item in tpm_tokens(luks)]
    require(
        all(token_test(device, item) for item in active_legacy),
        'A retained legacy TPM token no longer unlocks after the barrier.',
    )
    stage('record-observation')
    if legacy:
        record(installed, identifiers, legacy=legacy)
    else:
        record(installed, identifiers)


def unlock(
    installed: dict,
    device: str,
    *,
    allow_recovery_enrollment: bool = True,
    reporter: Callable[[str], None] | None = None,
) -> None:
    """Mount only the verified disk's state, before switching to the signed root."""
    require(reporter is None or callable(reporter), 'Invalid unlock progress reporter.')

    def stage(name: str) -> None:
        if reporter is not None:
            reporter(name)

    stage('policy')
    validate(installed['tpm_policy'])
    in_initrd()
    require(
        not OBSERVATION.exists() and not OBSERVATION.is_symlink(),
        'Measured state unlock cannot be repeated in the same boot.',
    )
    stage('state-metadata')
    luks = json.loads(command(['cryptsetup', 'luksDump', '--dump-json-metadata', device]))
    if 'tpm_transition' in installed:
        transition = tpm_migration.validate(installed['tpm_transition'])
        require(
            command(['cryptsetup', 'luksUUID', device]).strip() == transition['luks_uuid'],
            'TPM migration belongs to another encrypted state volume.',
        )
    try:
        factory.state_tokens(installed, luks)
    except ReleaseError:
        if not allow_recovery_enrollment or 'tpm_transition' in installed:
            raise

        recovery_enrollment.repair_partial(installed, device, luks)
        luks = recovery_enrollment.header(device)
        factory.state_tokens(installed, luks)
    stage('token-preflight')
    identifiers = tpm_tokens(luks)
    require(
        identifiers and all(token_test(device, item) for item in identifiers),
        'An enrolled TPM token cannot unlock at the approved early phase.',
    )
    # Never adopt an existing initrd mapping or a state mount from another disk.
    require(not Path('/dev/mapper/var').exists(), 'An unexpected state mapping already exists.')
    stage('state-open')
    _open_state(device, identifiers[0])
    if 'tpm_transition' in installed:
        _verify_migration_recovery(installed, device, luks, stage)
    stage('state-initialize')
    factory.initialize(installed, root=str(SYSROOT))
    marker = ensure_recovery_marker(
        installed,
        SYSROOT,
        allow_enrollment=allow_recovery_enrollment and 'tpm_transition' not in installed,
    )
    # Recovery enrollment may have changed the header. Validate every remaining
    # method before closing the window; no spare weak token may survive.
    stage('recovery-verify')
    luks = json.loads(command(['cryptsetup', 'luksDump', '--dump-json-metadata', device]))
    tokens = factory.state_tokens(installed, luks)

    require(
        'systemd-recovery' in tokens and recovery_enrollment.verified(marker.parent, device, luks),
        'Measured state requires completed offline recovery enrollment.',
    )
    identifiers = tpm_tokens(luks)
    require(
        all(token_test(device, item) for item in identifiers) and pcr15() == ZERO,
        'The early TPM unlock window changed during enrollment.',
    )
    stage('pcr15-barrier')
    command(['sync', '-f', str(SYSROOT / 'var')])
    command(['/usr/lib/systemd/systemd-pcrextend', '--bank=sha256', '--pcr=15', BARRIER])
    require(pcr15() == CLOSED, 'The TPM unlock barrier did not reach its expected PCR value.')
    _check_late_unseal(installed, luks, identifiers, device, stage)
