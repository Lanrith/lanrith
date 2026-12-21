"""Assemble dedicated recovery media with no factory installation entry point.

Ordinary factory and update exports remain prohibited. The recovery export has
its own signed release purpose and explicit target and operation bindings.
"""

import json
import os
import shutil
import stat
from pathlib import Path
from typing import NamedTuple

from lanrith.build.recovery import media_policy
from lanrith.build.runtime_files import PACKAGE, RECOVERY_MODULES, install_modules
from lanrith.contracts.release import release
from lanrith.runtime.recovery import recovery_console

PRIVATE_CREDENTIAL_MODE = 0o600
MAX_CREDENTIAL_BYTES = 512
MAX_POLICY_BYTES = 4096


WRAPPER = """#!/usr/bin/python3 -I
import sys
sys.path.insert(0,"/usr/lib/lanrith")
try:
    from lanrith.runtime.recovery.recovery_console import main
    from lanrith.contracts.release.release import ReleaseError
    try:
        main()
    except ReleaseError as error:
        if str(error) == "UEFI Secure Boot is not enabled.":
            print("Recovery unavailable: Secure Boot is disabled.", flush=True)
        else:
            print("Recovery console unavailable. Restart verified recovery media.", flush=True)
except Exception:
    print("Recovery console unavailable. Restart verified recovery media.", flush=True)
print("Recovery session ended. Restart verified recovery media.", flush=True)
raise SystemExit(1)
"""
RESTORE_RECOVERY_BUILD_QUALIFIED = False
BACKUP_MODULES = (
    'runtime/recovery/recovery_backup_preflight.py',
    'runtime/recovery/recovery_backup_auth.py',
    'runtime/recovery/recovery_backup_files.py',
    'runtime/recovery/recovery_backup_verity.py',
    'runtime/recovery/recovery_backup_device.py',
)
RESTORE_MODULES = (
    *BACKUP_MODULES,
    'runtime/recovery/recovery_restore_layout.py',
    'runtime/recovery/recovery_restore_target.py',
    'runtime/recovery/recovery_restore_transaction.py',
    'runtime/recovery/recovery_restore.py',
)


def _fingerprint(value: os.stat_result) -> tuple:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
        value.st_mode,
        value.st_uid,
        value.st_nlink,
    )


def _read_credential(credential: Path) -> bytes:
    release.require(
        isinstance(credential, Path)
        and credential.is_absolute()
        and credential.resolve() == credential
        and not credential.is_symlink(),
        'Recovery credential must be a protected file.',
    )
    descriptor = os.open(credential, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        release.require(
            stat.S_ISREG(before.st_mode)
            and (before.st_uid == os.geteuid() or os.geteuid() == 0)
            and before.st_nlink == 1
            and stat.S_IMODE(before.st_mode) == PRIVATE_CREDENTIAL_MODE
            and 0 < before.st_size <= MAX_CREDENTIAL_BYTES,
            'Recovery credential must be a protected file.',
        )
        stored = stream.read(MAX_CREDENTIAL_BYTES + 1)
        after = os.fstat(stream.fileno())
        current = credential.stat()

        release.require(
            _fingerprint(before) == _fingerprint(after) == _fingerprint(current)
            and len(stored) == before.st_size,
            'Recovery credential changed during read.',
        )
    try:
        encoded = stored.decode('ascii')
    except UnicodeDecodeError:
        msg = 'Invalid recovery credential format.'
        raise release.ReleaseError(msg) from None
    release.require(
        recovery_console.HASH.fullmatch(encoded) is not None, 'Invalid recovery credential format.'
    )
    return stored


class RecoveryFeatures(NamedTuple):
    """Offline inputs, permitted recovery operations and the signed firmware transition."""

    offline_inputs: dict | None = None
    offline_backup: dict | None = None
    operations: list | None = None
    transition: dict | None = None


_RECOVERY_FEATURES_DEFAULTS = RecoveryFeatures()


def _recovery_policy(
    destination: Path, disk_by_id: str, state_uuid: str | None, features: RecoveryFeatures
) -> dict:
    installed = json.loads(
        release.read(destination / 'mkosi.extra/usr/share/lanrith/installed.json', 65536),
        object_pairs_hook=release.unique,
    )
    media_policy.require_build_terminal(installed['boot']['recovery_console'])
    value = {
        'schema': 1,
        'tty': installed['boot']['recovery_console'],
        'image_id': installed['image_id'],
        'disk_by_id': disk_by_id,
    }
    if state_uuid is not None:
        value['state_uuid'] = state_uuid.lower() if isinstance(state_uuid, str) else state_uuid
    if features.offline_inputs is not None:
        value['offline_inputs'] = (
            {
                name: item.lower() if name.endswith('_uuid') and isinstance(item, str) else item
                for name, item in features.offline_inputs.items()
            }
            if isinstance(features.offline_inputs, dict)
            else features.offline_inputs
        )
    if features.offline_backup is not None:
        value['offline_backup'] = (
            {
                name: item.lower()
                if name in ('state_uuid', 'state_partuuid', 'backup_partuuid')
                and isinstance(item, str)
                else item
                for name, item in features.offline_backup.items()
            }
            if isinstance(features.offline_backup, dict)
            else features.offline_backup
        )
    if features.transition is not None:
        release.require(
            'tpm_policy' in installed and 'tpm_transition' not in installed,
            'Firmware maintenance requires a steady signed TPM image.',
        )
        value['firmware_transition'] = features.transition
    if features.operations is not None:
        value['operations'] = features.operations
    value = media_policy.policy(value)
    release.require(
        len(release.canonical(value)) <= MAX_POLICY_BYTES,
        'Signed recovery policy exceeds the initrd read limit.',
    )
    return value


def _select_recovery_initrd(destination: Path, root: Path, *, signed_unlock: bool) -> None:
    provisioner = destination / 'provisioning.extra'
    release.require(
        root.is_dir()
        and not root.is_symlink()
        and provisioner.is_dir()
        and not provisioner.is_symlink(),
        'Independent recovery inputs are unavailable.',
    )
    marker = destination / 'RECOVERY-ASSEMBLY'
    with marker.open('xb') as stream:
        stream.write(b'Dedicated recovery assembly; ordinary exports forbidden.\n')
    marker.chmod(0o600)
    root.rename(destination / 'installed.extra')
    shutil.copytree(provisioner, root, symlinks=True)
    if signed_unlock:
        return
    config = destination / 'mkosi.conf'
    config.write_text(config.read_text().replace('SignExpectedPcr=yes', 'SignExpectedPcr=no'))


def _backup_modules(features: RecoveryFeatures) -> list[str]:
    if features.offline_backup is None:
        return []
    if features.operations is None:
        return list(RESTORE_MODULES)
    if 'restore' in features.operations:
        return [
            name
            for name in RESTORE_MODULES
            if 'backup' in features.operations or not name.endswith('/recovery_backup_device.py')
        ]
    return list(BACKUP_MODULES)


def _install_recovery_modules(
    library: Path, features: RecoveryFeatures, state_uuid: str | None
) -> None:
    shutil.rmtree(library)
    install_modules(
        library,
        (
            *RECOVERY_MODULES,
            'runtime/recovery/recovery_console.py',
            'runtime/recovery/console_auth.py',
        ),
    )
    modules = _backup_modules(features)
    needs_slot = bool({'repair', 'reenroll-tpm'}.intersection(features.operations or ()))
    if features.offline_inputs is not None or modules or needs_slot:
        modules.append('runtime/recovery/recovery_inputs.py')
    if state_uuid is not None or needs_slot:
        modules.append('runtime/recovery/recovery_state.py')
    if features.offline_backup is not None or features.operations:
        modules.append('runtime/recovery/recovery_authority.py')
    if needs_slot:
        modules.extend(
            (
                'runtime/recovery/recovery_slot.py',
                'runtime/boot/measured_boot.py',
                'contracts/boot/pcr.py',
                'runtime/recovery/token_inspection.py',
                'runtime/recovery/recovery_key.py',
            )
        )
    if features.transition is not None:
        modules.append('runtime/recovery/firmware_recovery.py')
    if modules:
        for name in modules:
            source, target = (PACKAGE / name), library / name
            release.require(
                source.is_file() and not target.exists() and not target.is_symlink(),
                'Recovery restore module is unavailable or already installed.',
            )
            install_modules(library, (name,))


def prepare(
    destination: Path,
    *,
    features: RecoveryFeatures = _RECOVERY_FEATURES_DEFAULTS,
    disk_by_id: str,
    credential: Path,
    state_uuid: str | None = None,
) -> dict:
    """Replace factory provisioning with a constrained console in a scratch build."""
    release.require(
        features.offline_backup is None
        or RESTORE_RECOVERY_BUILD_QUALIFIED
        or (isinstance(features.operations, list) and 'backup' in features.operations),
        'Offline restore recovery image is not qualified.',
    )
    release.require(
        isinstance(destination, Path)
        and destination.is_absolute()
        and destination.resolve() == destination
        and destination.is_dir()
        and not destination.is_symlink(),
        'Recovery workspace must be a canonical directory.',
    )
    stored = _read_credential(credential)
    value = _recovery_policy(destination, disk_by_id, state_uuid, features)
    root = destination / 'mkosi.images/initrd/mkosi.extra'
    source = destination / 'provisioning.extra'
    library = source / 'usr/lib/lanrith/lanrith'
    units = source / 'usr/lib/systemd/system'
    release.require(
        all(path.is_dir() and not path.is_symlink() for path in (root, library, units))
        and all(
            (library / name).is_file() and not (library / name).is_symlink()
            for name in (
                '__init__.py',
                'contracts/release/release.py',
                'runtime/update/update.py',
                'runtime/boot/device.py',
            )
        )
        and (destination / 'mkosi.extra/usr/share/lanrith/owner.crt').is_file(),
        'Recovery assembly lacks its independent verified-root prerequisites.',
    )
    _select_recovery_initrd(
        destination,
        root,
        signed_unlock=bool(
            features.operations and {'repair', 'reenroll-tpm'}.intersection(features.operations)
        ),
    )
    library = root / 'usr/lib/lanrith/lanrith'
    units = root / 'usr/lib/systemd/system'
    _install_recovery_modules(library, features, state_uuid)
    metadata = root / 'usr/share/lanrith'
    metadata.mkdir(parents=True, exist_ok=True)
    (metadata / 'recovery-console.json').write_bytes(release.canonical(value))
    secret = metadata / 'recovery-console.hash'
    descriptor = os.open(
        secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
    )
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(stored)
    binary = root / 'usr/bin/lanrith-recovery'
    binary.write_text(WRAPPER)
    binary.chmod(0o755)
    (units / 'lanrith-recovery.service').write_text(
        '[Unit]\nDescription=Authenticated recovery console\nDefaultDependencies=no\n'
        'Requires=initrd-root-fs.target\nAfter=initrd-root-fs.target '
        'systemd-udev-trigger.service systemd-pcrphase-initrd.service\n'
        'Before=initrd-udevadm-cleanup-db.service initrd-cleanup.service '
        'initrd-switch-root.target shutdown.target\n'
        'Conflicts=shutdown.target\nOnFailure=emergency.target\nOnFailureJobMode=isolate\n'
        '[Service]\nType=oneshot\nExecStart=/usr/bin/lanrith-recovery\n'
        'StandardInput=tty-force\nStandardOutput=tty\nStandardError=tty\n'
        f'TTYPath=/dev/{value["tty"]}\n'
        'TTYReset=yes\nTTYVHangup=no\nTimeoutStartSec=infinity\nLimitCORE=0\nNoNewPrivileges=yes\n'
    )
    (units / 'lanrith-factory.service').unlink()
    factory_link = units / 'initrd-switch-root.target.requires/lanrith-factory.service'
    factory_link.unlink()
    (factory_link.parent / 'lanrith-recovery.service').symlink_to('../lanrith-recovery.service')
    for name in ('initrd.target', 'initrd-switch-root.service'):
        boundary = units / (name + '.d/60-lanrith-provisioning.conf')
        boundary.unlink()
        boundary.with_name('60-lanrith-recovery.conf').write_text(
            '[Unit]\nRequires=lanrith-recovery.service\nAfter=lanrith-recovery.service\n'
        )
    emergency = units / 'emergency.service.d/60-lanrith-recovery.conf'
    emergency.write_text(
        '[Unit]\nDescription=Hold after independent recovery media failure\n[Service]\n'
        'Type=exec\nExecStart=\n'
        'ExecStartPre=/usr/bin/echo Recovery environment unavailable. '
        'Restart verified recovery media.\n'
        'ExecStart=/usr/bin/sleep infinity\n'
        'StandardInput=null\nStandardOutput=journal+console\nStandardError=journal+console\n'
    )
    # The recovery initrd has no callable destructive installer entry point.
    (root / 'usr/bin/lanrith-factory').unlink()
    (library / 'runtime/factory/installer.py').unlink(missing_ok=True)
    (library / 'runtime/factory/boot_default.py').unlink(missing_ok=True)
    (library / 'runtime/boot/tpm_enrollment.py').unlink(missing_ok=True)
    (units / 'lanrith-initrd-failure.service').unlink(missing_ok=True)
    return value
