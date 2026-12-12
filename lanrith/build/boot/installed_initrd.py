"""Generate the native activation graph for a provisioned A/B installation."""

import uuid
from pathlib import Path

from lanrith.build.runtime_files import TRIAL_MODULES, install_modules
from lanrith.contracts.release import image_contract

LOADER_GUID = '4a67b082-0a4c-41cf-b6c7-440b29bb8c4f'


def state_partuuid(machine_id: str) -> str:
    """Assign the state partition a stable, machine-specific GPT identity."""
    return str(uuid.uuid5(uuid.UUID(machine_id), 'lanrith/encrypted-state'))


def install(root: Path, installed: dict) -> None:
    """Bind switch-root to the existing volume and the TPM's early unlock window."""
    units = root / 'etc/systemd/system'
    units.mkdir(parents=True, exist_ok=True)
    (units / 'systemd-repart.service').symlink_to('/dev/null')

    partition = state_partuuid(installed['machine_id'])
    measured = installed['boot'].get('tpm', 'required') == 'required'
    options = ['luks', 'x-initrd.attach', 'password-cache=no', 'x-systemd.device-timeout=30s']
    if measured:
        options.extend(['tpm2-device=/dev/tpmrm0', 'headless=yes'])
    storage = installed['storage']
    target = storage.get('target')
    sectors = storage['state_mib'] * 2048  # Linux exposes block sizes in 512-byte sectors.
    matches = [
        'SUBSYSTEM=="block"',
        f'ENV{{ID_PART_ENTRY_UUID}}=="{partition}"',
        f'ATTR{{size}}=="{sectors}"',
    ]
    if target:
        matches.append(f'SYMLINK=="disk/by-id/{Path(target).name}-part*"')
    rules = root / 'etc/udev/rules.d/99-lanrith-state.rules'
    rules.parent.mkdir(parents=True, exist_ok=True)
    rules.write_text(
        ', '.join([*matches, 'SYMLINK+="disk/lanrith-state"', 'TAG+="systemd"']) + '\n'
    )
    (root / 'etc/crypttab').write_text(f'var /dev/disk/lanrith-state - {",".join(options)}\n')

    mount = 'sysroot-var.mount'
    unlock = 'systemd-cryptsetup@var.service'
    dropin = units / (unlock + '.d/50-lanrith.conf')
    dropin.parent.mkdir()
    failure = 'OnFailure=emergency.target\nOnFailureJobMode=isolate\n'
    requirements = '[Unit]\n' + failure + 'AssertPathExists=!/dev/mapper/var\n'
    if installed['boot'].get('secure_boot', True):
        requirements += 'AssertSecurity=uefi-secureboot\n'
    if measured:
        requirements += (
            # The phase service stops to measure leave-initrd during switch-root.
            # Cryptsetup enforces the signed enter-initrd value when opening the token.
            'Wants=systemd-pcrphase-initrd.service\nAfter=systemd-pcrphase-initrd.service\n'
            'AssertSecurity=measured-uki\nAssertSecurity=tpm2\n'
        )
    dropin.write_text(requirements)
    (units / mount).write_text(
        '[Unit]\nDefaultDependencies=no\n' + failure + 'Requires=sysroot.mount ' + unlock + '\n'
        'After=sysroot.mount ' + unlock + '\nBefore=initrd-fs.target\n'
        '[Mount]\nWhat=/dev/mapper/var\nWhere=/sysroot/var\nType=ext4\nOptions=nodev,nosuid,noexec\n'
    )

    gate = mount
    if measured:
        gate = 'lanrith-close-unlock.service'
        (units / gate).write_text(
            '[Unit]\nDefaultDependencies=no\nIgnoreOnIsolate=yes\n'
            + failure
            + 'AssertSecurity=measured-uki\nAssertSecurity=tpm2\n'
            f'Requires={mount}\nAfter={mount}\nBefore=initrd-fs.target initrd-cleanup.service\n'
            '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
            'ExecStart=/usr/lib/systemd/systemd-pcrextend --tpm2-device=/dev/tpmrm0 '
            '--bank=sha256 --pcr=15 lanrith-state-unlock-closed-v1\n'
        )

    for name in ('initrd-fs.target', 'initrd-switch-root.service'):
        boundary = units / (name + '.d/60-lanrith-state.conf')
        boundary.parent.mkdir()
        boundary.write_text(f'[Unit]\n{failure}Requires={gate}\nAfter={gate}\n')

    _fallback(root, units, installed)


def _fallback(root: Path, units: Path, installed: dict) -> None:
    emergency = units / 'emergency.service.d/60-lanrith-recovery.conf'
    emergency.parent.mkdir()
    emergency.write_text(
        '[Unit]\nWants=lanrith-trial-fallback.service\nAfter=lanrith-trial-fallback.service\n'
        '[Service]\nType=exec\nExecStart=\nExecStart=/usr/bin/sleep infinity\n'
        'StandardInput=null\n'
    )
    binding = installed.get('image_contract', {}).get('recovery')
    if image_contract.local_recovery(installed.get('image_contract', {})):
        _install_trial_verifier(root, units, installed)
        return
    if not binding:
        (units / 'lanrith-trial-fallback.service').symlink_to('/dev/null')
        return

    metadata = root / 'usr/share/lanrith/loader'
    metadata.mkdir(parents=True)
    predecessor = binding['binding']['release']
    mount = 'run-lanrithesp.mount'
    (units / mount).write_text(
        '[Unit]\nDefaultDependencies=no\nJobTimeoutSec=30s\n'
        '[Mount]\nWhat=/dev/disk/by-partuuid/'
        + binding['binding']['esp_uuid']
        + '\nWhere=/run/lanrithesp\nType=vfat\nOptions=ro,nodev,nosuid,noexec,umask=0077\n'
    )
    (metadata / 'predecessor.sha256').write_text(
        predecessor['uki_sha256'] + '  /run/lanrithesp/EFI/Linux/' + predecessor['uki_name'] + '\n'
    )
    expected = {
        'LoaderEntrySelected': installed['uki_name'],
        'LoaderEntryDefault': binding['binding']['release']['uki_name'],
        # systemd-boot writes the GPT GUID as uppercase UTF-16 in its EFI variable.
        'LoaderDevicePartUUID': binding['binding']['esp_uuid'].upper(),
    }
    checks = []
    variables = '/sys/firmware/efi/efivars/'
    for variable, value in expected.items():
        (metadata / variable).write_bytes((value + '\0').encode('utf-16-le'))
        checks.append(
            f'ExecStart=/usr/bin/cmp -s -i 4:0 {variables}{variable}-{LOADER_GUID} '
            f'/usr/share/lanrith/loader/{variable}\n'
        )
    verify = 'lanrith-bound-predecessor.service'
    (units / verify).write_text(
        '[Unit]\nDefaultDependencies=no\nIgnoreOnIsolate=yes\nAssertSecurity=uefi-secureboot\n'
        f'Requires={mount}\nAfter={mount}\n'
        f'AssertPathExists={variables}LoaderBootCountPath-{LOADER_GUID}\n'
        f'AssertPathExists=!{variables}LoaderEntryOneShot-{LOADER_GUID}\n'
        '[Service]\nType=oneshot\n'
        f'TimeoutStartSec={installed["boot"].get("fallback_timeout_seconds", 900)}s\n'
        + ''.join(checks)
        + 'ExecStart=/usr/bin/sha256sum --check --status '
        '/usr/share/lanrith/loader/predecessor.sha256\n'
    )
    _reboot_on_success(units, verify)


def _install_trial_verifier(root: Path, units: Path, installed: dict) -> None:
    install_modules(root / 'usr/lib/lanrith/lanrith', TRIAL_MODULES)
    entry = root / 'usr/bin/lanrith-verify-default'
    entry.parent.mkdir(parents=True, exist_ok=True)
    entry.write_text(
        '#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0, "/usr/lib/lanrith")\n'
        'from lanrith.runtime.boot.trial import main\nsys.exit(main())\n'
    )
    entry.chmod(0o755)
    verify = 'lanrith-bound-predecessor.service'
    (units / verify).write_text(
        '[Unit]\nDefaultDependencies=no\nIgnoreOnIsolate=yes\nAssertSecurity=uefi-secureboot\n'
        '[Service]\nType=oneshot\nUMask=0077\nPrivateMounts=yes\nEnvironment=TMPDIR=/run\n'
        f'TimeoutStartSec={installed["boot"].get("fallback_timeout_seconds", 900)}s\n'
        'ExecStart=/usr/bin/lanrith-verify-default\n'
    )
    _reboot_on_success(units, verify)


def _reboot_on_success(units: Path, verify: str) -> None:
    (units / 'lanrith-trial-fallback.service').write_text(
        '[Unit]\nDefaultDependencies=no\nIgnoreOnIsolate=yes\n'
        f'Requires={verify}\nAfter={verify}\n'
        '[Service]\nType=oneshot\nExecStart=/usr/bin/systemctl --force reboot\n'
    )
