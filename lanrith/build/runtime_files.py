"""Install the selected Python package tree in an image or initrd."""

import shutil
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]

BASE_COMMAND_MODULES = ('runtime/dhcp/kea_listeners.py',)

BASE_MODULES = (
    *BASE_COMMAND_MODULES,
    'contracts/release/fallback.py',
    'contracts/release/image_contract.py',
    'contracts/release/partitions.py',
    'contracts/release/release.py',
    'contracts/snmp/credentials.py',
    'runtime/credentials/activation.py',
    'runtime/credentials/systemd_credential.py',
    'runtime/factory/disk_layout.py',
    'runtime/factory/grow_var.py',
    'runtime/hardware/hardware.py',
    'runtime/hardware/hardware_diagnostics.py',
    'runtime/host_access/ensure_ssh_host_key.py',
    'runtime/host_access/serial_idle_watchdog.py',
    'runtime/host_access/verify_serial_passphrase.py',
    'runtime/host_access/verify_ssh_listeners.py',
    'runtime/journal/verify_flush.py',
    'runtime/network/service_namespace.py',
    'runtime/network/systemd_service.py',
    'runtime/policy/status.py',
    'runtime/routing/headscale_frr.py',
    'runtime/snmp/command.py',
    'runtime/snmp/service.py',
)

STEADY_MODULES = (
    *BASE_MODULES,
    'contracts/boot/pcr.py',
    'contracts/credentials/credential_values.py',
    'contracts/credentials/extension_credential_values.py',
    'contracts/directory/directory_settings.py',
    'contracts/fancontrol/settings.py',
    'contracts/firewall/nflog.py',
    'contracts/firewall/paths.py',
    'contracts/metrics/ports.py',
    'runtime/boot/boot_health.py',
    'runtime/boot/early_failure.py',
    'runtime/boot/early_unlock.py',
    'runtime/boot/health_observation.py',
    'runtime/boot/measured_boot.py',
    'runtime/boot/tpm_migration.py',
    'runtime/credentials/credential_operation.py',
    'runtime/credentials/credential_store.py',
    'runtime/dhcp/kea_observer.py',
    'runtime/dhcp/kea_runtime.py',
    'runtime/directory/directory_runtime.py',
    'runtime/dns/dns_metadata.py',
    'runtime/dns/dns_migration.py',
    'runtime/dns/dns_observations_runtime.py',
    'runtime/dns/dns_runtime.py',
    'runtime/extensions/extension_credential_operation.py',
    'runtime/factory/factory.py',
    'runtime/factory/factory_console.py',
    'runtime/fancontrol/fancontrol_runtime.py',
    'runtime/firewall/firewall_activation.py',
    'runtime/firewall/firewall_metadata.py',
    'runtime/firewall/firewall_observations_runtime.py',
    'runtime/ids/ids_observer.py',
    'runtime/logs/logs_runtime.py',
    'runtime/metrics/metrics_runtime.py',
    'runtime/metrics/router_metrics_runtime.py',
    'runtime/network/service_runtime.py',
    'runtime/ntp/ntp_health_runtime.py',
    'runtime/observations/observation_spool.py',
    'runtime/policy/policy_runtime.py',
    'runtime/radius/radius_runtime.py',
    'runtime/recovery/enrollment_records.py',
    'runtime/recovery/recovery_enrollment.py',
    'runtime/routing/routing_runtime.py',
    'runtime/translation/translation_runtime.py',
    'runtime/update/image_operation.py',
    'runtime/update/operations.py',
    'runtime/update/repair.py',
    'runtime/update/security_profile.py',
    'runtime/update/slot_state.py',
    'runtime/update/staging.py',
    'runtime/update/state_contract.py',
    'runtime/update/steady_recovery.py',
    'runtime/update/update.py',
)

FACTORY_MODULES = (
    'runtime/update/security_profile.py',
    'contracts/boot/pcr.py',
    'contracts/credentials/credential_values.py',
    'contracts/credentials/extension_credential_values.py',
    'contracts/directory/directory_settings.py',
    'contracts/release/fallback.py',
    'contracts/release/image_contract.py',
    'contracts/release/partitions.py',
    'contracts/release/release.py',
    'contracts/snmp/credentials.py',
    'runtime/boot/boot_health.py',
    'runtime/boot/early_failure.py',
    'runtime/boot/early_unlock.py',
    'runtime/boot/health_observation.py',
    'runtime/boot/measured_boot.py',
    'runtime/boot/tpm_migration.py',
    'runtime/credentials/activation.py',
    'runtime/credentials/credential_operation.py',
    'runtime/credentials/credential_store.py',
    'runtime/credentials/systemd_credential.py',
    'runtime/extensions/extension_credential_operation.py',
    'runtime/factory/factory.py',
    'runtime/factory/factory_console.py',
    'runtime/hardware/hardware.py',
    'runtime/hardware/hardware_diagnostics.py',
    'runtime/network/systemd_service.py',
    'runtime/policy/policy_runtime.py',
    'runtime/recovery/enrollment_records.py',
    'runtime/recovery/recovery_enrollment.py',
    'runtime/snmp/service.py',
    'runtime/translation/translation_runtime.py',
    'runtime/update/image_operation.py',
    'runtime/update/operations.py',
    'runtime/update/repair.py',
    'runtime/update/slot_state.py',
    'runtime/update/staging.py',
    'runtime/update/state_contract.py',
    'runtime/update/steady_recovery.py',
    'runtime/update/update.py',
)

COMMAND_MODULES = (
    *BASE_COMMAND_MODULES,
    'runtime/translation/translation_runtime.py',
    'runtime/dns/dns_migration.py',
    'runtime/dns/dns_runtime.py',
    'runtime/firewall/firewall_activation.py',
    'runtime/ids/ids_observer.py',
    'runtime/dhcp/kea_observer.py',
    'runtime/dhcp/kea_runtime.py',
    'runtime/metrics/metrics_runtime.py',
    'runtime/routing/routing_runtime.py',
    'runtime/network/service_runtime.py',
)


def module_files(modules: tuple[str, ...], commands: tuple[str, ...] = ()) -> set[str]:
    """Return the image paths for a variant's modules, packages and launchers."""
    packages = {str(parent / '__init__.py') for name in modules for parent in Path(name).parents}
    return set(modules) | packages | {Path(name).name for name in commands}


def steady_files() -> set[str]:
    """Return the approved inventory for the configured router image."""
    return module_files(STEADY_MODULES, COMMAND_MODULES)


def install_modules(library: Path, modules: tuple[str, ...]) -> None:
    """Install selected modules and their package initializers."""
    for relative in sorted(module_files(modules)):
        target = library / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PACKAGE / relative, target)


def install_commands(library: Path, modules: tuple[str, ...] = COMMAND_MODULES) -> None:
    """Retain paths invoked directly by units and isolated Python launchers."""
    for relative in modules:
        module = 'lanrith.' + relative.removesuffix('.py').replace('/', '.')
        command = library / Path(relative).name
        command.write_text(
            '#!/usr/bin/python3 -I\n'
            'from pathlib import Path\n'
            'import runpy\n'
            'import sys\n'
            'sys.path.insert(0, str(Path(__file__).resolve().parents[1]))\n'
            'if __name__ == "__main__":\n'
            f'    runpy.run_module({module!r}, run_name="__main__")\n'
        )
