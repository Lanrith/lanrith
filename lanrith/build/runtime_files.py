"""Install the selected Python package tree in an image or initrd."""

import json
import shutil
from pathlib import Path

from lanrith.contracts.release import image_contract

PACKAGE = Path(__file__).resolve().parents[1]

BASE_COMMAND_MODULES: tuple[str, ...] = ()

BASE_MODULES = (
    *BASE_COMMAND_MODULES,
    'contracts/release/fallback.py',
    'contracts/release/image_contract.py',
    'contracts/release/partitions.py',
    'contracts/release/release.py',
    'runtime/hardware/hardware.py',
    'runtime/hardware/hardware_diagnostics.py',
    'runtime/host_access/ensure_ssh_host_key.py',
    'runtime/host_access/serial_idle_watchdog.py',
    'runtime/host_access/verify_serial_passphrase.py',
    'runtime/policy/status.py',
)

STEADY_MODULES = (
    *BASE_MODULES,
    'contracts/release/archive.py',
    'runtime/factory/payload.py',
    'runtime/update/upgrade.py',
    'contracts/directory/directory_settings.py',
    'contracts/firewall/nflog.py',
    'contracts/metrics/ports.py',
    'contracts/network/wan.py',
    'runtime/dhcp/kea_observer.py',
    'runtime/directory/directory_runtime.py',
    'runtime/directory/placement.py',
    'runtime/policy/facts.py',
    'runtime/policy/leases.py',
    'runtime/policy/paths.py',
    'runtime/policy/provider.py',
    'runtime/radius/admission.py',
    'runtime/radius/decision.py',
    'runtime/radius/journal.py',
    'runtime/radius/links.py',
    'runtime/radius/outage.py',
    'runtime/observations/dns_metadata.py',
    'runtime/observations/dns_observations_runtime.py',
    'runtime/observations/firewall_metadata.py',
    'runtime/observations/firewall_observations_runtime.py',
    'runtime/observations/ids_observer.py',
    'runtime/logs/logs_runtime.py',
    'runtime/metrics/metrics_runtime.py',
    'runtime/metrics/router_metrics_runtime.py',
    'runtime/metrics/readers.py',
    'runtime/network/service_runtime.py',
    'runtime/network/wan_runtime.py',
    'runtime/observations/observation_spool.py',
    'runtime/policy/policy_runtime.py',
    'runtime/metrics/query.py',
    'runtime/observations/log_health.py',
    'runtime/observations/directory_health.py',
    'runtime/observations/ids_health.py',
    'runtime/records.py',
    'runtime/translation/translation_runtime.py',
    'runtime/update/image_operation.py',
    'runtime/update/operations.py',
    'runtime/update/slot_evidence.py',
    'runtime/update/slot_state.py',
    'runtime/update/staging.py',
    'runtime/update/state_contract.py',
    'runtime/update/steady_recovery.py',
    'runtime/update/update.py',
)

TRIAL_MODULES = (
    'contracts/release/release.py',
    'contracts/release/fallback.py',
    'contracts/release/partitions.py',
    'contracts/release/image_contract.py',
    'runtime/boot/device.py',
    'runtime/boot/trial.py',
    'runtime/update/slot_evidence.py',
    'runtime/update/update.py',
)

FACTORY_MODULES = (
    'contracts/boot/pcr.py',
    'contracts/release/release.py',
    'contracts/release/fallback.py',
    'contracts/release/partitions.py',
    'contracts/release/image_contract.py',
    'runtime/boot/device.py',
    'runtime/boot/measured_boot.py',
    'runtime/factory/boot_default.py',
    'runtime/factory/deadline.py',
    'runtime/factory/factory_console.py',
    'runtime/factory/installer.py',
    'runtime/factory/payload.py',
    'runtime/factory/wizard.py',
    'runtime/recovery/recovery_key.py',
    'runtime/update/update.py',
)

RECOVERY_MODULES = (
    'contracts/release/fallback.py',
    'contracts/release/image_contract.py',
    'contracts/release/partitions.py',
    'contracts/release/release.py',
    'runtime/boot/device.py',
    'runtime/update/repair.py',
    'runtime/update/update.py',
)

COMMAND_MODULES = (
    *BASE_COMMAND_MODULES,
    'runtime/translation/translation_runtime.py',
    'runtime/observations/ids_observer.py',
    'runtime/dhcp/kea_observer.py',
    'runtime/metrics/metrics_runtime.py',
    'runtime/network/service_runtime.py',
    'runtime/network/wan_runtime.py',
)


def module_files(modules: tuple[str, ...], commands: tuple[str, ...] = ()) -> set[str]:
    """Return the image paths for a variant's modules, packages and launchers."""
    packages = {str(parent / '__init__.py') for name in modules for parent in Path(name).parents}
    return set(modules) | packages | {Path(name).name for name in commands}


# These entry points have no unconditional runtime importers. Select them from
# the final compiler/extension output, after all observation units are installed.
OPTIONAL_MODULES = {
    'usr/share/lanrith/wan.json': (
        'contracts/network/wan.py',
        'runtime/network/wan_runtime.py',
        'runtime/metrics/query.py',
    ),
    'usr/lib/systemd/system/lanrith-services.service': ('runtime/network/service_runtime.py',),
    'usr/lib/lanrith/ensure-ssh-host-key': ('runtime/host_access/ensure_ssh_host_key.py',),
    'usr/lib/lanrith/verify-serial-passphrase': (
        'runtime/host_access/verify_serial_passphrase.py',
    ),
    'usr/lib/lanrith/serial-idle-watchdog': ('runtime/host_access/serial_idle_watchdog.py',),
    'usr/share/lanrith/policy-evidence-v1.json': (
        'runtime/policy/facts.py',
        'runtime/policy/leases.py',
        'runtime/policy/paths.py',
        'runtime/policy/provider.py',
        'contracts/network/wan.py',
        'runtime/network/wan_runtime.py',
        'runtime/metrics/query.py',
        'runtime/dhcp/kea_observer.py',
    ),
    'etc/router-policy-agent/runtime/runtime.json': (
        'runtime/policy/policy_runtime.py',
        'runtime/policy/status.py',
        'contracts/directory/directory_settings.py',
    ),
    'usr/share/lanrith/nat46.json': ('runtime/translation/translation_runtime.py',),
    'usr/share/lanrith/nat64.json': ('runtime/translation/translation_runtime.py',),
    'usr/share/lanrith/nat64-internal.json': ('runtime/translation/translation_runtime.py',),
    'usr/share/lanrith/router-metrics.json': (
        'runtime/metrics/router_metrics_runtime.py',
        'runtime/metrics/query.py',
        'runtime/metrics/readers.py',
    ),
    'etc/systemd/system/freeradius.service.d/65-lanrith-scopes.conf': (
        'runtime/radius/admission.py',
        'runtime/radius/decision.py',
        'runtime/radius/journal.py',
        'runtime/radius/links.py',
        'runtime/radius/outage.py',
    ),
    'usr/share/lanrith/radius-placement.json': (
        'runtime/directory/placement.py',
        'runtime/metrics/query.py',
    ),
    'usr/share/lanrith/directory-health.json': (
        'runtime/directory/directory_runtime.py',
        'runtime/metrics/query.py',
        'runtime/observations/directory_health.py',
    ),
    'usr/lib/lanrith/logs-runtime': (
        'runtime/logs/logs_runtime.py',
        'runtime/observations/log_health.py',
    ),
    'usr/lib/systemd/system/lanrith-ids-observer.socket': (
        'runtime/observations/ids_observer.py',
        'runtime/observations/ids_health.py',
    ),
    'usr/share/lanrith/dns-observations.json': (
        'runtime/observations/dns_metadata.py',
        'runtime/observations/dns_observations_runtime.py',
        'runtime/observations/observation_spool.py',
    ),
    'usr/share/lanrith/firewall-observations.json': (
        'contracts/firewall/nflog.py',
        'runtime/observations/firewall_metadata.py',
        'runtime/observations/firewall_observations_runtime.py',
        'runtime/observations/observation_spool.py',
    ),
    'etc/systemd/system/kea-dhcp4-server.service.d/60-lanrith-control.conf': (
        'runtime/dhcp/kea_observer.py',
    ),
    'usr/share/lanrith/metrics.json': (
        'runtime/metrics/metrics_runtime.py',
        'contracts/metrics/ports.py',
    ),
}


# Known files inherited from supported older base images.
RETIRED_MODULES = {
    'runtime/network/service_namespace.py',
    'runtime/observations/ntp_health.py',
    'runtime/ntp/ntp_health_runtime.py',
    'runtime/dns/dns_migration.py',
    'dns_migration.py',
    'runtime/fancontrol/fancontrol_runtime.py',
    'contracts/fancontrol/settings.py',
    *((set(FACTORY_MODULES) | set(RECOVERY_MODULES)) - set(STEADY_MODULES)),
    'runtime/dns/dns_runtime.py',
    'dns_runtime.py',
    'runtime/recovery/enrollment_records.py',
    'contracts/firewall/paths.py',
    'runtime/boot/boot_health.py',
    'runtime/boot/health_observation.py',
    'runtime/boot/early_failure.py',
    'runtime/boot/early_unlock.py',
    'runtime/boot/measured_boot.py',
    'runtime/boot/tpm_migration.py',
    'runtime/boot/tpm_enrollment.py',
    'runtime/factory/legacy_slots.py',
    'runtime/recovery/fallback_state.py',
    'runtime/recovery/recovery_select.py',
    'runtime/factory/grow_var.py',
    'runtime/factory/disk_layout.py',
    'runtime/factory/factory.py',
    'runtime/factory/factory_console.py',
    'runtime/recovery/recovery_enrollment.py',
    'contracts/boot/pcr.py',
    'contracts/credentials/credential_values.py',
    'contracts/credentials/extension_credential_values.py',
    'contracts/snmp/credentials.py',
    'runtime/routing/headscale_frr.py',
    'runtime/routing/routing_runtime.py',
    'routing_runtime.py',
    'runtime/radius/radius_runtime.py',
    'radius_runtime.py',
    'runtime/host_access/verify_ssh_listeners.py',
    'runtime/dhcp/kea_listeners.py',
    'kea_listeners.py',
    'runtime/dhcp/kea_runtime.py',
    'kea_runtime.py',
    'runtime/journal/verify_flush.py',
    'runtime/firewall/firewall_activation.py',
    'runtime/firewall/firewall_metadata.py',
    'runtime/firewall/firewall_observations_runtime.py',
    'runtime/dns/dns_metadata.py',
    'runtime/dns/dns_observations_runtime.py',
    'runtime/ids/ids_observer.py',
    'runtime/update/security_profile.py',
    'runtime/credentials/systemd_credential.py',
    'runtime/credentials/activation.py',
    'runtime/credentials/credential_operation.py',
    'runtime/credentials/credential_store.py',
    'runtime/extensions/extension_credential_operation.py',
    'runtime/network/systemd_service.py',
    'runtime/snmp/command.py',
    'runtime/snmp/service.py',
}


def steady_modules(root: Path) -> tuple[str, ...]:
    """Select device programs from the immutable service files in this image."""
    optional = {name for group in OPTIONAL_MODULES.values() for name in group}
    needed = {
        name
        for marker, modules in OPTIONAL_MODULES.items()
        if (root / marker).is_file()
        for name in modules
    }
    installed = root / 'usr/share/lanrith/installed.json'
    policy = json.loads(installed.read_bytes()) if installed.is_file() else {}
    if 'recovery_state' not in policy and not image_contract.local_recovery(
        policy.get('image_contract', {})
    ):
        optional.add('runtime/update/steady_recovery.py')

    hardware = root / 'usr/share/lanrith/hardware.json'
    acceleration = hardware.is_file() and json.loads(hardware.read_bytes()).get('acceleration')
    if acceleration:
        needed.add('runtime/network/service_runtime.py')
    elif not (root / 'usr/share/lanrith/ownership.json').is_file():
        optional.update(
            ('runtime/hardware/hardware.py', 'runtime/hardware/hardware_diagnostics.py')
        )
    administration = root / 'usr/share/lanrith/administration.json'
    if (
        not hardware.is_file()
        or not json.loads(hardware.read_bytes()).get('diagnostics')
        or (
            administration.is_file()
            and json.loads(administration.read_bytes())['root_access'] == 'disabled'
        )
    ):
        optional.add('runtime/hardware/hardware_diagnostics.py')

    metrics = root / 'usr/share/lanrith/router-metrics.json'
    if metrics.is_file():
        needed.update(
            'runtime/observations/' + name + '_health.py' for name in metric_readers(root)
        )
    return tuple(name for name in STEADY_MODULES if name not in optional or name in needed)


def metric_readers(root: Path) -> list[str]:
    """Return observation readers consumed by the signed router metrics profile."""
    policy = json.loads((root / 'usr/share/lanrith/router-metrics.json').read_bytes())
    return [
        name
        for name, enabled in (
            ('directory', policy['directory']),
            ('ids', 'lanrith-ids.service' in policy['units']),
            ('log', policy['logs']),
        )
        if enabled
    ]


def steady_files(root: Path) -> set[str]:
    """Return package and launcher paths for the configured router."""
    selected = steady_modules(root)
    return module_files(selected, tuple(name for name in COMMAND_MODULES if name in selected))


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
