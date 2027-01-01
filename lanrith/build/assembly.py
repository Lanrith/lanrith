"""Generate mkosi assembly inputs without allowing configuration to install tools."""

import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple, TypedDict, Unpack

from lanrith.build import credential_image, extensions
from lanrith.build.boot import boot_policy, installed_initrd
from lanrith.build.executables import build_tool
from lanrith.build.media import distribution
from lanrith.build.recovery import media_policy, recovery_failure_build
from lanrith.build.release.fallback import signed_fallback_binding
from lanrith.build.runtime_files import (
    COMMAND_MODULES,
    FACTORY_MODULES,
    PACKAGE,
    RETIRED_MODULES,
    STEADY_MODULES,
    install_commands,
    install_modules,
    metric_readers,
    module_files,
    steady_files,
    steady_modules,
)
from lanrith.compiler import render as config
from lanrith.compiler import runtime_plan
from lanrith.compiler.credentials import bindings
from lanrith.compiler.firewall import observations as firewall_observations
from lanrith.compiler.hardware import hardware_config as hardware
from lanrith.compiler.journal import journal
from lanrith.compiler.metrics.metrics import image_info, selected_series, validate_router_manifest
from lanrith.compiler.update import transfers
from lanrith.contracts.release import fallback, image_contract, release
from lanrith.contracts.release.partitions import GUIDS, UUID
from lanrith.contracts.release.release import require
from lanrith.runtime.boot import measured_boot

FACTORY_SECTOR_BYTES = 512


class _AssemblyOptions(TypedDict, total=False):
    certificate: Path | None
    private_key: Path | None
    integrations: dict | None
    serial_hash: Path | None
    initrd_base: Path | None
    fallback_release: Path | None
    fallback_disk_by_id: str | None
    fallback_esp_uuid: str | None
    pcr_key: Path | None
    pcr_certificate: Path | None
    recovery_hash: Path | None
    target_facts: dict | None
    retained_allocations: dict | None
    access_backend: str
    credentials: dict | None


def assembly(
    value: dict,
    base: Path,
    destination: Path,
    *,
    version: str,
    sequence: int,
    **options: Unpack[_AssemblyOptions],
) -> dict:
    """Assemble the selected base, configuration and signing inputs into a mkosi workspace."""
    workspace = _Workspace(
        value=value,
        base=base,
        destination=destination,
        version=version,
        sequence=sequence,
        **options,
    )
    return workspace.generate()


@dataclass(kw_only=True)
class _Workspace:
    """Inputs and paths shared by the stages of one mkosi image build."""

    value: dict
    base: Path
    destination: Path
    version: str
    sequence: int
    certificate: Path | None = None
    private_key: Path | None = None
    integrations: dict | None = None
    serial_hash: Path | None = None
    initrd_base: Path | None = None
    fallback_release: Path | None = None
    fallback_disk_by_id: str | None = None
    fallback_esp_uuid: str | None = None
    pcr_key: Path | None = None
    pcr_certificate: Path | None = None
    recovery_hash: Path | None = None
    target_facts: dict | None = None
    retained_allocations: dict | None = None
    access_backend: str = 'tun'
    credentials: dict | None = None

    pcr_public_key: bytes | None = field(init=False, default=None)
    fallback_binding: dict | None = field(init=False, default=None)

    @property
    def overlay(self) -> Path:
        return self.destination / 'mkosi.extra'

    @property
    def metadata(self) -> Path:
        return self.overlay / 'usr/share/lanrith'

    @property
    def units(self) -> Path:
        return self.overlay / 'usr/lib/systemd/system'

    @property
    def wants(self) -> Path:
        return self.overlay / 'etc/systemd/system'

    @property
    def image_id(self) -> str:
        return self.value.get('release', {}).get('image_id', 'lanrith')

    @property
    def image_configuration(self) -> dict:
        # Public previews can describe legacy bindings. Every deployed service
        # and extension uses private image delivery, including anonymous profiles.
        return {**self.value, 'credentials': self.value.get('credentials', {})}

    def generate(self) -> dict:
        self.validate_paths()
        credential_digest = self.validate_configuration()
        self.admit_signing_keys()
        self.bind_fallback()
        machine_id = self.validate_machine()
        _check_login_credentials(self.value, self.serial_hash)

        self.create_overlay()
        integration, receiver = self.install_integrations()
        digest = self.write_digest(integration, credential_digest)
        installed = self.installed_identity(machine_id, integration, digest)
        self.record_boot_authorities(installed, integration)
        self.write_image_identity(installed, machine_id)
        (self.destination / 'factory-interfaces.json').write_bytes(
            release.canonical(
                [
                    {'name': item['name'], 'match': item['match']}
                    for item in self.value['hardware']['interfaces'].values()
                ]
            )
        )

        self.configure_services(installed, integration, receiver)
        _install_runtime_commands(self.overlay, self.value)
        _install_runtime_modules(self.overlay)

        boot = self.install_signing_inputs()
        self.write_image_partitions(installed, machine_id)
        initrd_overlay = self.prepare_initrd(machine_id)
        self.write_failure_identity(initrd_overlay, installed, boot)
        _write_watchdog(self.overlay, initrd_overlay, self.value)
        _install_boot_trust(self.overlay, initrd_overlay, self.certificate, self.pcr_public_key)

        # The removable environment is a separate signing input. mkosi only
        # includes mkosi.extra in the installed image.
        provisioner = self.destination / 'provisioning.extra'
        shutil.copytree(initrd_overlay, provisioner, symlinks=True)
        install_factory_runtime(
            provisioner,
            policy=(self.overlay / 'etc/router-policy-agent/runtime/runtime.json').is_file(),
        )
        for name, contents in storage_definitions(self.value, self.sequence).items():
            definition = provisioner / 'usr/lib/lanrith/provisioning/repart.d' / name
            definition.parent.mkdir(parents=True, exist_ok=True)
            definition.write_text(contents)

        installed_initrd.install(initrd_overlay, installed)
        self.install_recovery_hash()
        kernel = _kernel_arguments(self.value, self.target_facts)
        self.write_mkosi_config(boot, kernel)
        _write_finalizer(self.destination, self.value)

        return {
            'configuration_sha256': digest,
            'platform_version': self.version,
            'deployment_sequence': self.sequence,
            'image_id': self.image_id,
        }

    def validate_paths(self) -> None:
        for path in (
            self.base,
            self.destination,
            self.certificate,
            self.private_key,
            self.initrd_base,
            self.fallback_release,
            self.pcr_key,
            self.pcr_certificate,
            self.recovery_hash,
            self.serial_hash,
        ):
            require(
                path is None
                or (
                    isinstance(path, Path)
                    and path.is_absolute()
                    and re.fullmatch(r'/[A-Za-z0-9_./+-]{1,2047}', str(path))
                ),
                'Build paths must be absolute and contain only letters, digits, slash, dot, '
                'underscore, plus or hyphen.',
            )

        require(
            not self.destination.exists() and not self.destination.is_symlink(),
            'Build workspace already exists.',
        )
        require(
            self.base.is_file()
            and not self.base.is_symlink()
            and self.base.resolve() == self.base.absolute(),
            'Base filesystem must be an admitted canonical archive.',
        )
        require(
            (self.certificate is None) == (self.private_key is None),
            'Both signing inputs are required together.',
        )

    def validate_configuration(self) -> str:
        require(
            release.VERSION.fullmatch(self.version)
            and type(self.sequence) is int
            and 1 <= self.sequence <= release.MAX_DEPLOYMENT_SEQUENCE,
            'Invalid image release identity.',
        )
        require(
            self.access_backend == 'tun',
            'Image assembly requires the supported TUN policy backend.',
        )

        self.value = config.normalize(self.value)
        inline = config.inline_inputs(self.value)
        if self.target_facts is None:
            self.target_facts = inline.get('target_facts')
        if self.retained_allocations is None:
            self.retained_allocations = inline.get('retained_allocations')
        if isinstance(self.retained_allocations, dict) and 'schema' in self.retained_allocations:
            history_sequence = self.retained_allocations.get('deployment_sequence')
            require(
                type(history_sequence) is int and history_sequence < self.sequence,
                'A new image must advance beyond its reservation history.',
            )

        if self.recovery_hash is not None:
            media_policy.require_build_terminal(self.value['hardware']['boot']['recovery_console'])

        self.credentials = (
            credential_image.resolve(self.value, self.integrations or {})
            if self.credentials is None
            else credential_image.validate(self.value, self.integrations or {}, self.credentials)
        )
        credential_digest = credential_image.digest(self.credentials)

        # Fail before creating a workspace if hardware evidence or runtime support
        # is missing. Configuration and facts are independently bound in the digest.
        config.render(
            self.value,
            target_facts=self.target_facts,
            retained_allocations=self.retained_allocations,
            access_backend=self.access_backend,
        )
        return credential_digest

    def admit_signing_keys(self) -> None:
        require(
            (self.pcr_key is None) == (self.pcr_certificate is None),
            'Both PCR signing inputs are required together.',
        )
        if (
            self.certificate is not None
            and self.value['hardware']['boot'].get('tpm', 'required') == 'required'
        ):
            self.pcr_key, self.pcr_certificate = (
                self.pcr_key or self.private_key,
                self.pcr_certificate or self.certificate,
            )
            self.pcr_public_key = boot_policy.public_key(self.pcr_key, self.pcr_certificate)
        else:
            require(self.pcr_key is None, 'PCR signing requires a signed TPM image.')

    def bind_fallback(self) -> None:
        fallback_inputs = (self.fallback_release, self.fallback_disk_by_id, self.fallback_esp_uuid)
        if any(item is not None for item in fallback_inputs):
            require(
                all(item is not None for item in fallback_inputs)
                and self.certificate is not None
                and isinstance(self.fallback_release, Path)
                and self.fallback_release.is_absolute()
                and self.fallback_release.resolve() == self.fallback_release
                and self.fallback_release.is_dir(),
                'Fallback binding requires a signed release, disk and ESP.',
            )

            observation = signed_fallback_binding(
                self.fallback_release, self.certificate, image_id=self.image_id
            )
            self.fallback_binding = {
                'disk_by_id': self.fallback_disk_by_id,
                'esp_uuid': self.fallback_esp_uuid,
                'release': observation['fallback'],
            }
            fallback.validate_fallback_binding(
                self.fallback_binding, image=self.image_id, current_sequence=self.sequence
            )

    def validate_machine(self) -> str:
        machine_id = self.value['hardware'].get('machine_id')
        require(
            machine_id is not None,
            'Set hardware.machine_id once in owner configuration before building.',
        )

        self.initrd_base = self.initrd_base or self.base
        require(
            self.initrd_base.is_file()
            and not self.initrd_base.is_symlink()
            and self.initrd_base.resolve() == self.initrd_base.absolute(),
            'Initrd filesystem must be an admitted canonical archive.',
        )
        return machine_id

    def create_overlay(self) -> None:
        self.destination.mkdir(mode=0o700, parents=True)
        config.write(
            self.image_configuration,
            self.overlay,
            target_facts=self.target_facts,
            retained_allocations=self.retained_allocations,
            access_backend=self.access_backend,
        )

        definitions = self.metadata / 'sysupdate'
        definitions.mkdir(parents=True, exist_ok=True)
        for name, contents in transfers.definitions(self.image_id, self.sequence).items():
            (definitions / name).write_text(contents)

        loader = self.overlay / 'efi/loader/loader.conf'
        loader.parent.mkdir(parents=True, exist_ok=True)
        loader.write_text('timeout 5\neditor no\nauto-firmware no\n')

    def install_integrations(self) -> tuple[dict, str | None]:
        base_files, accounts = set(), {}
        receiver = journal.settings(self.value).get('syslog_receiver_unit')
        receiver_path = 'usr/lib/systemd/system/' + receiver if receiver else None
        base_receiver = False
        if self.integrations or receiver or self.value.get('runtime', {}).get('service_identities'):
            base_files, accounts, base_receiver = _read_base_services(self.base, receiver_path)

        integration = extensions.overlay(
            self.image_configuration,
            self.integrations or {},
            self.overlay,
            base_files=base_files,
            network=extensions.NetworkInputs(
                access_backend=self.access_backend, retained_allocations=self.retained_allocations
            ),
        )
        if receiver_path:
            require(
                base_receiver or (self.overlay / receiver_path).is_file(),
                'Declared local syslog receiver unit is absent from the base and selected '
                'integrations.',
            )

        extensions.account_overlay(
            accounts,
            integration['identities'],
            self.overlay,
            self.value['administration']['username'],
        )
        bindings.verify_accounts(self.value, accounts, self.overlay)
        credential_image.install(
            self.overlay,
            self.value,
            self.credentials,
            integration['credential_catalogs'],
            frr_password=integration['frr_password'],
        )
        return integration, receiver

    def write_digest(self, integration: dict, credential_digest: str) -> str:
        # Bind every admitted integration, including ones without network fields.
        boot_inputs = {}
        if self.pcr_public_key is not None:
            boot_inputs['pcr_public_key_sha256'] = hashlib.sha256(self.pcr_public_key).hexdigest()
        if self.recovery_hash is not None:
            credential = release.file_record(self.recovery_hash)
            boot_inputs['recovery_credential_sha256'] = credential['sha256']
        if self.fallback_binding is not None:
            boot_inputs['fallback_binding'] = self.fallback_binding

        digest = config.effective_digest(
            self.value,
            integration['digests'],
            release.file_record(self.serial_hash)['sha256'] if self.serial_hash else None,
            binding=config.BuildIdentityInputs(
                target_facts=self.target_facts,
                retained_allocations=self.retained_allocations,
                boot_inputs=boot_inputs,
                access_backend=self.access_backend,
                credential_digest=credential_digest,
            ),
        )
        (self.overlay / 'usr/share/lanrith/configuration.sha256').write_text(digest + '\n')
        return digest

    def installed_identity(self, machine_id: str, integration: dict, digest: str) -> dict:
        installed = {
            'schema': 1,
            'layout': 'ab-verity-v3',
            'image_id': self.image_id,
            'machine_id': machine_id,
            'update_image_id': self.image_id,
            'platform_version': self.version,
            'deployment_sequence': self.sequence,
            'uki_name': f'{self.image_id}_{self.sequence}.efi',
            'state_directory': '/var/lib/lanrith',
            'state_partuuid': installed_initrd.state_partuuid(machine_id),
            'certificate': '/usr/share/lanrith/owner.crt',
            'esp': 'auto',
            'operator': self.value['administration']['username'],
            'root_access': self.value['administration']['root_access'],
            'integration_health_units': integration['health_units'],
            'extension_credential_catalogs': integration['credential_catalogs'],
            'configuration_sha256': digest,
            'storage': self.value['hardware']['storage'],
            'payload_limits': transfers.layout_limits(self.value['hardware']['storage']),
            'boot': self.value['hardware']['boot'],
            'watchdog': self.value['hardware']['watchdog'],
            'active_labels': {
                role: f'l_{self.sequence}_{role.replace("-", "_")}'
                for role in release.ROLES['update']
                if role != 'uki'
            },
        }

        release.require(
            isinstance(installed['operator'], str)
            and re.fullmatch(r'[a-z][a-z0-9_-]{0,30}', installed['operator']),
            'Invalid installed operator.',
        )
        installed['factory_consoles'] = media_policy.specifications(
            self.value['hardware']['boot'], self.value['administration']['serial']
        )
        media_policy.allowed(installed)

        installed['credential_delivery'] = 'image'
        credential_manifest = self.overlay / 'usr/share/lanrith/credentials.json'
        installed['credential_catalog_sha256'] = (
            hashlib.sha256(credential_manifest.read_bytes()).hexdigest()
            if credential_manifest.is_file()
            else None
        )
        return installed

    def record_boot_authorities(self, installed: dict, integration: dict) -> None:
        if self.certificate is not None:
            installed['image_contract'] = boot_policy.contract(
                self.value, self.base, self.certificate, self.pcr_public_key, integration['digests']
            )
            installed['image_contract']['recovery'] = (
                {
                    'image_id': self.image_id,
                    'sequence': self.sequence,
                    'binding': self.fallback_binding,
                }
                if self.fallback_binding
                else {'mode': 'local-v1'}
            )

        if self.pcr_public_key is not None:
            installed['tpm_policy'] = boot_policy.install(self.overlay, self.pcr_public_key)

        if self.fallback_binding is not None:
            previous = release.verify(
                self.fallback_release,
                self.certificate,
                policy=release.ReleasePolicy(purpose='update', image_id=self.image_id),
            )
            require(
                'image_contract' in previous,
                'Recovery fallback lacks a state compatibility contract.',
            )
            image_contract.compatible(installed['image_contract'], previous['image_contract'])
            raw = release.read(self.fallback_release / 'release.json', release.MAX_MANIFEST_BYTES)
            require(release.document(raw) == previous, 'Signed policy fallback changed.')
            image_contract.check_policy_predecessor(
                installed['image_contract'], hashlib.sha256(raw).hexdigest()
            )
            installed['recovery_state'] = {
                'image_contract': image_contract.core(installed['image_contract']),
                'fallback_contract': image_contract.core(previous['image_contract']),
                'tpm_policy': installed.get('tpm_policy'),
                'state_directory': installed['state_directory'],
            }

    def write_image_identity(self, installed: dict, machine_id: str) -> None:
        self.metadata.mkdir(parents=True, exist_ok=True)
        (self.metadata / 'installed.json').write_bytes(release.canonical(installed))
        (self.metadata / 'installed.json').chmod(0o644)
        (self.overlay / 'etc/machine-id').write_text(machine_id + '\n')
        (self.destination / 'mkosi.machine-id').write_text(machine_id + '\n')

        tmpfiles = self.overlay / 'usr/lib/tmpfiles.d/80-lanrith-update.conf'
        tmpfiles.parent.mkdir(parents=True, exist_ok=True)
        tmpfiles.write_text(
            'd /run/lanrith 0755 root root -\n'
            'd /run/lanrith-image-locks 0700 root root -\n'
            'd /var/lib/lanrith 0700 root root -\n'
            'd /var/lib/lanrith/update-inbox 0700 root root -\n'
            f'd /var/tmp/lanrith-update 0700 {self.value["administration"]["username"]} '
            f'{self.value["administration"]["username"]} -\n'
        )

    def configure_services(self, installed: dict, integration: dict, receiver: str | None) -> None:
        if self.serial_hash is not None:
            shutil.copyfile(
                self.serial_hash, self.overlay / 'etc/security/admin.serial-passphrase.hash'
            )
            (self.overlay / 'etc/security/admin.serial-passphrase.hash').chmod(0o600)
        self.units.mkdir(parents=True, exist_ok=True)

        _write_integration_units(self.units, integration)
        required, enabled = self.write_health_metadata(integration, installed)
        _install_login_commands(self.overlay, self.value['administration'])
        _write_image_operation_units(self.units, self.value)
        write_health_units(self.units, required)
        boot_requires = self.units / 'boot-complete.target.requires'
        boot_requires.mkdir(parents=True, exist_ok=True)
        for unit in required:
            (boot_requires / unit).symlink_to('/usr/lib/systemd/system/' + unit)
        if installed['watchdog']['mode'] == 'required':
            watchdog = self.units / 'lanrith-watchdog.service'
            watchdog.write_text(
                '[Unit]\nDescription=Confirm the configured hardware watchdog is owned by PID 1\n'
                'Before=boot-complete.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
                'ExecStart=/usr/bin/lanrith-runtime watchdog\n'
            )
            (boot_requires / watchdog.name).symlink_to('/usr/lib/systemd/system/' + watchdog.name)

        _install_service_confinement(self.overlay, self.wants)
        self.write_storage_units()
        _write_console_units(self.wants, self.value, installed)
        selected = self.enable_selected_units(enabled, receiver)
        _write_postinstall(self.destination, selected)
        self.write_serial_supervision(installed)

    def write_health_metadata(
        self, integration: dict, installed: dict
    ) -> tuple[list[str], list[str]]:
        observed_units = list(integration['health_units'])
        if (self.units / 'lanrith-log-health.service').is_file():
            observed_units.append('lanrith-log-health.service')
        required = runtime_plan.required_units(
            self.value, target_facts=self.target_facts, integrations=observed_units
        )
        enabled = runtime_plan.enabled_units(self.value, required)
        (self.metadata / 'health.json').write_bytes(
            release.canonical(
                runtime_plan.health(
                    self.value,
                    target_facts=self.target_facts,
                    integrations=observed_units,
                    access_backend=self.access_backend,
                )
            )
        )
        if self.value.get('observability', {}).get('metrics', {}).get('enabled'):
            metric_policy = json.loads((self.metadata / 'router-metrics.json').read_bytes())
            textfiles = self.metadata / 'metrics'
            textfiles.mkdir()
            metric_policy['state_directory'] = installed['state_directory']
            metric_policy['units'] = sorted(
                set(enabled) | set(runtime_plan.policy_services(self.value))
            )
            (textfiles / 'image.prom').write_text(
                image_info(installed) + selected_series(metric_policy)
            )
            (self.metadata / 'router-metrics.json').write_bytes(
                release.canonical(validate_router_manifest(metric_policy))
            )
        return required, enabled

    def write_storage_units(self) -> None:
        (self.units / 'var.mount').write_text(
            '[Unit]\nBefore=local-fs.target\n[Mount]\nWhat=/dev/mapper/var\n'
            'Where=/var\nType=ext4\nOptions=nodev,nosuid,noexec\n'
        )
        requirement = self.units / 'local-fs.target.requires/var.mount'
        requirement.parent.mkdir(parents=True, exist_ok=True)
        requirement.symlink_to('../var.mount')
        state_mount = self.wants / 'var.mount.d/10-lanrith-state.conf'
        state_mount.parent.mkdir(parents=True, exist_ok=True)
        state_mount.write_text('[Mount]\nOptions=nodev,nosuid,noexec\n')

        # systemd-gpt-auto-generator creates the ESP mount dynamically. Keep it
        # read-only and non-executable outside admitted boot and update mutations.
        # Supply both conventional mount names; only the generated unit is used.
        for mount in ('efi', 'boot'):
            dropin = self.wants / f'{mount}.mount.d/10-lanrith-read-only.conf'
            dropin.parent.mkdir(parents=True, exist_ok=True)
            dropin.write_text('[Mount]\nOptions=umask=0077,ro,nodev,nosuid,noexec\n')

        blessing = self.wants / 'systemd-bless-boot.service.d/10-lanrith-esp.conf'
        blessing.parent.mkdir(parents=True, exist_ok=True)
        blessing.write_text('[Service]\nExecStart=\nExecStart=/usr/bin/lanrith-runtime bless\n')

        # Retain the vendor unit's early-boot dependencies and conditions. Its
        # native bootctl command needs the same bounded write window as blessing.
        seed = self.wants / 'systemd-boot-random-seed.service.d/10-lanrith-esp.conf'
        seed.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(__file__).with_name('update') / 'boot-seed.conf', seed)

        # Factory provisioning owns repartitioning and always supplies the observed
        # disk. Do not let an automatic service select a disk from global labels.
        (self.wants / 'systemd-repart.service').symlink_to('/dev/null')

    def enable_selected_units(self, enabled: list[str], receiver: str | None) -> list[str]:
        for directory, unit in [
            ('boot-complete.target.requires', 'lanrith-health.service'),
            ('multi-user.target.wants', 'lanrith-observation.service'),
        ] + [('multi-user.target.wants', unit) for unit in enabled]:
            # Vendor activation is part of the signed owner policy. Reapplying
            # distribution presets must not remove a required acceptance check.
            path = self.units / directory / unit
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to('/usr/lib/systemd/system/' + unit)

        # Unmask the complete stack, but only start it through its timer and
        # socket/device activation. No policy worker orders multi-user.target.
        auxiliaries = set(runtime_plan.policy_services(self.value))
        if 'router-policy-facts.service' in auxiliaries:
            auxiliaries.add('router-policy-start.target')
            if 'router-policy-helper.service' in auxiliaries:
                withdraw = 'router-policy-before-sleep.service'
                auxiliaries.add(withdraw)
                link = self.units / 'sleep.target.requires' / withdraw
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to('/usr/lib/systemd/system/' + withdraw)
        elif auxiliaries:
            auxiliaries.update(
                {'lanrith-policy-helper-requests.socket', 'lanrith-policy-helper-status.socket'}
            )
        if self.value['services'].get('discovery', {}).get('enabled'):
            auxiliaries.add('avahi-daemon.socket')
        if 'host_key_credential' not in self.value['administration']:
            auxiliaries.add('lanrith-ssh-host-key.service')
        if receiver:
            auxiliaries.add('syslog.socket')
        selected_units = sorted(
            set(enabled)
            | auxiliaries
            | {
                'lanrith-health.service',
                'lanrith-observation.service',
            }
        )

        # A disabled name needs its own mask. PID 1 can otherwise cache FileExists
        # when resolving the alias after it has loaded the masked canonical name.
        for alias, unit in (
            ('dbus-org.freedesktop.Avahi.service', 'avahi-daemon.service'),
            ('dbus-org.freedesktop.hostname1.service', 'systemd-hostnamed.service'),
        ):
            target = '/usr/lib/systemd/system/' + unit if unit in selected_units else '/dev/null'
            (self.wants / alias).symlink_to(target)

        for unit in selected_units:
            path = self.wants / unit
            require(
                not path.exists() and not path.is_symlink(),
                'Integration conflicts with a selected service activation.',
            )
        return selected_units

    def write_serial_supervision(self, installed: dict) -> None:
        if self.value['administration']['serial']['enabled']:
            tty = self.value['administration']['serial'].get('tty', 'ttyS0')
            (self.units / 'lanrith-serial-idle-watchdog.service').write_text(
                '[Unit]\nDescription=Expire idle serial administration\n'
                'Requires=var.mount\nAfter=var.mount\n'
                f'Upholds=serial-getty@{tty}.service\n'
                'RequiresMountsFor=/var\n'
                '\n[Service]\nType=exec\nExecStart=/usr/lib/lanrith/serial-idle-watchdog\n'
                'Restart=always\nRestartSec=2s\nRuntimeDirectory=lanrith-serial-watchdog\n'
                'RuntimeDirectoryMode=0700\n'
                'NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n'
            )
            unit = 'serial-getty@' + tty + '.service'
            (self.wants / (unit + '.d/18-lanrith-supervision.conf')).write_text(
                '[Unit]\nBindsTo=lanrith-serial-idle-watchdog.service\n'
                'After=lanrith-serial-idle-watchdog.service\n'
                '\n[Service]\nExecStartPre=/usr/lib/lanrith/serial-idle-watchdog '
                '--wait-for-supervision\n'
            )
            # Override the template notice only for the configured serial login port.
            (self.wants / (unit + '.d/15-lanrith-notice.conf')).symlink_to('/dev/null')
            baud = next(
                console['baud']
                for console in installed['factory_consoles']
                if console['tty'] == tty
            )
            if baud is not None:
                # A login-only UART does not inherit a speed from the kernel console.
                (self.wants / (unit + '.d/20-lanrith-line.conf')).write_text(
                    '[Service]\nExecStart=\n'
                    r"ExecStart=-/sbin/agetty -o '-- \\u' --noclear --8bits --local-line"
                    f' {baud} - ${{TERM}}\n'
                )
            path = self.units / 'multi-user.target.wants' / unit
            path.symlink_to('/usr/lib/systemd/system/' + unit)

    def install_signing_inputs(self) -> dict:
        if self.certificate is not None:
            require(
                self.certificate.is_file() and self.private_key.is_file(),
                'Signing inputs are unavailable.',
            )
            release.public_key(self.certificate)
            shutil.copyfile(self.certificate, self.metadata / 'owner.crt')
            (self.metadata / 'owner.crt').chmod(0o644)
        boot = self.value['hardware']['boot']
        if self.certificate is not None:
            require(boot.get('secure_boot', True), 'Signed release cannot disable Secure Boot.')
        return boot

    def write_image_partitions(self, installed: dict, machine_id: str) -> None:
        repart = self.destination / 'mkosi.repart'
        repart.mkdir()
        storage = self.value['hardware']['storage']
        (repart / '00-esp.conf').write_text(
            '[Partition]\nType=esp\nFormat=vfat\nCopyFiles=/efi:/\nCopyFiles=/boot:/\n'
            f'SizeMinBytes={storage["esp_mib"]}M\nSizeMaxBytes={storage["esp_mib"]}M\n'
        )
        for index, role in enumerate(('verity-sig', 'verity', 'root'), 10):
            part = 'root' if role == 'root' else 'root-' + role
            verity = {'root': 'data', 'verity': 'hash', 'verity-sig': 'signature'}[role]
            text = f'[Partition]\nType={part}\nLabel=l_{self.sequence}_{role.replace("-", "_")}\n'
            if role == 'verity-sig':
                # Permanent machine identity must not give successive deployments the
                # same signature-partition UUID as the still-active accepted slot.
                text += (
                    'UUID='
                    + str(
                        uuid.uuid5(uuid.UUID(machine_id), f'{self.image_id}/{self.sequence}/{role}')
                    )
                    + '\n'
                )
            elif role == 'verity':
                # Repart can grow the last existing root but cannot move it to make
                # room for a preceding hash partition on first boot.
                capacity = installed['payload_limits']['verity'] // 1024**2
                text += f'SizeMinBytes={capacity}M\nSizeMaxBytes={capacity}M\n'
            text += f'Verity={verity}\nVerityMatchKey=root\nSplitName={role}\n'
            if role == 'root':
                text += 'Format=erofs\nCopyFiles=/\nExcludeFilesTarget=/var/\nMinimize=best\n'
                if 'root_mib' in storage:
                    text += f'SizeMaxBytes={storage["root_mib"]}M\n'
            (repart / f'{index}-{role}.conf').write_text(text)

    def prepare_initrd(self, machine_id: str) -> Path:
        initrd = self.destination / 'mkosi.images/initrd'
        initrd.mkdir(parents=True)
        (initrd / 'mkosi.conf').write_text(
            '[Output]\nFormat=cpio\nOutput=initrd\n'
            'CompressOutput=zstd\nManifestFormat=\nSplitArtifacts=\n'
            f'\n[Content]\nBaseTrees={self.initrd_base}\nBootable=no\nMakeInitrd=yes\n'
        )
        (initrd / 'mkosi.machine-id').write_text(machine_id + '\n')
        initrd_overlay = initrd / 'mkosi.extra'
        (initrd_overlay / 'etc').mkdir(parents=True)
        (initrd_overlay / 'etc/machine-id').write_text(machine_id + '\n')
        return initrd_overlay

    def write_failure_identity(self, initrd_overlay: Path, installed: dict, boot: dict) -> None:
        # The failure identity is signed in the initrd; it does not depend on
        # mounting the candidate root or include the owner's build-time YAML.
        failure_path = initrd_overlay / 'usr/share/lanrith/initrd-failure.json'
        failure_path.parent.mkdir(parents=True, exist_ok=True)
        failure_identity = {
            key: installed[key] for key in ('image_id', 'deployment_sequence', 'uki_name')
        }
        if self.fallback_binding is not None:
            failure_identity['fallback_binding'] = self.fallback_binding
            failure_identity['steady_state'] = installed['recovery_state']

        if image_contract.local_recovery(installed.get('image_contract', {})):
            failure_identity['image_contract'] = installed['image_contract']
            failure_identity['state_partuuid'] = installed['state_partuuid']
            failure_identity['configuration_sha256'] = installed['configuration_sha256']

        if 'fallback_timeout_seconds' in boot:
            failure_identity['fallback_timeout_seconds'] = boot['fallback_timeout_seconds']
        failure_path.write_bytes(release.canonical(failure_identity))

    def write_mkosi_config(self, boot: dict, kernel: str) -> None:
        shim = 'signed' if 'removable_shim_sha256' in boot else 'none'

        # No Packages= or arbitrary hooks are admitted in the final signing phase.
        text = (
            '[Distribution]\nDistribution=debian\nRelease=trixie\nArchitecture=x86-64\n'
            f'\n[Output]\nFormat=disk\nImageId={self.image_id}\nImageVersion={self.sequence}\n'
            f'Output={self.image_id}_{self.sequence}\n'
            f'OutputDirectory={self.destination / "output"}\n'
            'SplitArtifacts=uki,partitions\nManifestFormat=json\n'
            f'\n[Content]\nBaseTrees={self.base}\nBootable=yes\nBootloader=systemd-boot\n'
            f'ShimBootloader={shim}\nInitrds=%O/initrd\n'
            f'KernelCommandLine=console={boot.get("console", "tty0")} '
            'systemd.log_target=journal-or-kmsg '
            'systemd.journald.forward_to_console=0 systemd.journald.forward_to_kmsg=0 '
            f'systemd.journald.forward_to_wall=0{kernel}\n'
            '\n[Validation]\n'
        )
        if self.certificate is None:
            text += 'SecureBoot=no\n'
        else:
            if shim == 'signed':
                # Enrollment is a physical decision in MokManager. Never provision
                # firmware PK, KEK or db from this profile, even in Setup Mode.
                text += 'SecureBootAutoEnroll=no\n'
            text += (
                f'Verity=signed\nSecureBoot=yes\nSecureBootKey={self.private_key}\n'
                f'SecureBootCertificate={self.certificate}\n'
                f'VerityKey={self.private_key}\nVerityCertificate={self.certificate}\n'
            )
        if self.pcr_public_key is not None:
            # mkosi passes the signing authority on ukify's command line. A
            # named config group would create a second authority in ukify 257.
            tools = self.destination / 'signing-tools'
            tools.mkdir(mode=0o700)
            ukify = tools / 'ukify'
            ukify.write_text(
                '#!/usr/bin/python3\nimport os, sys\n'
                'args = sys.argv[1:]\n'
                'if "--pcr-private-key" in args:\n'
                '    args.extend(["--phases", "enter-initrd"])\n'
                'os.execv(sys.executable, [sys.executable, "/usr/bin/ukify", *args])\n'
            )
            ukify.chmod(0o755)
            text += (
                f'SignExpectedPcr=yes\nSignExpectedPcrKey={self.pcr_key}\n'
                f'SignExpectedPcrCertificate={self.pcr_certificate}\nSignInitrdPCRs=no\n'
            )
        if self.pcr_public_key is not None:
            text += f'\n[Build]\nExtraSearchPaths={tools}\n'
        (self.destination / 'mkosi.conf').write_text(text)

    def install_recovery_hash(self) -> None:
        if self.recovery_hash is not None:
            recovery_failure_build.prepare(
                self.destination,
                credential=self.recovery_hash,
                tty=self.value['hardware']['boot']['recovery_console'],
                layout=recovery_failure_build.FailureImageLayout(
                    base=self.base, initrd_base=self.initrd_base
                ),
                steady=self.certificate is not None,
            )


def _read_base_services(
    base: Path, receiver_path: str | None
) -> tuple[set[str], dict[str, bytes], bool]:
    base_files, accounts = set(), {}
    base_receiver = False
    with tarfile.open(base) as archive:
        for member in archive:
            name = member.name.removeprefix('./').rstrip('/')
            if receiver_path and name == receiver_path:
                base_receiver = member.isfile() and member.size > 0
            if not member.isdir():
                base_files.add(name)
            if name in ('etc/passwd', 'etc/group'):
                require(
                    member.isfile()
                    and 0 < member.size <= 1024 * 1024
                    and Path(name).name not in accounts,
                    'Base service account registry is ambiguous.',
                )
                accounts[Path(name).name] = archive.extractfile(member).read()
    return base_files, accounts, base_receiver


def _check_login_credentials(value: dict, serial_hash: Path | None) -> None:
    if value['administration']['serial']['enabled']:
        require(
            serial_hash is not None
            and serial_hash.is_file()
            and not serial_hash.is_symlink()
            and not serial_hash.stat().st_mode & 0o077,
            'Serial administration requires a private provisioning hash.',
        )
        require(
            re.fullmatch(
                rb'scrypt:32768:8:1:[0-9a-f]{32}:[0-9a-f]{64}\n?', release.read(serial_hash, 512)
            ),
            'Invalid serial provisioning hash.',
        )
    if value['administration']['root_access'] == 'disabled':
        require(
            serial_hash is None, 'Root-disabled images cannot include a serial-login credential.'
        )


def _install_runtime_modules(overlay: Path) -> None:
    library = overlay / 'usr/lib/lanrith/lanrith'
    library.mkdir(parents=True)
    selected = steady_modules(overlay)
    install_modules(library, selected)
    install_commands(library, tuple(name for name in COMMAND_MODULES if name in selected))
    helpers = Path(__file__).resolve().parents[2] / 'mkosi/base/mkosi.extra/usr/lib/lanrith'
    for name in (
        *(
            ['policy-status']
            if (overlay / 'etc/router-policy-agent/runtime/runtime.json').is_file()
            else []
        ),
        *(
            ['bind-vpp-device', 'verify-vpp-device']
            if 'runtime/hardware/hardware.py' in selected
            else []
        ),
        *(
            ['router-network-status']
            if 'runtime/hardware/hardware_diagnostics.py' in selected
            else []
        ),
    ):
        shutil.copyfile(helpers / name, library.parent / name)
        (library.parent / name).chmod(0o755)
    if 'runtime/metrics/readers.py' in selected:
        readers = metric_readers(overlay)
        (library / 'runtime/metrics/readers.py').write_text(
            ''.join(f'from lanrith.runtime.observations import {name}_health\n' for name in readers)
            + 'READERS = {'
            + ', '.join(f'{name!r}: {name}_health' for name in readers)
            + '}\n'
        )


def _write_runtime_command(path: Path, module: str, *, isolated: bool) -> None:
    interpreter = '#!/usr/bin/python3 -I' if isolated else '#!/usr/bin/python3'
    path.write_text(
        f'{interpreter}\n'
        'import sys\nsys.path.insert(0, "/usr/lib/lanrith")\n'
        f'from lanrith.runtime.{module} import main\nsys.exit(main())\n'
    )
    path.chmod(0o755)


def _install_runtime_commands(overlay: Path, value: dict) -> None:
    bin_dir = overlay / 'usr/bin'
    bin_dir.mkdir(parents=True, exist_ok=True)
    library = overlay / 'usr/lib/lanrith'
    _write_runtime_command(bin_dir / 'lanrith-runtime', 'update.operations', isolated=False)
    library.mkdir(parents=True, exist_ok=True)
    policy_enabled = value.get('identity', {}).get('policy', {}).get('enabled', False)
    if value.get('observability', {}).get('metrics', {}).get('enabled'):
        _write_runtime_command(
            library / 'router-metrics', 'metrics.router_metrics_runtime', isolated=True
        )
        if policy_enabled:
            _write_runtime_command(
                library / 'directory-health', 'directory.directory_runtime', isolated=True
            )

    if (overlay / 'usr/share/lanrith/policy-evidence-v1.json').is_file():
        _write_runtime_command(library / 'policy-facts', 'policy.facts', isolated=True)
    if (overlay / 'etc/systemd/system/freeradius.service.d/65-lanrith-scopes.conf').is_file():
        _write_runtime_command(library / 'radius-admission', 'radius.admission', isolated=True)
    if (overlay / 'usr/share/lanrith/radius-placement.json').is_file():
        _write_runtime_command(library / 'radius-placement', 'directory.placement', isolated=True)
    if policy_enabled:
        _write_runtime_command(library / 'policy-runtime', 'policy.policy_runtime', isolated=False)
    if (overlay / 'usr/lib/systemd/system/lanrith-log-health.service').is_file():
        _write_runtime_command(library / 'logs-runtime', 'logs.logs_runtime', isolated=False)

    installed = json.loads((overlay / 'usr/share/lanrith/installed.json').read_bytes())
    recovery = 'recovery_state' in installed or image_contract.local_recovery(
        installed.get('image_contract', {})
    )
    image_command = 'steady_recovery' if recovery else 'image_operation'
    _write_runtime_command(bin_dir / 'lanrith-image', 'update.' + image_command, isolated=True)


def _write_integration_units(units: Path, integration: dict) -> None:
    if integration['start_units']:
        (units / 'lanrith-extension-start.path').write_text(
            '[Unit]\nDescription=Watch for the committed boot observation\n'
            '[Path]\nPathChanged=/run/lanrith/committed-boot.json\n'
        )
        (units / 'lanrith-extension-start.service').write_text(
            '[Unit]\nDescription=Start admitted optional integrations after core acceptance\n'
            'DefaultDependencies=no\nWants=lanrith-extension-start.path\n'
            'After=lanrith-extension-start.path\n'
            'ConditionPathExists=/run/lanrith/committed-boot.json\n'
            'Conflicts=shutdown.target\nBefore=shutdown.target\n'
            '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
            'ExecCondition=/usr/bin/lanrith-runtime accepted-boot\n'
            'ExecStart=/usr/bin/systemctl --no-block start -- '
            + ' '.join(integration['start_units'])
            + '\n'
            'TimeoutStartSec=10s\nCapabilityBoundingSet=\nNoNewPrivileges=yes\n'
            'ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n'
            'RestrictAddressFamilies=AF_UNIX\nRestrictNamespaces=yes\n'
            'MemoryMax=32M\nTasksMax=8\nLimitNOFILE=64\n'
        )
        activation = units / 'multi-user.target.wants/lanrith-extension-start.service'
        activation.parent.mkdir(parents=True, exist_ok=True)
        activation.symlink_to('../lanrith-extension-start.service')


def _install_login_commands(overlay: Path, admin: dict) -> None:
    # These helpers may come from an older admitted base. Replace every consumer
    # together with its generated administration contract.
    (overlay / 'usr/lib/lanrith').mkdir(parents=True, exist_ok=True)
    names = [] if 'host_key_credential' in admin else ['ensure-ssh-host-key']
    if admin['serial']['enabled']:
        names.extend(('verify-serial-passphrase', 'serial-idle-watchdog'))
    for name in names:
        helper = (
            Path(__file__).resolve().parents[2] / 'mkosi/base/mkosi.extra/usr/lib/lanrith' / name
        )
        shutil.copyfile(helper, overlay / 'usr/lib/lanrith' / name)
        (overlay / 'usr/lib/lanrith' / name).chmod(0o755)


def _write_image_operation_units(units: Path, value: dict) -> None:
    (units / 'lanrith-image-operation.socket').write_text(
        '[Unit]\nDescription=Operator image admission socket\n'
        '\n[Socket]\nListenStream=/run/lanrith-image-operation.sock\n'
        f'SocketUser={value["administration"]["username"]}\nSocketMode=0600\n'
        'Accept=yes\nMaxConnections=4\nBacklog=4\nRemoveOnStop=yes\n'
        '\n[Install]\nWantedBy=sockets.target\n'
    )
    (units / 'lanrith-image-operation@.service').write_text(
        '[Unit]\nDescription=Bounded operator image operation\n'
        'CollectMode=inactive-or-failed\n'
        'RequiresMountsFor=/var/lib/lanrith /var/tmp/lanrith-update\n'
        '\n[Service]\nType=exec\nExecStart=/usr/bin/lanrith-image serve\n'
        'ExecStopPost=/usr/bin/lanrith-image cancel-request\n'
        'StandardInput=socket\nStandardOutput=journal\nStandardError=journal\n'
        'UMask=0077\nNoNewPrivileges=yes\nRestrictSUIDSGID=yes\nRestrictRealtime=yes\n'
        'LockPersonality=yes\nMemoryDenyWriteExecute=yes\nRestrictAddressFamilies=AF_UNIX '
        'AF_NETLINK\n'
        'SystemCallArchitectures=native\nTasksMax=16\nMemoryMax=256M\nLimitNOFILE=128\n'
        'RuntimeMaxSec=1200\nTimeoutStopSec=30\nKillMode=control-group\n'
    )
    (units / 'lanrith-image-completion.service').write_text(
        '[Unit]\nDescription=Accept the authorized image or return to its accepted fallback\n'
        'DefaultDependencies=no\nRequires=local-fs.target systemd-tmpfiles-setup.service\n'
        'After=local-fs.target systemd-tmpfiles-setup.service\n'
        'After=var.mount\n'
        'Before=shutdown.target\nConflicts=shutdown.target\n'
        '\n[Service]\nType=exec\nExecStart=/usr/bin/lanrith-image complete\n'
        'ExecStopPost=/usr/bin/lanrith-image fallback\n'
        'UMask=0077\nNoNewPrivileges=yes\nTasksMax=16\nMemoryMax=128M\n'
        'TimeoutStopSec=900\nRuntimeMaxSec=1200\n'
        '\n[Install]\nWantedBy=multi-user.target\n'
    )
    for target, unit in (
        ('sockets.target.wants', 'lanrith-image-operation.socket'),
        ('multi-user.target.wants', 'lanrith-image-completion.service'),
    ):
        activation = units / target / unit
        activation.parent.mkdir(parents=True, exist_ok=True)
        activation.symlink_to('../' + unit)


def write_health_units(units: Path, required: list[str]) -> None:
    """Generate the native acceptance gate and its boot observation unit."""
    (units / 'lanrith-health.service').write_text(
        '[Unit]\nDescription=Require configured router units at boot acceptance\n'
        f'Requires=var.mount\nRequisite={" ".join(required)}\n'
        f'After=var.mount {" ".join(required)}\nBefore=boot-complete.target\n'
        '\n[Service]\nType=oneshot\nTimeoutStartSec=60s\nExecStart=/usr/bin/true\n'
        '\n[Install]\nRequiredBy=boot-complete.target\n'
    )
    (units / 'lanrith-observation.service').write_text(
        '[Unit]\nDescription=Publish historical boot observation\nDefaultDependencies=no\n'
        'Requires=boot-complete.target\nAfter=boot-complete.target systemd-bless-boot.service\n'
        'Conflicts=shutdown.target\nBefore=shutdown.target\n'
        'StartLimitIntervalSec=60s\nStartLimitBurst=8\n'
        '\n[Service]\nType=oneshot\nTimeoutStartSec=5s\nTimeoutStartFailureMode=kill\n'
        'Restart=on-failure\nRestartSec=10s\nExecStart=/usr/bin/lanrith-runtime publish\n'
        '\n[Install]\nWantedBy=multi-user.target\n'
    )


def _install_service_confinement(overlay: Path, wants: Path) -> None:
    wants.mkdir(parents=True, exist_ok=True)

    # Administration has image-owned network listeners. Do not generate an
    # additional VSOCK listener, including on machines without VSOCK support.
    generators = overlay / 'etc/systemd/system-generators'
    generators.mkdir(parents=True, exist_ok=True)
    (generators / 'systemd-ssh-generator').symlink_to('/dev/null')

    # Core confinement must also reach owners assembling on an older admitted
    # base. Keep one source for both the neutral base and every owner overlay.
    policies = Path(__file__).resolve().parents[2] / 'mkosi/base/mkosi.extra/etc/systemd/system'
    for unit in ('unbound.service', 'kea-dhcp4-server.service', 'chrony.service', 'dbus.service'):
        name = unit + '.d/30-lanrith-hardening.conf'
        target = wants / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(policies / name, target)


def _write_console_units(wants: Path, value: dict, installed: dict) -> None:
    # logind starts autovt@ (an alias of getty@) on demand. The serial
    # generator can also discover consoles outside the factory selection.
    serial = value['administration']['serial']
    notice = 'For administration, use SSH on the management network'
    if serial['enabled']:
        notice += ' or the serial port ' + serial.get('tty', 'ttyS0')
    for template in ('getty@', 'serial-getty@'):
        dropin = wants / (template + '.service.d/15-lanrith-notice.conf')
        dropin.parent.mkdir(parents=True, exist_ok=True)
        dropin.write_text(
            '[Unit]\nAfter=var.mount\n'
            'RequiresMountsFor=/var\n'
            '\n[Service]\nType=oneshot\nRemainAfterExit=yes\nRestart=no\n'
            'StandardInput=null\nTTYVTDisallocate=no\nExecStart=\n'
            'ExecStart=/usr/bin/echo ' + notice + '.\n'
        )
    for console in installed['factory_consoles']:
        tty = console['tty']
        getty = 'getty@' if tty == 'tty1' else 'serial-getty@'
        dropin = wants / (getty + tty + '.service.d/10-recovery-gate.conf')
        dropin.parent.mkdir(parents=True, exist_ok=True)
        dropin.write_text('[Unit]\nAfter=var.mount\nRequiresMountsFor=/var\n')


def _write_postinstall(destination: Path, selected_units: list[str]) -> None:
    # Remove the neutral base masks from the merged tree before mkosi applies presets.
    # An /etc link to the identically named vendor file is a recursive systemd alias.
    postinst = destination / 'mkosi.postinst'
    postinst.write_text(
        '#!/usr/bin/python3\nimport os\nfrom pathlib import Path\n'
        'units = Path(os.environ["BUILDROOT"])/"etc/systemd/system"\n'
        f'for name in {selected_units!r}:\n'
        '    link = units/name\n'
        '    if link.is_symlink() and link.readlink() in (Path("/dev/null"), '
        'Path("/usr/lib/systemd/system")/name):\n'
        '        link.unlink()\n'
    )
    postinst.chmod(0o755)


def _write_watchdog(overlay: Path, initrd_overlay: Path, value: dict) -> None:
    watchdog = value['hardware']['watchdog']
    timeout = 'off' if watchdog['mode'] == 'disabled' else str(watchdog['timeout_seconds']) + 's'
    for tree in (overlay, initrd_overlay):
        path = tree / 'usr/lib/systemd/system.conf.d/60-lanrith-watchdog.conf'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            '[Manager]\nWatchdogDevice=' + watchdog['device'] + '\n'
            'RuntimeWatchdogSec='
            + timeout
            + '\n'
            + ('RebootWatchdogSec=off\n' if watchdog['mode'] == 'disabled' else '')
        )


def install_factory_runtime(initrd_overlay: Path, *, policy: bool = False) -> None:
    """Install the factory commands and writers authorized by this initrd identity."""
    initrd_masks = initrd_overlay / 'etc/systemd/system'
    initrd_masks.mkdir(parents=True, exist_ok=True)
    (initrd_masks / 'systemd-repart.service').symlink_to('/dev/null')
    initrd_units = initrd_overlay / 'usr/lib/systemd/system'
    initrd_units.mkdir(parents=True, exist_ok=True)
    initrd_library = initrd_overlay / 'usr/lib/lanrith/lanrith'
    install_modules(
        initrd_library, FACTORY_MODULES + (('runtime/factory/policy_store.py',) if policy else ())
    )
    entry = initrd_overlay / 'usr/bin/lanrith-factory'
    entry.parent.mkdir(parents=True)
    entry.write_text(
        '#!/usr/bin/python3\nimport sys\nsys.path.insert(0,"/usr/lib/lanrith")\n'
        'from lanrith.runtime.factory.installer import main\nsys.exit(main())\n'
    )
    entry.chmod(0o755)
    (initrd_units / 'lanrith-factory.service').write_text(
        '[Unit]\nDescription=Verify factory media and explicitly provision the selected disk\n'
        'DefaultDependencies=no\nRequires=initrd-root-fs.target\n'
        'After=initrd-root-fs.target systemd-udev-trigger.service systemd-pcrphase-initrd.service\n'
        'Before=initrd-udevadm-cleanup-db.service initrd-cleanup.service '
        'initrd-switch-root.target shutdown.target\n'
        'Conflicts=shutdown.target\n'
        'OnFailure=emergency.target\nOnFailureJobMode=isolate\n'
        '\n[Service]\nType=notify\nNotifyAccess=main\nRemainAfterExit=yes\n'
        'ExecStart=/usr/bin/lanrith-factory provision\n'
        'StandardInput=null\nStandardOutput=journal+console\nStandardError=journal+console\n'
        'TimeoutStartSec=300s\n'
    )
    emergency = initrd_units / 'emergency.service.d/60-lanrith-recovery.conf'
    emergency.parent.mkdir(parents=True)
    emergency.write_text(
        '[Unit]\nDescription=Lanrith installer stopped\n[Service]\nType=exec\n'
        'ExecStartPre=-/usr/bin/lanrith-factory explain-stop\n'
        'ExecStart=\nExecStart=/usr/bin/sleep infinity\n'
        'StandardInput=null\nStandardOutput=tty\nTTYPath=/dev/console\nStandardError=journal+console\n'
    )
    link = (
        initrd_overlay
        / 'usr/lib/systemd/system/initrd-switch-root.target.requires/lanrith-factory.service'
    )
    link.parent.mkdir(parents=True)
    link.symlink_to('../lanrith-factory.service')
    # The distribution switch-root service only Wants its target. A failed
    # requirement of that target must also prevent the service switching root.
    boundary = initrd_units / 'initrd-switch-root.service.d/60-lanrith-provisioning.conf'
    boundary.parent.mkdir(parents=True)
    boundary.write_text('[Unit]\nRequires=lanrith-factory.service\nAfter=lanrith-factory.service\n')
    # Start before initrd cleanup stops the PCR phase service and extends
    # leave-initrd. The switch-root dependency alone is too late.
    early_boundary = initrd_units / 'initrd.target.d/60-lanrith-provisioning.conf'
    early_boundary.parent.mkdir(parents=True)
    early_boundary.write_text(
        '[Unit]\nRequires=lanrith-factory.service\nAfter=lanrith-factory.service\n'
    )


def _install_boot_trust(
    overlay: Path, initrd_overlay: Path, certificate: Path | None, public: bytes | None
) -> None:
    trust_path = initrd_overlay / 'etc/verity.d'
    trust_path.mkdir(parents=True)
    if certificate:
        shutil.copyfile(certificate, trust_path / 'owner.crt')
    if public is not None:
        for tree in (overlay, initrd_overlay):
            for name in (
                'firmware-code',
                'firmware-config',
                'secureboot-policy',
                'secureboot-authority',
                'machine-id',
                'file-system',
                'make-policy',
                'kernel-code',
                'kernel-config',
            ):
                guard = (
                    tree / f'etc/systemd/system/systemd-pcrlock-{name}.service.d/60-lanrith.conf'
                )
                guard.parent.mkdir(parents=True, exist_ok=True)
                guard.write_text(
                    '[Unit]\nConditionPathExists=/usr/share/lanrith/enable-pcrlock-policy\n'
                )


def _kernel_arguments(value: dict, target_facts: dict | None) -> str:
    acceleration = value['hardware'].get('acceleration')
    kernel = hardware.ownership_kernel(value, target_facts)
    if acceleration:
        require(
            acceleration['hugepages_mib'] % 2 == 0,
            'Hugepage allocation must be divisible by 2 MiB.',
        )
        kernel = (
            ' iommu=pt intel_iommu=on amd_iommu=on hugepagesz=2M '
            f'hugepages={acceleration["hugepages_mib"] // 2}'
        )
    return kernel


def _compiled_policy(overlay: Path, metadata: Path) -> list[Path]:
    compiled = []
    if (metadata / 'policy-evidence-v1.json').is_file():
        compiled.extend(
            [
                metadata / 'policy-evidence-v1.json',
                metadata / 'policy-v3.nft',
                overlay / 'etc/nftables.conf',
                overlay / 'etc/router-policy-agent/agent-v1.json',
                overlay / 'etc/router-policy-agent/reader-v1.json',
                overlay / 'usr/lib/sysusers.d/85-lanrith-additive.conf',
            ]
        )
        for directory, pattern in (
            ('usr/lib/systemd/system', 'router-policy-*'),
            ('usr/lib/tmpfiles.d', '85-lanrith-additive.conf'),
        ):
            compiled.extend(p for p in (overlay / directory).glob(pattern) if p.is_file())
    if (overlay / 'usr/lib/sysusers.d/lanrith-evidence.conf').is_file():
        compiled.extend(
            [
                overlay / 'usr/lib/sysusers.d/lanrith-evidence.conf',
                overlay / 'etc/systemd/system/freeradius.service.d/65-lanrith-scopes.conf',
                metadata / 'radius.json',
            ]
        )
    return compiled


def _write_finalizer(destination: Path, value: dict) -> None:
    finalize = Path(__file__).with_name('finalize_image.py')
    require(finalize.is_file(), 'Native final-tree verification is missing.')
    boundary = Path(__file__).with_name('runtime_boundary.py').read_text()
    root_access = Path(__file__).with_name('root_access.py')
    require(root_access.is_file(), 'Root-access finalization policy is missing.')
    hardening = root_access.read_text()
    selected = json.dumps(value['administration']['root_access'])
    discovery = value['services'].get('discovery', {})
    avahi_clients = sorted(discovery.get('local_clients', {})) if discovery.get('enabled') else []
    overlay = destination / 'mkosi.extra'
    inventory = steady_files(overlay)
    obsolete = module_files(tuple(RETIRED_MODULES))
    omitted = (module_files(STEADY_MODULES, COMMAND_MODULES) | obsolete) - inventory
    observer = overlay / firewall_observations.CONFIG
    expected = {}
    if observer.is_file():
        contract = observer.read_bytes()
        expected[firewall_observations.CONFIG] = hashlib.sha256(contract).hexdigest()
        expected[firewall_observations.RULESET] = json.loads(contract)['firewall_sha256']

    for name in ('nat46', 'nat64', 'nat64-internal'):
        path = overlay / f'usr/share/lanrith/{name}.json'
        if path.is_file():
            manifest = json.loads(path.read_bytes())
            expected[str(path.relative_to(overlay))] = release.file_record(path)['sha256']
            expected[manifest['config'].lstrip('/')] = manifest['config_sha256']

    metadata = overlay / 'usr/share/lanrith'
    installed = json.loads((metadata / 'installed.json').read_bytes())
    seed_policy = 'etc/systemd/system/systemd-boot-random-seed.service.d/10-lanrith-esp.conf'
    expected[seed_policy] = release.file_record(
        Path(__file__).with_name('update') / 'boot-seed.conf'
    )['sha256']
    definitions = transfers.definitions(installed['image_id'], installed['deployment_sequence'])
    for name, contents in definitions.items():
        expected['usr/share/lanrith/sysupdate/' + name] = hashlib.sha256(
            contents.encode()
        ).hexdigest()

    compiled = []
    for name in ('ownership.json', 'directory-health.json'):
        path = metadata / name
        if path.is_file():
            compiled.append(path)
    if (overlay / 'etc/fancontrol').is_file():
        compiled.append(overlay / 'etc/fancontrol')
    compiled.extend(_compiled_policy(overlay, metadata))
    compiled.extend(metadata / name for name in value.get('runtime', {}).get('trust', {}))
    for path in compiled:
        expected[str(path.relative_to(overlay))] = release.file_record(path)['sha256']

    hardware = overlay / 'usr/share/lanrith/hardware.json'
    if hardware.is_file() and json.loads(hardware.read_bytes()).get('acceleration'):
        relative = Path('usr/lib/systemd/system/lanrith-service-namespace.service')
        shutil.copyfile(PACKAGE.parent / 'mkosi/base/mkosi.extra' / relative, overlay / relative)

    (destination / 'mkosi.finalize').write_text(
        '#!/usr/bin/python3\n'
        + boundary
        + '\n'
        + (PACKAGE / 'compiler/network/attachments.py').read_text()
        + '\n'
        + hardening
        + '\n'
        + finalize.read_text()
        + "\nif __name__ == '__main__':\n"
        + "    install_vpp_network(Path(os.environ['BUILDROOT']).resolve(), vpp_network)\n"
        + '    finalize_image(verify_runtime, apply_root_access, '
        + f'({sorted(inventory)!r}, {sorted(omitted)!r}), {selected}, {avahi_clients!r})\n'
        + f"    verify_compiled_files(Path(os.environ['BUILDROOT']).resolve(), {expected!r})\n"
    )
    (destination / 'mkosi.finalize').chmod(0o755)


def storage_definitions(value: dict, sequence: int) -> dict:
    """Expand only the selected installed disk; keep surplus space unallocated."""
    storage = value['hardware']['storage']
    definitions = {}
    limits = transfers.layout_limits(storage)
    capacities = {
        'verity-sig': f'{limits["verity-sig"] // 1024}K',
        'verity': f'{limits["verity"] // 1024**2}M',
        'root': f'{limits["root"] // 1024**2}M',
    }
    definitions['00-esp.conf'] = (
        f'[Partition]\nType=esp\nSizeMinBytes={storage["esp_mib"]}M\n'
        f'SizeMaxBytes={storage["esp_mib"]}M\n'
    )
    for slot, offset in (('a', 10), ('b', 20)):
        for index, role in enumerate(('verity-sig', 'verity', 'root'), offset):
            kind = 'root' if role == 'root' else 'root-' + role
            label = f'l_{sequence}_{role.replace("-", "_")}' if slot == 'a' else '_empty'
            definitions[f'{index}-{slot}-{role}.conf'] = (
                f'[Partition]\nType={kind}\nLabel={label}\nSizeMinBytes={capacities[role]}\n'
                f'SizeMaxBytes={capacities[role]}\n'
            )
    # Manual encryption is completed by the explicit installer before first boot.
    state_uuid = installed_initrd.state_partuuid(value['hardware']['machine_id'])
    definitions['30-var.conf'] = (
        f'[Partition]\nType=var\nLabel=var\nUUID={state_uuid}\nFormat=ext4\nEncrypt=key-file\n'
        f'SizeMinBytes={storage["state_mib"]}M\nSizeMaxBytes={storage["state_mib"]}M\n'
        'GrowFileSystem=yes\nPaddingWeight=1000\n'
    )
    return definitions


def run(destination: Path) -> None:
    """Build the workspace with mkosi and verify the UKI copied onto its factory ESP."""
    installed = json.loads(
        (destination / 'mkosi.extra/usr/share/lanrith/installed.json').read_bytes()
    )

    # The provisioning image decrypts in its initrd. Only the installed OS runs upgrades.
    if 'factory_payload' not in installed:
        helper = destination / 'mkosi.extra/usr/bin/lanrith-age'
        shutil.copyfile(build_tool('lanrith-age'), helper)
        helper.chmod(0o755)

    if 'removable_shim_sha256' in installed['boot']:
        manager = boot_policy.MOK_MANAGER
        require(manager.is_file(), 'The admitted builder lacks the signed MOK enrollment manager.')
        result = subprocess.run(
            [build_tool('sbverify'), '--list', str(manager)],
            check=False,
            capture_output=True,
            timeout=15,
        )
        require(
            result.returncode == 0 and b'image signature issuers:' in result.stdout,
            'MOK enrollment manager signature metadata is unavailable.',
        )
        esp = destination / 'mkosi.extra/efi'
        target = esp / 'EFI/BOOT/mmx64.efi'
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(manager, target)
        owner = destination / 'mkosi.extra/usr/share/lanrith/owner.crt'
        (esp / 'LANRITH.CER').write_bytes(boot_policy.enrollment_certificate(owner))
    result = subprocess.run(
        [
            build_tool('mkosi'),
            '--directory',
            str(destination),
            '--cache-directory',
            str(destination / 'cache'),
            '--cache-only=always',
            'build',
        ],
        check=False,
        stdin=subprocess.DEVNULL,
        timeout=3600,
    )
    require(result.returncode == 0, 'mkosi image assembly failed.')
    normalize_factory_entry(destination)


def _factory_esp(disk: Path) -> tuple[str, list]:
    """Locate the one EFI partition in a staged raw image."""
    table = json.loads(
        subprocess.run(
            [build_tool('sfdisk'), '--json', str(disk)],
            check=True,
            capture_output=True,
            timeout=30,
        ).stdout
    )['partitiontable']
    require(
        table.get('sectorsize', FACTORY_SECTOR_BYTES) == FACTORY_SECTOR_BYTES,
        'Factory image requires 512-byte logical sectors.',
    )
    parts = [
        p
        for p in table['partitions']
        if p['type'].lower() == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
    ]
    require(len(parts) == 1, 'Factory image must have exactly one EFI partition.')
    image = str(disk) + '@@' + str(parts[0]['start'] * FACTORY_SECTOR_BYTES)
    return image, table['partitions']


def install_slot_evidence(destination: Path, disk: Path, update: Path, manifest: dict) -> None:
    """Include the signed update receipt in the disk before sealing the factory payload."""
    certificate = destination / 'mkosi.extra/usr/share/lanrith/owner.crt'
    installed = json.loads((certificate.parent / 'installed.json').read_bytes())
    authenticated = release.authenticated_manifest(
        release.read(update / 'release.json', release.MAX_MANIFEST_BYTES),
        release.read(update / 'release.json.sig', release.MAX_SIGNATURE_BYTES),
        certificate,
        policy=release.ReleasePolicy(
            purpose='update',
            image_id=installed['image_id'],
            expected_configuration=installed['configuration_sha256'],
            expected_version=installed['platform_version'],
        ),
    )
    require(
        authenticated == manifest
        and authenticated['deployment_sequence'] == installed['deployment_sequence']
        and authenticated['image_contract'] == installed['image_contract'],
        'Factory update manifest changed.',
    )
    image, partitions = _factory_esp(disk)
    expected = fallback.slot_identity(manifest)['partitions']['root']
    roots = [
        row
        for row in partitions
        if row['type'].lower() == GUIDS['root']
        and row['uuid'].lower() == expected['uuid']
        and row.get('name') == expected['label']
    ]
    require(len(roots) == 1, 'Factory root slot is ambiguous.')
    number = roots[0]['node'].removeprefix(str(disk))
    require(number.isdecimal(), 'Factory root partition number is invalid.')

    with tempfile.TemporaryDirectory(dir=destination) as temporary:
        for name, filename in fallback.slot_files(int(number)).items():
            entry = '::/EFI/' + filename
            copied = Path(temporary) / filename
            distribution.command('mcopy', '-o', '-i', image, update / name, entry)
            distribution.command('mcopy', '-i', image, entry, copied)
            require(
                copied.read_bytes() == (update / name).read_bytes(),
                'Factory slot evidence differs.',
            )


def normalize_factory_entry(destination: Path) -> None:
    """Use the same stable UKI identity on factory media and installed updates."""
    installed = json.loads(
        (destination / 'mkosi.extra/usr/share/lanrith/installed.json').read_text()
    )
    output = destination / 'output'
    disk = output / f'{installed["image_id"]}_{installed["deployment_sequence"]}.raw'
    image, _ = _factory_esp(disk)
    entries = subprocess.run(
        [build_tool('mdir'), '-b', '-i', image, '::/EFI/Linux/*.efi'],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    ).stdout.splitlines()
    require(
        len(entries) == 1 and entries[0].startswith('::/EFI/Linux/'),
        'Factory ESP has ambiguous UKIs.',
    )
    expected = '::/EFI/Linux/' + installed['uki_name']
    if entries[0] != expected:
        subprocess.run(
            [build_tool('mren'), '-i', image, entries[0], expected], check=True, timeout=30
        )
    # Verify the renamed entry contains exactly the signed split UKI bytes.
    split = output / f'{installed["image_id"]}_{installed["deployment_sequence"]}.efi'
    with tempfile.TemporaryDirectory(prefix='lanrith-esp-check.', dir=destination) as temporary:
        copied = Path(temporary) / 'entry.efi'
        subprocess.run(
            [build_tool('mcopy'), '-i', image, expected, str(copied)], check=True, timeout=30
        )
        require(
            release.file_record(split)['sha256'] == release.file_record(copied)['sha256'],
            'Factory ESP entry differs from the signed split UKI.',
        )
        cert = destination / 'mkosi.extra/usr/share/lanrith/owner.crt'
        if cert.is_file():
            verify_efi_entries(image, cert, installed['boot'], copied)


def verify_efi_entries(image: str, certificate: Path, boot: dict, copied_uki: Path) -> None:
    """Verify the UKI read-back and the selected loader chain on the assembled ESP."""
    verify = [build_tool('sbverify'), '--cert', str(certificate)]
    subprocess.run([*verify, str(copied_uki)], check=True, capture_output=True, timeout=30)
    loader = copied_uki.with_name('esp-loader.efi')

    def copy_entry(entry: str) -> str:
        subprocess.run(
            [build_tool('mcopy'), '-o', '-i', image, '::/' + entry, str(loader)],
            check=True,
            timeout=30,
        )
        return release.file_record(loader)['sha256']

    canonical = copy_entry('EFI/systemd/systemd-bootx64.efi')
    subprocess.run([*verify, str(loader)], check=True, capture_output=True, timeout=30)
    shim = boot.get('removable_shim_sha256')
    require(
        copy_entry('EFI/BOOT/BOOTX64.EFI') == (shim or canonical),
        'Removable EFI loader differs from its selected trust profile.',
    )
    if shim:
        require(
            copy_entry('EFI/BOOT/grubx64.efi') == canonical,
            'Shim second stage differs from signed systemd-boot.',
        )
        require(
            copy_entry('EFI/BOOT/mmx64.efi')
            == release.file_record(boot_policy.MOK_MANAGER)['sha256'],
            'MokManager differs from the admitted builder.',
        )
        require(
            copy_entry('LANRITH.CER')
            == hashlib.sha256(boot_policy.enrollment_certificate(certificate)).hexdigest(),
            'MOK enrollment certificate differs from the owner boot certificate.',
        )


UKI_PCR_INDEX = 11


def measured_policy_digest(uki: Path) -> str:
    """Calculate the initrd policy from the admitted UKI sections with systemd-measure."""
    with tempfile.TemporaryDirectory() as directory, uki.open('rb') as stream:
        args = [
            '/usr/lib/systemd/systemd-measure',
            'calculate',
            '--phase=enter-initrd',
            '--bank=sha256',
            '--json=short',
        ]
        for name, offset, size in measured_boot.measured_layout(stream):
            section = Path(directory) / name[1:].decode('ascii')
            stream.seek(offset)
            with section.open('xb') as output:
                remaining = size
                while remaining:
                    chunk = stream.read(min(remaining, 1024 * 1024))
                    require(chunk, 'Truncated measured UKI section.')
                    output.write(chunk)
                    remaining -= len(chunk)
            args.append(f'--{section.name}={section}')
        result = json.loads(subprocess.check_output(args, timeout=120))
    (entry,) = result['sha256']
    require(
        entry['pcr'] == UKI_PCR_INDEX and entry['phase'] == 'enter-initrd',
        'Unexpected UKI measurement.',
    )
    return measured_boot.policy_digest(bytes.fromhex(entry['hash']))


def verify_update_uki(uki: Path, policy: dict) -> None:
    """Bind a candidate to the measured boot policy before authorizing its manifest."""
    observation = measured_boot.verify(uki, policy, calculate=measured_policy_digest)
    require(observation['signatures'] == 1, 'The UKI authorizes additional TPM unlock phases.')


def update_payload(destination: Path, identity: dict, output: Path) -> dict:
    """Copy the checked steady-update partition artifacts into the release directory."""
    return _payload(destination, identity, output, recovery=False)


def recovery_payload(destination: Path, identity: dict, output: Path) -> dict:
    """Build the recovery payload from the assembled workspace and its release identity."""
    return _payload(destination, identity, output, recovery=True)


def _payload(destination: Path, identity: dict, output: Path, *, recovery: bool) -> dict:
    marker = destination / 'RECOVERY-ASSEMBLY'
    if recovery:
        require(
            marker.is_file()
            and not marker.is_symlink()
            and (
                destination
                / 'mkosi.images/initrd/mkosi.extra/usr/share/lanrith/recovery-console.json'
            ).is_file()
            and not (
                destination / 'mkosi.images/initrd/mkosi.extra/usr/bin/lanrith-factory'
            ).exists(),
            'Recovery export requires a dedicated recovery assembly.',
        )
    else:
        require(
            not marker.exists() and not marker.is_symlink(),
            'A recovery assembly cannot be exported as an update.',
        )
    require(not output.exists(), 'Update output already exists.')
    files = list((destination / 'output').iterdir())
    image_id, sequence = identity['image_id'], identity['deployment_sequence']
    output.mkdir(mode=0o700)
    selected = {}
    disks = [path for path in files if path.name == f'{image_id}_{sequence}.raw']
    require(
        len(disks) == 1 and disks[0].is_file() and not disks[0].is_symlink(),
        'Factory disk is missing.',
    )
    table = json.loads(
        subprocess.run(
            [build_tool('sfdisk'), '--json', str(disks[0])],
            check=True,
            capture_output=True,
            timeout=30,
        ).stdout
    )['partitiontable']['partitions']

    for role, suffix in (
        ('uki', '.efi'),
        ('root', '.root.raw'),
        ('verity', '.verity.raw'),
        ('verity-sig', '.verity-sig.raw'),
    ):
        candidates = [
            path
            for path in files
            if path.name.startswith(f'{image_id}_{sequence}') and path.name.endswith(suffix)
        ]
        require(
            len(candidates) == 1 and candidates[0].is_file() and not candidates[0].is_symlink(),
            'mkosi did not emit exactly one artifact for each update role.',
        )
        source = candidates[0]
        if role == 'uki':
            name = f'{image_id}_{sequence}.efi'
        else:
            parts = [
                part
                for part in table
                if part.get('name') == f'l_{sequence}_{role.replace("-", "_")}'
                and part.get('type', '').lower() == GUIDS[role]
            ]
            require(
                len(parts) == 1 and re.fullmatch(UUID, parts[0].get('uuid', '').lower()),
                'Factory GPT does not identify the emitted partition.',
            )
            require(
                source.stat().st_size == parts[0]['size'] * FACTORY_SECTOR_BYTES,
                'Split artifact size differs from its GPT partition.',
            )
            name = f'{image_id}_{sequence}_{parts[0]["uuid"].lower()}.{role}.raw'
        shutil.copyfile(source, output / name)
        selected[role] = name
    if recovery:
        for role, name in (('disk', disks[0].name), ('initrd', 'initrd.cpio.zst')):
            source = destination / 'output' / name
            require(source.is_file() and not source.is_symlink(), 'Recovery artifact is missing.')
            shutil.copyfile(source, output / name)
            selected[role] = name
    manifest = release.unsigned_manifest(
        output,
        identity=release.ManifestIdentity(
            purpose='recovery' if recovery else 'update',
            version=identity['platform_version'],
            sequence=sequence,
            configuration_sha256=identity['configuration_sha256'],
            image_id=image_id,
        ),
        files=selected,
        image_contract=None
        if recovery
        else json.loads(
            (destination / 'mkosi.extra/usr/share/lanrith/installed.json').read_bytes()
        ).get('image_contract'),
    )
    policy = json.loads((destination / 'mkosi.extra/usr/share/lanrith/installed.json').read_bytes())
    if not recovery and policy.get('tpm_policy'):
        verify_update_uki(output / selected['uki'], policy['tpm_policy'])
    with disks[0].open('rb') as raw:
        for artifact in manifest['artifacts']:
            if artifact['role'] not in GUIDS:
                continue
            part = next(
                p
                for p in table
                if p.get('name') == f'l_{sequence}_{artifact["role"].replace("-", "_")}'
            )
            raw.seek(part['start'] * FACTORY_SECTOR_BYTES)
            remaining = part['size'] * FACTORY_SECTOR_BYTES
            digest = hashlib.sha256()
            while remaining:
                block = raw.read(min(1024 * 1024, remaining))
                require(block, 'Factory disk partition is truncated.')
                digest.update(block)
                remaining -= len(block)
            require(
                digest.hexdigest() == artifact['sha256'],
                'Factory disk differs from its split verified-root payload.',
            )
    (output / 'release.json').write_bytes(release.canonical(manifest))
    return manifest


def _provisioning_disk(
    destination: Path, disk_name: str, target: Path, password: str | None
) -> None:
    """Build the verified bootstrap from a clean neutral tree and public inputs."""
    owner = destination / 'mkosi.extra/usr/share/lanrith'
    installed = json.loads((owner / 'installed.json').read_bytes())
    with tempfile.TemporaryDirectory(prefix='provisioner.', dir=destination) as tmp:
        workspace = Path(tmp)
        payload = workspace / 'payload'
        payload.mkdir()
        bootstrap = {
            name: installed[name]
            for name in (
                'image_id',
                'platform_version',
                'deployment_sequence',
                'boot',
                'uki_name',
                'factory_consoles',
            )
        }
        bootstrap['factory_payload'] = distribution.factory_files(
            destination, payload, disk_name, password
        )
        metadata = workspace / 'mkosi.extra/usr/share/lanrith'
        metadata.mkdir(parents=True)
        (metadata / 'installed.json').write_bytes(release.canonical(bootstrap))
        shutil.copyfile(owner / 'owner.crt', metadata / 'owner.crt')

        loader = workspace / 'mkosi.extra/efi/loader/loader.conf'
        loader.parent.mkdir(parents=True)
        shutil.copyfile(destination / 'mkosi.extra/efi/loader/loader.conf', loader)

        initrd = workspace / 'mkosi.images/initrd'
        initrd.mkdir(parents=True)
        shutil.copyfile(destination / 'mkosi.images/initrd/mkosi.conf', initrd / 'mkosi.conf')
        overlay = initrd / 'mkosi.extra'
        install_factory_runtime(
            overlay,
            policy=(
                destination / 'mkosi.extra/etc/router-policy-agent/runtime/runtime.json'
            ).is_file(),
        )
        trust = overlay / 'etc/verity.d'
        trust.mkdir(parents=True)
        shutil.copyfile(owner / 'owner.crt', trust / 'owner.crt')
        shutil.copy2(build_tool('lanrith-age'), overlay / 'usr/bin/lanrith-age')

        media_id = uuid.uuid4().hex
        for path in (workspace / 'mkosi.machine-id', initrd / 'mkosi.machine-id'):
            path.write_text(media_id + '\n')
        shutil.copytree(destination / 'mkosi.repart', workspace / 'mkosi.repart')
        config = (destination / 'mkosi.conf').read_text()
        config = re.sub(
            r'^KernelCommandLine=.*$',
            'KernelCommandLine=console='
            + installed['boot'].get('console', 'tty0')
            + ' systemd.log_target=journal-or-kmsg',
            config,
            flags=re.MULTILINE,
        )
        (workspace / 'mkosi.conf').write_text(
            config.replace(
                f'OutputDirectory={destination / "output"}',
                f'OutputDirectory={workspace / "output"}',
            ).replace('SignExpectedPcr=yes', 'SignExpectedPcr=no')
        )
        run(workspace)
        image = workspace / 'output' / disk_name
        table = json.loads(distribution.command('sfdisk', '--json', image))['partitiontable']
        roots = [p for p in table['partitions'] if p['type'].lower() == GUIDS['root']]
        require(len(roots) == 1, 'Installer boot root is ambiguous.')
        metadata_bytes = subprocess.check_output(
            [
                build_tool('dump.erofs'),
                '--offset=' + str(roots[0]['start'] * table['sectorsize']),
                '--cat',
                '--path=/usr/share/lanrith/installed.json',
                image,
            ]
        )
        require(metadata_bytes == release.canonical(bootstrap), 'Installer boot metadata differs.')
        distribution.append_partition(image, payload, workspace)
        shutil.move(image, target)


class FactoryExport(NamedTuple):
    """Control private scratch-file reuse and distribution encryption."""

    consume: bool = False
    password: str | None = None


_DEFAULT_FACTORY_EXPORT = FactoryExport()


def factory_payload(
    destination: Path,
    identity: dict,
    update: Path,
    output: Path,
    *,
    export: FactoryExport = _DEFAULT_FACTORY_EXPORT,
) -> dict:
    """Package the factory image with the admitted update payload."""
    require(
        not (destination / 'RECOVERY-ASSEMBLY').exists()
        and not (destination / 'RECOVERY-ASSEMBLY').is_symlink(),
        'A recovery assembly cannot be exported as factory media.',
    )
    require(not output.exists() and not output.is_symlink(), 'Factory output already exists.')
    output.mkdir(mode=0o700)
    value = release.document(release.read(update / 'release.json', 65536))
    files = {item['role']: item['name'] for item in value['artifacts']}
    disk_name = f'{identity["image_id"]}_{identity["deployment_sequence"]}.raw'
    if image_contract.local_recovery(value.get('image_contract', {})):
        install_slot_evidence(destination, destination / 'output' / disk_name, update, value)
    installer_name = 'provisioning.raw'
    _provisioning_disk(destination, disk_name, output / installer_name, export.password)
    for role, name in files.items():
        source = (
            destination
            / 'output'
            / (
                f'{identity["image_id"]}_{identity["deployment_sequence"]}'
                + ('.efi' if role == 'uki' else '.' + role + '.raw')
            )
        )
        if export.consume:
            require(
                release.file_record(source)['sha256']
                == release.file_record(update / name)['sha256'],
                'Factory split data differs from the update payload.',
            )
            shutil.move(source, output / name)
        else:
            shutil.copyfile(update / name, output / name)
    for role, name in (
        ('disk', f'{identity["image_id"]}_{identity["deployment_sequence"]}.raw'),
        ('initrd', 'initrd.cpio.zst'),
    ):
        source = destination / 'output' / name
        require(source.is_file() and not source.is_symlink(), 'Factory artifact is missing.')
        (shutil.move if export.consume else shutil.copyfile)(source, output / name)
        files[role] = name
    files['provisioner'] = installer_name
    value = release.unsigned_manifest(
        output,
        identity=release.ManifestIdentity(
            purpose='factory',
            version=identity['platform_version'],
            sequence=identity['deployment_sequence'],
            configuration_sha256=identity['configuration_sha256'],
            image_id=identity['image_id'],
        ),
        files=files,
        image_contract=value.get('image_contract'),
    )
    (output / 'release.json').write_bytes(release.canonical(value))
    return value
