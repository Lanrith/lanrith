"""Assembly consumes an existing package tree and emits bounded boot policy."""

import ast
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.build import assembly as build
from lanrith.build.executables import build_tool
from lanrith.build.recovery import recovery_failure_build
from lanrith.compiler import render as config
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.boot import early_failure
from tests.support.discovery.declarations import declaration


class AssemblyTests(unittest.TestCase):
    """Check the generated image workspace, service selection and finalizer."""

    def test_discovery_unmasks_its_required_socket_only_when_selected(self) -> None:
        """Unmask the discovery socket only when discovery is enabled."""
        for enabled in (False, True):
            with self.subTest(enabled=enabled), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                base = root / 'base.tar'
                base.write_bytes(b'synthetic-test-input')
                value = declaration()
                value['services']['discovery']['enabled'] = enabled
                build.assembly(value, base, root / 'work', version='0.1.0', sequence=9)
                tree = root / 'work/mkosi.extra'
                units = tree / 'etc/systemd/system'
                for name in (
                    'avahi-daemon.socket',
                    'avahi-daemon.service',
                    'systemd-hostnamed.service',
                ):
                    self.assertFalse((units / name).is_symlink())
                    (units / name).symlink_to('/dev/null')
                networkd = 'systemd-networkd.service'
                (units / networkd).symlink_to('/usr/lib/systemd/system/' + networkd)
                (units / 'dbus-org.freedesktop.network1.service').symlink_to(
                    '/usr/lib/systemd/system/' + networkd
                )
                avahi_target = (
                    '/usr/lib/systemd/system/avahi-daemon.service' if enabled else '/dev/null'
                )

                self.assertEqual(
                    (units / 'dbus-org.freedesktop.Avahi.service').readlink(), Path(avahi_target)
                )
                self.assertEqual(
                    (units / 'dbus-org.freedesktop.hostname1.service').readlink(), Path('/dev/null')
                )
                (units / 'nftables.service').write_text('fixture override')
                subprocess.run(
                    [root / 'work/mkosi.postinst'], env={'BUILDROOT': str(tree)}, check=True
                )

                self.assertFalse((units / networkd).is_symlink())
                self.assertTrue(
                    (
                        tree / 'usr/lib/systemd/system/multi-user.target.wants' / networkd
                    ).is_symlink()
                )
                self.assertEqual((units / 'nftables.service').read_text(), 'fixture override')
                self.assertEqual(
                    (units / 'systemd-hostnamed.service').readlink(), Path('/dev/null')
                )
                self.assertTrue((units / 'dbus-org.freedesktop.network1.service').is_symlink())
                self.assertTrue((units / 'dbus-org.freedesktop.Avahi.service').is_symlink())
                for name in ('avahi-daemon.socket', 'avahi-daemon.service'):
                    self.assertEqual((units / name).is_symlink(), not enabled)
                    if not enabled:
                        self.assertEqual((units / name).readlink(), Path('/dev/null'))

    def test_core_confinement_is_carried_into_assembly_from_any_admitted_base(self) -> None:
        """Core confinement is carried into assembly from any admitted base."""
        project = Path(__file__).resolve().parents[3]
        value = config.load(project / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'older-admitted-base-placeholder')
            build.assembly(value, base, root / 'work', version='0.1.0', sequence=9)
            for unit in (
                'chrony.service',
                'dbus.service',
                'unbound.service',
                'kea-dhcp4-server.service',
            ):
                name = 'etc/systemd/system/' + unit + '.d/30-lanrith-hardening.conf'

                self.assertEqual(
                    (root / 'work/mkosi.extra' / name).read_bytes(),
                    (project / 'mkosi/base/mkosi.extra' / name).read_bytes(),
                )

    def test_initrd_failure_uses_signed_identity_and_fixed_recovery_hold(self) -> None:
        """Initrd failure uses signed identity and fixed recovery hold."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            output = root / 'assembly'
            build.assembly(value, base, output, version='0.1.0', sequence=9)
            initrd = output / 'mkosi.images/initrd/mkosi.extra'
            identity = json.loads((initrd / 'usr/share/lanrith/initrd-failure.json').read_bytes())

            self.assertEqual(
                identity,
                {'image_id': 'lanrith', 'deployment_sequence': 9, 'uki_name': 'lanrith_9.efi'},
            )
            units = initrd / 'usr/lib/systemd/system'

            self.assertIn(
                'OnFailure=lanrith-initrd-failure.service',
                (units / 'lanrith-factory.service').read_text(),
            )
            self.assertIn(
                'ExecStart=/usr/bin/lanrith-factory failed',
                (units / 'lanrith-initrd-failure.service').read_text(),
            )
            self.assertIn(
                'TimeoutStartSec=930s', (units / 'lanrith-initrd-failure.service').read_text()
            )
            self.assertIn(
                'ExecStart=/usr/bin/lanrith-factory emergency',
                (units / 'emergency.service.d/60-lanrith-recovery.conf').read_text(),
            )
            self.assertIn(
                'Description=Hold for independent recovery media',
                (units / 'emergency.service.d/60-lanrith-recovery.conf').read_text(),
            )
            self.assertTrue(
                (initrd / 'usr/lib/lanrith/lanrith/runtime/boot/early_failure.py').is_file()
            )
            self.assertFalse(any(path.suffix in ('.yaml', '.yml') for path in initrd.rglob('*')))

    def test_signed_automatic_timeout_and_manager_cleanup_margin(self) -> None:
        """Allow the signed automatic timeout and the manager's cleanup margin."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic')
            value['hardware']['boot']['fallback_timeout_seconds'] = 120
            build.assembly(value, base, root / 'assembly', version='0.1.0', sequence=9)
            initrd = root / 'assembly/mkosi.images/initrd/mkosi.extra'
            identity = early_failure.failure_identity(
                json.loads((initrd / 'usr/share/lanrith/initrd-failure.json').read_bytes())
            )

            self.assertEqual(identity['fallback_timeout_seconds'], 120)
            unit = initrd / 'usr/lib/systemd/system/lanrith-initrd-failure.service'

            self.assertIn('TimeoutStartSec=150s', unit.read_text())
            for bad in (True, 0, 86401, '900'):
                value['hardware']['boot']['fallback_timeout_seconds'] = bad

                with self.subTest(bad=bad), self.assertRaisesRegex(ReleaseError, 'timeout'):
                    config.normalize(value)
                with self.assertRaisesRegex(ReleaseError, 'timeout'):
                    early_failure.failure_identity({**identity, 'fallback_timeout_seconds': bad})

    def test_failure_console_credential_does_not_enable_root_or_install_yaml(self) -> None:
        """Failure console credential does not enable root or install YAML."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        value['administration']['root_access'] = 'disabled'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            workspace = root / 'assembly'
            build.assembly(value, base, workspace, version='0.1.0', sequence=9)
            secret = root / 'failure.hash'
            secret.write_text('scrypt:32768:8:1:' + '1' * 32 + ':' + '2' * 64 + '\n')
            secret.chmod(0o600)
            with (
                patch.object(recovery_failure_build, 'FAILURE_CONSOLE_BUILD_QUALIFIED', new=True),
                patch.object(
                    recovery_failure_build, 'admitted_bootctl', return_value=b'synthetic-bootctl'
                ),
            ):
                recovery_failure_build.prepare(
                    workspace,
                    credential=secret,
                    tty='ttyS0',
                    layout=recovery_failure_build.FailureImageLayout(base=base, initrd_base=base),
                )
            initrd = workspace / 'mkosi.images/initrd/mkosi.extra'

            self.assertIn(
                'Description=Authenticated initrd recovery console',
                (
                    initrd / 'usr/lib/systemd/system/emergency.service.d/60-lanrith-recovery.conf'
                ).read_text(),
            )
            self.assertTrue((initrd / 'usr/share/lanrith/failure-console.hash').is_file())
            self.assertFalse(
                (workspace / 'mkosi.extra/etc/security/admin.serial-passphrase.hash').exists()
            )
            self.assertFalse(any(path.suffix in ('.yaml', '.yml') for path in initrd.rglob('*')))
            self.assertFalse(
                any(
                    path.suffix in ('.yaml', '.yml')
                    for path in (workspace / 'mkosi.extra').rglob('*')
                )
            )

    def test_contract_and_dormant_pcr_support_are_available_in_runtime_and_initrd(self) -> None:
        """Contract and dormant PCR support are available in runtime and initrd."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            output = root / 'assembly'
            build.assembly(value, base, output, version='0.1.0', sequence=9)
            for overlay in (output / 'mkosi.extra', output / 'mkosi.images/initrd/mkosi.extra'):
                for module in (
                    'contracts/release/image_contract.py',
                    'runtime/boot/early_unlock.py',
                    'runtime/boot/tpm_migration.py',
                    'runtime/boot/measured_boot.py',
                    'runtime/update/security_profile.py',
                ):
                    self.assertTrue((overlay / 'usr/lib/lanrith/lanrith' / module).is_file())

    def test_watchdog_policy_survives_initrd_handover_and_explicit_disable(self) -> None:
        """Watchdog policy survives initrd handover and explicit disable."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            for mode in ('auto', 'required', 'disabled'):
                value['hardware']['watchdog'] = {
                    'mode': mode,
                    'device': '/dev/watchdog1',
                    'timeout_seconds': 90,
                }
                build.assembly(value, base, root / mode, version='0.1.0', sequence=9)
                relative = 'usr/lib/systemd/system.conf.d/60-lanrith-watchdog.conf'

                main = (root / mode / 'mkosi.extra' / relative).read_text()
                initrd = (root / mode / 'mkosi.images/initrd/mkosi.extra' / relative).read_text()

                self.assertEqual(main, initrd)
                self.assertIn('WatchdogDevice=/dev/watchdog1\n', main)
                self.assertIn(
                    'RuntimeWatchdogSec=' + ('off' if mode == 'disabled' else '90s') + '\n', main
                )

                installed = json.loads(
                    (root / mode / 'mkosi.extra/usr/share/lanrith/installed.json').read_bytes()
                )

                self.assertEqual(installed['watchdog']['mode'], mode)

    def test_selected_serial_administration_activates_its_recovery_guarded_watchdog(self) -> None:
        """Enable the recovery-guarded watchdog for the selected serial console."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            build.assembly(value, base, root / 'disabled', version='0.1.0', sequence=9)
            unit = 'lanrith-serial-idle-watchdog.service'

            self.assertFalse((root / 'disabled/mkosi.extra/etc/systemd/system' / unit).is_symlink())
            value['administration']['serial'] = {'enabled': True, 'tty': 'ttyS0'}
            provision = root / 'serial.hash'
            provision.write_text('scrypt:32768:8:1:' + '1' * 32 + ':' + '2' * 64 + '\n')
            provision.chmod(0o600)
            build.assembly(
                value, base, root / 'enabled', version='0.1.0', sequence=10, serial_hash=provision
            )
            overlay = root / 'enabled/mkosi.extra'

            self.assertEqual(
                (overlay / 'usr/lib/systemd/system/multi-user.target.wants' / unit).readlink(),
                Path('/usr/lib/systemd/system') / unit,
            )
            self.assertIn(
                unit, (overlay / 'usr/lib/systemd/system/lanrith-health.service').read_text()
            )
            self.assertIn(
                'After=lanrith-recovery-key.service',
                (overlay / 'usr/lib/systemd/system' / unit).read_text(),
            )

    def test_serial_login_sets_the_selected_uart_speed(self) -> None:
        """Configure serial login at the declared UART speed."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            provision = root / 'serial.hash'
            provision.write_text('scrypt:32768:8:1:' + '1' * 32 + ':' + '2' * 64 + '\n')
            provision.chmod(0o600)
            for tty, console, enabled, baud in (
                ('ttyUSB2', 'tty0', True, 115200),
                ('ttyS2', 'ttyS2,57600n8', True, 57600),
                ('hvc0', 'tty0', True, None),
                ('ttyS0', 'tty0', False, None),
            ):
                with self.subTest(tty=tty, enabled=enabled):
                    value['hardware']['boot'] = {'console': console, 'recovery_console': 'ttyS0'}
                    value['administration']['serial'] = {'enabled': enabled, 'tty': tty}
                    work = root / tty
                    build.assembly(
                        value,
                        base,
                        work,
                        version='0.1.0',
                        sequence=9,
                        serial_hash=provision if enabled else None,
                    )
                    units = work / 'mkosi.extra/etc/systemd/system'
                    for template in ('getty@', 'serial-getty@'):
                        notice = (
                            units / (template + '.service.d/15-lanrith-notice.conf')
                        ).read_text()

                        self.assertIn(
                            'ConditionPathExists=/var/lib/lanrith/recovery-key-verified', notice
                        )
                        self.assertIn('StandardInput=null', notice)
                        self.assertIn('use SSH on the management network', notice)
                        self.assertEqual('or the serial port ' + tty in notice, enabled)
                    override = units / ('serial-getty@' + tty + '.service.d/15-lanrith-notice.conf')

                    self.assertEqual(override.is_symlink(), enabled)
                    if enabled:
                        self.assertEqual(override.readlink(), Path('/dev/null'))
                    supervision = list(units.glob('*/18-lanrith-supervision.conf'))
                    if enabled:
                        self.assertEqual(
                            supervision, [override.with_name('18-lanrith-supervision.conf')]
                        )

                        guard = supervision[0].read_text()

                        self.assertIn('BindsTo=lanrith-serial-idle-watchdog.service', guard)
                        self.assertIn('After=lanrith-serial-idle-watchdog.service', guard)
                        self.assertIn(' --wait-for-supervision', guard)
                    else:
                        self.assertFalse(supervision)
                    lines = list(units.glob('*/20-lanrith-line.conf'))
                    if baud is None:
                        self.assertEqual(lines, [])
                    else:
                        self.assertEqual(
                            lines,
                            [units / ('serial-getty@' + tty + '.service.d/20-lanrith-line.conf')],
                        )

                        text = lines[0].read_text()

                        self.assertIn('ExecStart=\nExecStart=-/sbin/agetty ', text)
                        self.assertIn(f'--8bits --local-line {baud} - ', text)
                        self.assertNotIn('--keep-baud', text)

    def test_root_access_policy_is_embedded_in_finalizer_not_read_from_owner_yaml(self) -> None:
        """The finalizer receives the selected policy without shipping the owner's YAML."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        value['administration']['root_access'] = 'disabled'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            build.assembly(value, base, root / 'rootless', version='0.1.0', sequence=11)
            workspace = root / 'rootless'
            finalizer = (workspace / 'mkosi.finalize').read_text()
            entry_point = ast.parse(finalizer).body[-1]
            expected_guard = ast.parse("__name__ == '__main__'", mode='eval').body
            self.assertIsInstance(entry_point, ast.If)
            self.assertEqual(ast.dump(entry_point.test), ast.dump(expected_guard))

            (statement,) = entry_point.body
            self.assertIsInstance(statement, ast.Expr)
            call = statement.value
            self.assertIsInstance(call, ast.Call)
            self.assertEqual(call.func.id, 'finalize_image')
            self.assertEqual(ast.literal_eval(call.args[3]), 'disabled')
            self.assertIn('apply_root_access(root, username, root_access)', finalizer)
            self.assertFalse(
                any(
                    path.suffix in ('.yaml', '.yml')
                    for path in (workspace / 'mkosi.extra').rglob('*')
                )
            )
            self.assertFalse((workspace / 'mkosi.extra/etc/sudoers.d/60-lanrith').exists())

    def test_esp_is_read_only_and_non_executable_outside_admitted_mutations(self) -> None:
        """ESP is read-only and non executable outside admitted mutations."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            workspace = root / 'work'
            build.assembly(value, base, workspace, version='0.1.0', sequence=12)
            state = workspace / 'mkosi.extra/etc/systemd/system/var.mount.d/10-lanrith-state.conf'

            self.assertEqual(state.read_text(), '[Mount]\nOptions=nodev,nosuid,noexec\n')
            for mount in ('efi', 'boot'):
                policy = (
                    workspace
                    / f'mkosi.extra/etc/systemd/system/{mount}.mount.d/10-lanrith-read-only.conf'
                )

                self.assertEqual(
                    policy.read_text(), '[Mount]\nOptions=umask=0077,ro,nodev,nosuid,noexec\n'
                )
            blessing = (
                workspace
                / 'mkosi.extra/etc/systemd/system/systemd-bless-boot.service.d/10-lanrith-esp.conf'
            )

            self.assertEqual(
                blessing.read_text(),
                '[Service]\nExecStart=\nExecStart=/usr/bin/lanrith-runtime bless\n',
            )
            seed = (
                workspace / 'mkosi.extra/etc/systemd/system/'
                'systemd-boot-random-seed.service.d/10-lanrith-esp.conf'
            )

            self.assertEqual(
                seed.read_text(),
                '[Service]\nExecStart=\nExecStart=/usr/bin/lanrith-runtime refresh-boot-seed\n',
            )

    @unittest.skipUnless(
        shutil.which('mkosi'), 'Run in the matching mkosi builder for native configuration checks.'
    )
    def test_pinned_mkosi_accepts_root_and_initrd_configuration(self) -> None:
        """Pinned mkosi accepts root and initrd configuration."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-summary-input')
            build.assembly(value, base, root / 'work', version='0.1.0', sequence=9)
            result = subprocess.run(
                [build_tool('mkosi'), '--directory', str(root / 'work'), 'summary'],
                check=False,
                capture_output=True,
            )

            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(result.stderr, b'')

    def test_successive_deployments_have_distinct_signature_partition_identities(self) -> None:
        """Successive deployments have distinct signature partition identities."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            identities = []
            for sequence in (9, 10):
                workspace = root / str(sequence)
                build.assembly(value, base, workspace, version='0.1.0', sequence=sequence)
                lines = (workspace / 'mkosi.repart/10-verity-sig.conf').read_text().splitlines()
                identities.append(next(line for line in lines if line.startswith('UUID=')))
            self.assertNotEqual(*identities)

    def test_offline_configuration_only_assembly(self) -> None:
        """Assemble the image offline from the selected configuration."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            workspace = root / 'work'
            identity = build.assembly(value, base, workspace, version='0.1.0', sequence=9)
            text = (workspace / 'mkosi.conf').read_text()

            self.assertNotIn('Packages=', text)
            self.assertNotIn('Script=', text)
            self.assertIn('BaseTrees=', text)
            self.assertEqual(
                (workspace / 'mkosi.machine-id').read_text().strip(),
                value['hardware']['machine_id'],
            )
            self.assertEqual(
                (workspace / 'mkosi.images/initrd/mkosi.extra/etc/machine-id').read_text(),
                (workspace / 'mkosi.extra/etc/machine-id').read_text(),
            )
            self.assertEqual(
                (workspace / 'mkosi.images/initrd/mkosi.machine-id').read_text(),
                (workspace / 'mkosi.machine-id').read_text(),
            )
            self.assertNotIn(
                '[Distribution]', (workspace / 'mkosi.images/initrd/mkosi.conf').read_text()
            )
            self.assertEqual(
                (workspace / 'mkosi.extra/etc/systemd/system/systemd-repart.service').readlink(),
                Path('/dev/null'),
            )
            self.assertEqual(identity['deployment_sequence'], 9)
            self.assertTrue(
                (
                    workspace / 'mkosi.extra/usr/lib/systemd/system/'
                    'boot-complete.target.requires/lanrith-health.service'
                ).is_symlink()
            )
            initrd_units = workspace / 'mkosi.images/initrd/mkosi.extra/usr/lib/systemd/system'
            boundary = (
                initrd_units / 'initrd-switch-root.service.d/60-lanrith-provisioning.conf'
            ).read_text()

            self.assertIn('Requires=lanrith-factory.service\n', boundary)
            self.assertIn('After=lanrith-factory.service\n', boundary)

            early = (initrd_units / 'initrd.target.d/60-lanrith-provisioning.conf').read_text()

            self.assertIn('Requires=lanrith-factory.service\n', early)
            self.assertIn('After=lanrith-factory.service\n', early)

            provision = (initrd_units / 'lanrith-factory.service').read_text()

            self.assertIn('OnFailureJobMode=isolate\n', provision)
            self.assertIn('RemainAfterExit=yes\n', provision)
            self.assertIn('systemd-pcrphase-initrd.service', provision)
            with self.assertRaises(ReleaseError):
                build.assembly(value, base, workspace, version='0.1.0', sequence=10)

    def test_monitor_boot_with_serial_recovery_provisions_on_both_without_a_tty_start_dependency(
        self,
    ) -> None:
        """Provision both console paths without adding a terminal startup dependency."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        value['hardware']['boot'] = {'console': 'tty0', 'recovery_console': 'ttyS2'}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            workspace = root / 'work'
            build.assembly(value, base, workspace, version='0.1.0', sequence=9)
            overlay = workspace / 'mkosi.extra'
            installed = json.loads((overlay / 'usr/share/lanrith/installed.json').read_text())

            self.assertEqual(
                installed['factory_consoles'],
                [{'tty': 'tty1', 'baud': None}, {'tty': 'ttyS2', 'baud': 115200}],
            )
            for tree, name in (
                (overlay, 'lanrith-recovery-key.service'),
                (workspace / 'mkosi.images/initrd/mkosi.extra', 'lanrith-factory.service'),
            ):
                unit = (tree / 'usr/lib/systemd/system' / name).read_text()

                self.assertIn('StandardInput=null\n', unit)
                self.assertNotIn('TTYPath=', unit)
                self.assertTrue(
                    (tree / 'usr/lib/lanrith/lanrith/runtime/factory/factory_console.py').is_file()
                )
            for getty in ('getty@tty1', 'serial-getty@ttyS2'):
                text = (
                    overlay / 'etc/systemd/system' / (getty + '.service.d/10-recovery-gate.conf')
                ).read_text()

                self.assertIn('After=lanrith-recovery-key.service\n', text)
                self.assertIn('ConditionPathExists=/var/lib/lanrith/recovery-key-verified\n', text)

    def test_missing_declared_integrations_fail_before_mkosi(self) -> None:
        """Missing declared integrations fail before mkosi."""
        value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
        value['extensions'] = ['policy']
        value['services']['policy'] = {'enabled': True, 'configuration': 'policy'}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')

            with self.assertRaises(ReleaseError):
                build.assembly(value, base, root / 'work', version='0.1.0', sequence=9)
