"""Unselected daemons remain masked when final assembly reapplies presets."""

import json
import os
import runpy
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lanrith.build import assembly as build
from lanrith.build.finalize_image import enabled_socket_units
from lanrith.compiler import render as config


class OptionalActivationTests(unittest.TestCase):
    """Keep unselected services masked when final assembly reapplies systemd presets."""

    def test_pppoe_slot(self) -> None:
        """Start PPP on an optional WAN and require a session only for an online boot."""
        project = Path(__file__).parents[4]
        inventory = runpy.run_path(
            str(project / 'scripts/qualify/credentials/qualify_credential_rotation.py')
        )['inventory']
        unit = 'lanrith-pppoe.service'
        value = config.load(project / 'examples/pppoe.yaml')
        secrets = {key: b'private-slot-fixture-' + key.encode() for key in value['credentials']}

        for required in (False, True):
            with self.subTest(required=required), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                base = directory / 'base.tar'
                base.write_bytes(b'synthetic-assembly-input')
                value['uplink']['required_for_online'] = required

                receipt = build.assembly(
                    value,
                    base,
                    directory / 'work',
                    version='0.1.0',
                    sequence=9,
                    credentials=secrets,
                )
                root = directory / 'work/mkosi.extra'
                units = root / 'usr/lib/systemd/system'
                gate = units / 'boot-complete.target.requires'
                health = json.loads((root / 'usr/share/lanrith/health.json').read_bytes())

                self.assertTrue((units / 'multi-user.target.wants' / unit).is_symlink())
                self.assertTrue((gate / 'lanrith-wan.service').is_symlink())
                self.assertEqual((gate / unit).is_symlink(), required)
                self.assertEqual(unit in health['units'], required)
                self.assertEqual(
                    'systemd-networkd-wait-online.service' in health['units'], required
                )
                self.assertEqual(inventory(root)['readers'], {key: [unit] for key in secrets})
                package = root / 'usr/lib/lanrith/lanrith'
                for module in (
                    'wan_runtime.py',
                    'runtime/network/wan_runtime.py',
                    'contracts/network/wan.py',
                ):
                    self.assertTrue((package / module).is_file())

                private = root / 'usr/lib/lanrith/credentials'
                for key, secret in secrets.items():
                    self.assertNotIn(secret.decode(), str(receipt))
                    copies = {
                        path
                        for path in directory.rglob('*')
                        if not path.is_symlink() and path.is_file() and secret in path.read_bytes()
                    }
                    self.assertEqual(
                        copies, {private / 'core' / key, private / 'native/pppoe-options'}
                    )
                    for path in copies:
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)

    def test_socket_preflight_covers_vendor_links_and_preserves_unmasked_overrides(self) -> None:
        """Socket preflight covers vendor links and preserves unmasked overrides."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            vendor = root / 'usr/lib/systemd/system/sockets.target.wants'
            vendor.mkdir(parents=True)
            for name in (
                'systemd-hostnamed.socket',
                'systemd-networkd.socket',
                'future-api.socket',
            ):
                (vendor / name).symlink_to('../' + name)
            override = root / 'etc/systemd/system/systemd-hostnamed.service'
            override.parent.mkdir(parents=True)
            override.symlink_to('/dev/null')
            runtime = root / 'run/systemd/system'
            runtime.mkdir(parents=True)
            (runtime / 'future-api.socket').symlink_to('/dev/null')
            # /etc takes precedence over a runtime mask and must still be checked.
            (override.parent / 'future-api.socket').write_text(
                '[Socket]\nListenStream=/run/future-api\n'
            )
            # A service-only mask must leave its enabled socket in the native
            # verifier's input, where the real systemd checker rejects it.
            self.assertEqual(
                enabled_socket_units(root),
                ['future-api.socket', 'systemd-hostnamed.socket', 'systemd-networkd.socket'],
            )
            (override.parent / 'systemd-hostnamed.socket').symlink_to('/dev/null')

            self.assertEqual(
                enabled_socket_units(root),
                ['future-api.socket', 'systemd-networkd.socket'],
            )

    @unittest.skipUnless(
        shutil.which('systemctl'), 'Native systemd preset verification needs systemctl.'
    )
    def test_distribution_presets_preserve_only_the_declared_boot_gate(self) -> None:
        """Distribution presets preserve only the declared boot gate."""
        value = config.load(Path(__file__).parents[4] / 'examples/minimal.yaml')
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            base = directory / 'base.tar'
            base.write_bytes(b'synthetic-assembly-input')
            build.assembly(value, base, directory / 'work', version='0.1.0', sequence=9)
            root = directory / 'work/mkosi.extra'
            name = 'systemd-boot-check-no-failures.service'
            (root / 'usr/lib/systemd/system' / name).write_text(
                '[Unit]\nDescription=Synthetic failure gate\n'
                '[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\n'
                'RequiredBy=boot-complete.target\n'
            )
            preset = root / 'usr/lib/systemd/system-preset/90-test.preset'
            preset.parent.mkdir(parents=True)
            preset.write_text('disable ' + name + '\n')
            result = subprocess.run(
                ['/usr/bin/systemctl', '--root', str(root), 'preset-all'],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            required = root / 'usr/lib/systemd/system/boot-complete.target.requires'

            self.assertFalse((required / name).is_symlink())
            self.assertFalse(
                (root / 'etc/systemd/system/boot-complete.target.requires' / name).is_symlink()
            )
            self.assertEqual(
                (required / 'lanrith-health.service').readlink(),
                Path('/usr/lib/systemd/system/lanrith-health.service'),
            )

    @unittest.skipUnless(
        shutil.which('systemctl'), 'Native systemd preset verification needs systemctl.'
    )
    def test_component_units_cannot_be_reenabled_by_package_presets(self) -> None:
        """Component units cannot be reenabled by package presets."""
        names = (
            'discovery-bridge-collector.service',
            'discovery-bridge-publisher.service',
            'discovery-bridge-dns.service',
            'dpdk.service',
            'lanrith-policy-reader.service',
            'chronyd-restricted.service',
            'chrony-wait.service',
            'cron.service',
            'systemd-hostnamed.service',
            'systemd-hostnamed.socket',
            'ssh.socket',
            'sshd@.service',
            'systemd-sysupdate.service',
            'systemd-sysupdate.timer',
            'systemd-sysupdate-reboot.service',
            'systemd-sysupdate-reboot.timer',
            'dpkg-db-backup.service',
            'dpkg-db-backup.timer',
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, text in {
                'usr/share/lanrith/platform-version': '0.1.0\n',
                'usr/lib/os-release': 'ID=debian\n',
                'etc/passwd': 'root:x:0:0:root:/root:/bin/sh\n',
                'usr/lib/systemd/system-preset/90-test.preset': 'enable *\n',
            }.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            units = root / 'usr/lib/systemd/system'
            units.mkdir(parents=True)
            for name in names:
                body = (
                    '[Timer]\nOnCalendar=daily\nPersistent=true\n'
                    if name == 'dpkg-db-backup.timer'
                    else '[Socket]\nListenStream=/run/' + name + '\n'
                    if name.endswith('.socket')
                    else '[Timer]\nOnBootSec=15min\n'
                    if name.endswith('.timer')
                    else '[Service]\nType=oneshot\nExecStart=/bin/true\n'
                )
                target = 'timers.target' if name.endswith('.timer') else 'multi-user.target'
                (units / name).write_text(
                    '[Unit]\nDescription=Synthetic optional unit\n'
                    + body
                    + '[Install]\nWantedBy='
                    + target
                    + '\n'
                )
                link = root / 'etc/systemd/system' / (target + '.wants') / name
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to('/usr/lib/systemd/system/' + name)
            # systemd ships this vendor link; removing package-created /etc
            # enablement does not prevent the socket from starting at boot.
            vendor = units / 'sockets.target.wants/systemd-hostnamed.socket'
            vendor.parent.mkdir()
            vendor.symlink_to('../systemd-hostnamed.socket')
            script = Path(__file__).parents[4] / 'mkosi/base/mkosi.finalize'
            output = root / 'build-output'
            output.mkdir()
            (output / 'lanrith-base.container-pruning.json').write_text(
                '{"schema":1,"removed_bytes":0,"removed_paths":0}\n'
            )
            with (
                mock.patch.dict(os.environ, {'BUILDROOT': str(root), 'OUTPUTDIR': str(output)}),
                mock.patch(
                    'subprocess.run',
                    return_value=subprocess.CompletedProcess([], 0, b'Package: synthetic\n'),
                ),
            ):
                runpy.run_path(str(script), run_name='__main__')
            result = subprocess.run(
                ['/usr/bin/systemctl', '--root', str(root), 'preset-all'],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            for name in names:
                with self.subTest(unit=name):
                    self.assertEqual(
                        (root / 'etc/systemd/system' / name).readlink(), Path('/dev/null')
                    )

                    enabled = subprocess.run(
                        ['/usr/bin/systemctl', '--root', str(root), 'is-enabled', name],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )

                    self.assertEqual(enabled.returncode, 1, enabled.stderr)
                    self.assertEqual(enabled.stdout.strip(), 'masked')
