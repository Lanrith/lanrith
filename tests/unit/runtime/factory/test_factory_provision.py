"""Factory startup, disk selection and installation with disposable ordinary files."""

import io
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
from subprocess import CompletedProcess
from typing import Unpack
from unittest.mock import MagicMock, Mock, call, patch

from lanrith.contracts.process import RunOptions
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.boot import measured_boot
from lanrith.runtime.factory import deadline, installer
from tests.support.legacy import early_unlock, factory


class BootPathTests(unittest.TestCase):
    """Resolve the factory boot path using partitions from the verified disk."""

    def test_secure_boot_failure_stops_before_disks_and_explains_the_hold(self) -> None:
        """Only the emergency diagnostic should run after firmware policy fails."""
        with (
            patch.object(installer.os, 'geteuid', return_value=0),
            patch.object(installer, 'read', return_value=b'{"boot":{"secure_boot":true}}'),
            patch.object(installer, 'secure_boot', side_effect=ReleaseError('disabled')),
            patch.object(installer, 'verified_root') as disk,
            patch.object(installer, 'command') as command,
            patch.object(installer.sys, 'stdout', new_callable=io.StringIO) as output,
        ):
            with self.assertRaises(ReleaseError):
                installer.provision()
            result = installer.main(['explain-stop'])

        self.assertEqual(result, 0)
        self.assertIn('Enable Secure Boot', output.getvalue())
        disk.assert_not_called()
        command.assert_not_called()

    def test_unrelated_emergency_does_not_blame_secure_boot(self) -> None:
        """Keep other failure messages distinct from firmware policy failures."""
        with (
            patch.object(installer, 'secure_boot'),
            patch.object(installer.sys, 'stdout', new_callable=io.StringIO) as output,
        ):
            installer.main(['explain-stop'])

        self.assertIn('installer stopped', output.getvalue())
        self.assertNotIn('Enable Secure Boot', output.getvalue())

    def test_boot_uses_only_partitions_of_the_verified_disk(self) -> None:
        """Boot uses only partitions of the verified disk."""
        internal = {'name': '/dev/internal', 'type': 'disk', 'tran': 'sata'}
        usb = {'name': '/dev/installer', 'type': 'disk', 'tran': 'usb'}
        payload = {
            'name': '/dev/installer1',
            'type': 'part',
            'pkname': usb['name'],
            'partlabel': 'lanrith-factory-media',
        }
        profile = {'boot': {}, 'storage': {}, 'tpm_policy': {}}

        def check_boot_source(boot: dict, children: list[dict], branch: str) -> None:
            def inspect(args: Sequence[str | Path]) -> str:
                if args[0] == 'udevadm':
                    return ''
                self.assertEqual(args[-1], boot['name'])
                inventory = [internal, {**usb, 'children': children}]
                return json.dumps(
                    {'blockdevices': [row for row in inventory if row['name'] == args[-1]]}
                )

            with (
                self.subTest(children=len(children), branch=branch),
                patch.object(installer.os, 'geteuid', return_value=0),
                patch.object(installer, 'secure_boot'),
                patch.object(installer, 'verified_root', return_value=(boot['name'], {2, 3})),
                patch.object(installer, 'command', side_effect=inspect),
                patch.object(installer, 'read', return_value=json.dumps(profile)),
                patch.object(installer, 'Consoles') as consoles,
                patch.object(installer, 'install_media') as install,
            ):
                if branch == 'install':
                    installer.provision()
                    install.assert_called_once_with(
                        profile,
                        boot['name'],
                        [payload],
                        consoles.return_value.__enter__.return_value,
                    )
                else:
                    with self.assertRaisesRegex(ReleaseError, 'single verified boot disk'):
                        installer.provision()
                    install.assert_not_called()
                    consoles.assert_not_called()

        for boot, children, branch in (
            (internal, [payload], 'fail'),
            (usb, [payload], 'install'),
            (usb, [], 'fail'),
            (usb, [payload, dict(payload)], 'fail'),
        ):
            check_boot_source(boot, children, branch)

    def test_expired_console_has_an_independent_deadline_and_restores_the_handler(self) -> None:
        """Expired console has an independent deadline and restores the handler."""
        previous = signal.getsignal(signal.SIGALRM)

        with (
            patch.object(deadline, 'OPERATOR_SECONDS', 0.02),
            self.assertRaisesRegex(ReleaseError, 'Reboot to retry'),
            deadline.input_deadline(),
        ):
            time.sleep(3)
        self.assertEqual(signal.getsignal(signal.SIGALRM), previous)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))

    def test_enrollment_and_first_partition_creation_get_their_own_grants(self) -> None:
        """Grant separate deadlines for enrollment and the first partition creation."""
        console = MagicMock()
        with (
            patch.object(factory.os, 'geteuid', return_value=0),
            patch.object(factory, 'Consoles', return_value=nullcontext(console)),
            patch.object(factory, 'extend_startup') as extend,
            patch.object(factory, 'command'),
        ):
            factory.recovery({'boot': {}}, root='/sysroot')
            console.private.assert_called_once()

            self.assertEqual(
                extend.call_args_list, [call(factory.OPERATOR_SECONDS), call(factory.BOOT_SECONDS)]
            )

    def test_manager_receives_relative_grants_and_ready_on_its_socket(self) -> None:
        """Deliver relative deadline grants and readiness through the manager socket."""
        with (
            tempfile.TemporaryDirectory() as directory,
            socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as manager,
        ):
            address = str(Path(directory) / 'notify')
            manager.bind(address)
            manager.settimeout(1)
            with patch.dict(os.environ, {'NOTIFY_SOCKET': address}):
                factory.extend_startup(120)

                self.assertEqual(manager.recv(128), b'EXTEND_TIMEOUT_USEC=180000000')
                deadline.notify_manager('READY=1')

                self.assertEqual(manager.recv(128), b'READY=1')


class WritableZoneTests(unittest.TestCase):
    """Exercise the factory's writable-zone seed against an offline target root."""

    @unittest.skipUnless(shutil.which('systemd-tmpfiles'), 'Needs systemd-tmpfiles.')
    def test_installs_dns_zone_seeds_from_the_mounted_root(self) -> None:
        """Read both the explicit tmpfiles rules and the copy source from the target."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            seeds = root / 'usr/share/lanrith/provisioning'
            seeds.mkdir(parents=True)
            (root / 'var').mkdir()
            (seeds / 'example.zone').write_text('synthetic initial zone\n')
            (seeds / 'dns-zones.conf').write_text(
                'd /var/cache/bind 0770 - - -\n'
                'C /var/cache/bind/example.zone 0640 - - - '
                '/usr/share/lanrith/provisioning/example.zone\n'
            )

            def run(args: Sequence[str | Path]) -> str:
                if args[0] == 'systemd-tmpfiles':
                    subprocess.run(args, check=True, capture_output=True)
                return ''

            with patch.object(installer, 'SYSROOT', root), patch.object(installer, 'command', run):
                installer.finish_state(
                    {'state_directory': '/var/lib/lanrith'},
                    '/dev/unused',
                    root / 'key',
                    retire_password=False,
                )

            self.assertEqual(
                (root / 'var/cache/bind/example.zone').read_bytes(),
                (seeds / 'example.zone').read_bytes(),
            )
            self.assertTrue((root / 'var/lib/lanrith/provisioned-v3').is_file())


class PowerLossError(Exception):
    """Signal power loss in the disposable factory installation fixture."""


class MediaTests(unittest.TestCase):
    """Exercise interrupted factory copies, reconfirmation and final media verification."""

    def setUp(self) -> None:
        """Lay out synthetic release artifacts, target media and partition observations."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        release = self.root / 'release'
        self.enterContext(
            patch.object(
                installer.boot_default, 'DEFAULT_VARIABLE', self.root / 'LoaderEntryDefault-test'
            )
        )
        release.mkdir()
        self.raw = release / 'synthetic.raw'
        self.raw.write_bytes(b'abcd' * (256 * 1024))
        self.disk = self.root / 'target'
        self.disk.write_bytes(b'original target')
        self.media = [{'pkname': '/dev/installer', 'name': '/dev/payload'}]
        self.profile = {
            'image_id': 'router',
            'boot': {},
            'certificate': '/synthetic.crt',
            'platform_version': '0.1.0',
            'deployment_sequence': 1,
            'configuration_sha256': 'a' * 64,
            'tpm_policy': early_unlock.policy(b'public'),
        }
        self.manifest = {
            **self.profile,
            'artifacts': [
                {'role': role, 'name': 'router_1_' + role + '.part', 'size': 1}
                for role in ('root', 'verity', 'uki')
            ]
            + [{'role': 'disk', 'name': self.raw.name, 'size': self.raw.stat().st_size}],
        }
        self.console = Mock()
        self.console.private.side_effect = lambda action: action()
        self.events = []
        self.failure = None
        self.elapsed = 0
        self.deadline = 300
        self.state_writer = patch.object(installer, 'provision_state').start()
        self.addCleanup(patch.stopall)

    def advance(self, seconds: float) -> None:
        """Advance the simulated clock and verify the current phase remains within its grant."""
        self.elapsed += seconds
        self.assertLess(self.elapsed, self.deadline, 'manager would have killed the current phase')

    def grant(self, message: str) -> None:
        """Extend the simulated manager deadline by the granted interval."""
        self.assertTrue(message.startswith('EXTEND_TIMEOUT_USEC='))
        seconds = int(message.split('=')[1]) // 1_000_000
        self.deadline = max(self.deadline, self.elapsed + seconds)
        self.events.append(('grant', seconds))

    def authenticate(
        self,
        _payload: Path,
        _certificate: Path,
        *,
        before_hashing: Callable[[int], None],
        **_kwargs: object,
    ) -> dict:
        """Authenticate the fixture manifest and report the bytes scheduled for hashing."""
        self.events.append('authenticate')
        before_hashing(sum(row['size'] for row in self.manifest['artifacts']))
        return self.manifest

    def confirm(self, *_: object) -> str:
        """Simulate operator confirmation after advancing the selection clock."""
        self.events.append('select-and-confirm')
        self.advance(899)
        return str(self.disk)

    def command(self, args: Sequence[str | Path], timeout: int = 30) -> None:
        """Record provisioning commands and provide their fixture results."""
        name = args[0]
        self.events.append(name)
        if name == 'tpm2_pcrread':
            self.assertEqual(args[1:4], ['-T', 'device:/dev/tpmrm0', '-o'])
            self.assertEqual(args[-1], 'sha256:7,11,15')
            if self.failure == 'missing-tpm':
                msg = 'TPM device unavailable'
                raise ReleaseError(msg)
            Path(args[4]).write_bytes(bytes(64 if self.failure == 'missing-pcr' else 96))
        elif name in ('dd', 'cmp'):
            # Model a device using nearly the full per-command budget, then
            # perform the real copy or comparison on disposable ordinary files.
            self.assertEqual(self.events[-2], ('grant', timeout + 60))
            self.advance(timeout - 1)
            if name == 'dd' and self.failure == name:
                self.disk.write_bytes(self.raw.read_bytes()[:64])
                msg = 'Synthetic copy interruption'
                raise ReleaseError(msg)
            if name == 'cmp' and self.failure == name:
                self.disk.write_bytes(b'synthetic read-back mismatch')
            result = subprocess.run(args, check=False, capture_output=True, timeout=timeout)
            if result.returncode:
                msg = 'Synthetic I/O failure'
                raise ReleaseError(msg)
        elif name == 'systemctl':
            self.assertEqual(args, ['systemctl', '--force', 'poweroff'])
            raise PowerLossError
        else:
            self.assertIn(name, ('mount', 'umount', 'sfdisk', 'sync'))

    def install(self) -> None:
        """Run the installer against the fixture disk and simulated deadline manager."""
        self.deadline = self.elapsed + 300
        ordinary_directory = tempfile.TemporaryDirectory

        def directory(*, prefix: str, **_paths: str | Path | None) -> AbstractContextManager[str]:
            if prefix == 'lanrith-media.':
                return nullcontext(str(self.root))
            return ordinary_directory(prefix=prefix, dir=self.root)

        with (
            patch.object(installer.tempfile, 'TemporaryDirectory', side_effect=directory),
            patch.object(installer, 'verify', side_effect=self.authenticate),
            patch.object(measured_boot, 'verify'),
            patch.object(installer, 'command', side_effect=self.command),
            patch.object(deadline, 'notify_manager', side_effect=self.grant),
            patch.object(installer, 'target', side_effect=self.confirm),
        ):
            installer.install_media(self.profile, '/dev/installer', self.media, self.console)

    def test_interrupted_copy_requires_fresh_verification_and_confirmation_then_readback(
        self,
    ) -> None:
        """Interrupted copy requires fresh verification and confirmation then readback."""
        self.failure = 'dd'

        with self.assertRaisesRegex(ReleaseError, 'interruption'):
            self.install()
        self.assertEqual(self.disk.stat().st_size, 64)
        self.assertNotIn('systemctl', self.events)
        self.failure = None

        with self.assertRaises(PowerLossError):
            self.install()
        self.assertEqual(self.disk.read_bytes(), self.raw.read_bytes())
        self.assertEqual(
            [event for event in self.events if isinstance(event, str)],
            [
                'mount',
                'authenticate',
                'tpm2_pcrread',
                'select-and-confirm',
                'dd',
                'umount',
                'mount',
                'authenticate',
                'tpm2_pcrread',
                'select-and-confirm',
                'dd',
                'cmp',
                'sfdisk',
                'umount',
                'sync',
                'systemctl',
            ],
        )

    @unittest.skipUnless(shutil.which('pv'), 'rate-limited source requires pv')
    def test_rate_limited_source_completes_copy_readback_and_poweroff(self) -> None:
        """Complete installation, readback and poweroff with a rate-limited source."""
        run = subprocess.run

        def throttle(args: Sequence[str | Path], **options: Unpack[RunOptions]) -> CompletedProcess:
            if args[0] == 'dd':
                self.assertEqual(args[1], 'if=' + str(self.raw))
                args = [args[0], *args[2:]]
            else:
                self.assertEqual(args[0], 'cmp')
                self.assertEqual(args[-2], str(self.raw))
                args = [*args[:-2], '-', args[-1]]
            with subprocess.Popen(
                ['/usr/bin/pv', '--quiet', '--rate-limit', '1M', str(self.raw)],
                stdout=subprocess.PIPE,
            ) as source:
                result = run(args, stdin=source.stdout, **options)
                self.assertEqual(source.wait(timeout=5), 0)
                return result

        with (
            patch.object(subprocess, 'run', side_effect=throttle),
            self.assertRaises(PowerLossError),
        ):
            self.install()
        self.assertEqual(self.disk.read_bytes(), self.raw.read_bytes())
        self.assertEqual(self.events[-3:], ['umount', 'sync', 'systemctl'])

    def test_failed_readback_prohibits_relocation_and_poweroff(self) -> None:
        """Stop before relocation or poweroff after a readback failure."""
        self.failure = 'cmp'

        with self.assertRaisesRegex(ReleaseError, 'I/O failure'):
            self.install()
        for action in ('sfdisk', 'sync', 'systemctl'):
            self.assertNotIn(action, self.events)

    def test_missing_tpm_or_bank_preserves_original_target_before_selection(self) -> None:
        """Missing TPM or bank preserves original target before selection."""
        for failure in ('missing-tpm', 'missing-pcr'):
            self.failure = failure

            with self.subTest(failure=failure), self.assertRaises(ReleaseError):
                self.install()
            self.assertNotIn('select-and-confirm', self.events)
            self.assertEqual(self.disk.read_bytes(), b'original target')

    def test_manual_profile_does_not_require_tpm_capabilities(self) -> None:
        """Manual profile does not require TPM capabilities."""
        del self.profile['tpm_policy']
        self.profile['boot']['tpm'] = 'disabled'

        with (
            patch.object(installer, 'provision_state') as provision_state,
            self.assertRaises(PowerLossError),
        ):
            self.install()
        provision_state.assert_called_once_with(self.profile, str(self.disk))

        self.assertNotIn('tpm2_pcrread', self.events)
