"""Operator authority and image-specific completion/fallback controls."""

import io
import json
import os
import socket
import struct
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Never
from unittest.mock import patch

from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.contracts.release import release
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.boot.boot_health import LocalRequirementError
from lanrith.runtime.credentials import credential_operation
from lanrith.runtime.factory import factory
from lanrith.runtime.update import image_operation as operation
from lanrith.runtime.update import operations as runtime


def minimal() -> dict:
    """Load the repository's minimal router declaration for the update fixture."""
    return config.load(Path(__file__).resolve().parents[4] / 'examples/minimal.yaml')


class OperatorTests(unittest.TestCase):
    """Check operator authority and the image-specific promotion and fallback controls."""

    def test_recovery_status_reports_bindings_without_exposing_luks_tokens(self) -> None:
        """Expose recovery bindings in status while keeping LUKS tokens private."""
        uuid = 'aaaaaaaa-1234-1234-1234-123456789abc'
        rows = [
            {'device': '/dev/vda1', 'type': 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b', 'uuid': uuid},
            {
                'device': '/dev/vda8',
                'type': factory.VAR_GUID,
                'uuid': 'b' * 8 + '-1234-1234-1234-123456789abc',
            },
        ]
        with (
            patch.object(
                factory,
                'state_metadata',
                return_value=('/dev/vda', '/dev/vda8', {'tokens': 'never-return-this'}),
            ),
            patch.object(operation.update, 'geometry', return_value=rows),
            patch.object(operation.update, 'command', return_value=uuid),
            patch.object(Path, 'glob', return_value=[Path('/dev/disk/by-id/synthetic-disk')]),
            patch.object(Path, 'resolve', return_value=Path('/dev/vda')),
        ):
            result = operation.recovery_information({'machine_id': 'a' * 32})

        self.assertEqual(result['state_uuid'], uuid)
        self.assertEqual(result['disk_by_ids'], ['/dev/disk/by-id/synthetic-disk'])
        self.assertNotIn('never-return-this', json.dumps(result))

    def setUp(self) -> None:
        """Isolate image operation state for each operator request."""
        environment = patch.dict(os.environ, {'INVOCATION_ID': 'd' * 32})
        environment.start()
        self.addCleanup(environment.stop)
        intent = patch.object(operation, 'load_promotion', return_value=None)
        intent.start()
        self.addCleanup(intent.stop)
        prune = patch.object(operation, 'prune_inbox')
        prune.start()
        self.addCleanup(prune.stop)

    def fixture(self) -> tuple:
        """Construct the installed image identity and candidate operation fixture."""
        value = {
            'image_id': 'lanrith',
            'update_image_id': 'lanrith',
            'deployment_sequence': 10,
            'configuration_sha256': 'a' * 64,
            'uki_name': 'lanrith_10.efi',
            'operator': 'admin',
        }
        candidate = operation.identity(
            {
                **value,
                'deployment_sequence': 11,
                'uki_name': 'lanrith_11.efi',
                'configuration_sha256': 'b' * 64,
            }
        )
        record = {
            'schema': 1,
            'digest': 'c' * 64,
            'phase': 'rebooting',
            'candidate': candidate,
            'fallback': operation.identity(value),
            'error': None,
            'executor_id': 'd' * 32,
        }
        return value, record

    def test_only_fixed_digest_and_status_requests_are_accepted(self) -> None:
        """Only fixed digest and status requests are accepted."""
        for value in (
            {'schema': 1, 'action': 'status'},
            {'schema': 1, 'action': 'trigger', 'digest': 'a' * 64},
        ):
            self.assertEqual(operation.request(release.canonical(value)), value)
        bad = [b'', b'{}', b'{}\n' * 2, b'x' * 513, b'{"schema":1,"schema":1,"action":"status"}\n']
        bad.extend(
            release.canonical({'schema': 1, 'action': 'trigger', 'digest': selected})
            for selected in (
                '/outside/bundle',
                '../escape',
                'a' * 63,
                'A' * 64,
                'a' * 64 + '\n',
                None,
                [],
                1,
            )
        )
        bad.extend(
            release.canonical({'schema': 1, 'action': action})
            for action in (
                'accept',
                'reboot',
                'recovery',
                'command',
                'configure',
                'stage',
                'evidence',
            )
        )
        bad.append(release.canonical({'schema': 1, 'action': 'status', 'path': '/private'}))
        bad.append(release.canonical({'schema': True, 'action': 'status'}))
        for data in bad:
            with self.subTest(data=data), self.assertRaises(ReleaseError):
                operation.request(data)

    def test_peer_credentials_authorize_before_reading_any_request(self) -> None:
        """Authorize the peer credentials before reading its request."""
        value, _ = self.fixture()

        class Connection:
            def getsockopt(self, *_: object) -> bytes:
                return struct.pack('3i', 123, 900, 900)

            def settimeout(self, *_: object) -> Never:
                msg = 'Unauthorized peer reached request handling'
                raise AssertionError(msg)

        with (
            patch.object(operation, 'policy', return_value=value),
            patch.object(operation.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=901)),
            patch.object(operation, 'trigger') as trigger,
            self.assertRaises(ReleaseError),
        ):
            operation.serve(Connection())
        trigger.assert_not_called()

    def test_descriptor_reads_cannot_follow_a_replaced_upload_directory(self) -> None:
        """Descriptor reads cannot follow a replaced upload directory."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            upload = root / 'upload'
            upload.mkdir()
            (upload / 'release.json').write_bytes(b'original manifest')
            descriptor = os.open(upload, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                upload.rename(root / 'pinned')
                upload.mkdir()
                (upload / 'release.json').symlink_to('/etc/passwd')

                self.assertEqual(
                    release.read('release.json', 512, dir_fd=descriptor), b'original manifest'
                )
                with self.assertRaises(OSError):
                    release.read(upload / 'release.json', 512)
            finally:
                os.close(descriptor)

    def test_uploaded_identity_and_members_remain_untrusted_until_promotion(self) -> None:
        """Uploaded identity and members remain untrusted until promotion."""
        with tempfile.TemporaryDirectory() as temporary:
            value, _ = self.fixture()
            value['upload_directory'] = temporary
            # A digest alone never substitutes for release signature admission.
            folder = Path(temporary) / ('a' * 64)
            folder.mkdir()
            (folder / 'release.json').write_bytes(b'{}')

            with self.assertRaisesRegex(ReleaseError, 'identity'):
                operation.uploaded(value, folder.name)
            for digest in ('../outside', '/outside/bundle', 'A' * 64):
                with self.assertRaises(ReleaseError):
                    operation.uploaded(value, digest)

    def test_completion_promotes_only_the_exact_healthy_candidate(self) -> None:
        """Promote only the healthy candidate identified by the completion record."""
        value, record = self.fixture()
        current = {**value, **record['candidate']}
        with (
            patch.object(operation, 'policy', return_value=current),
            patch.object(operation, 'load', return_value=record),
            patch.object(operation, 'operation_lock'),
            patch.object(operation, 'promote_running') as promote,
        ):
            operation.complete()
        promote.assert_called_once_with(current)

    def test_unhealthy_candidate_reboots_without_changing_the_old_default(self) -> None:
        """Reboot from an unhealthy candidate while preserving the previous default."""
        value, record = self.fixture()
        current = {**value, **record['candidate']}

        with (
            patch.object(operation, 'policy', return_value=current),
            patch.object(operation, 'load', return_value=record),
            patch.object(operation, 'operation_lock'),
            patch.object(operation, 'rollback_running') as fallback,
            patch.object(operation.time, 'monotonic', side_effect=[0, 181]),
            patch.object(operation, 'promote_running', side_effect=ReleaseError('not healthy')),
            self.assertRaisesRegex(ReleaseError, 'deadline'),
        ):
            operation.complete()
        fallback.assert_called_once_with(current)

    def test_completion_only_logs_distinct_local_requirements(self) -> None:
        """Log each distinct local completion requirement once."""
        value, record = self.fixture()
        current = {**value, **record['candidate']}

        missing = LocalRequirementError('Required SSH management listeners failed.')
        errors = [missing, missing, ReleaseError('synthetic confidential command detail')]

        with (
            patch.object(operation, 'policy', return_value=current),
            patch.object(operation, 'load', return_value=record),
            patch.object(operation, 'operation_lock'),
            patch.object(operation, 'rollback_running'),
            patch.object(operation.time, 'sleep'),
            patch.object(operation.time, 'monotonic', side_effect=[0, 1, 2, 181]),
            patch.object(operation, 'promote_running', side_effect=errors),
            patch('sys.stderr', new_callable=io.StringIO) as logged,
            self.assertRaisesRegex(ReleaseError, 'deadline'),
        ):
            operation.complete()
        self.assertEqual(logged.getvalue(), f'{missing}\n')

    def test_unprovisioned_candidate_exhausts_bounded_setup_then_takes_automatic_fallback(
        self,
    ) -> None:
        """Fall back after the unprovisioned candidate exhausts its setup allowance."""
        value, record = self.fixture()
        current = {**value, **record['candidate']}

        with (
            patch.object(operation, 'policy', return_value=current),
            patch.object(operation, 'load', return_value=record),
            patch.object(operation, 'operation_lock'),
            patch.object(credential_operation, 'wait_ready', return_value=False) as wait,
            patch.object(operation, 'rollback_running') as fallback,
            patch.object(operation, 'promote_running') as accept,
            self.assertRaisesRegex(ReleaseError, 'deadline'),
        ):
            operation.complete()
        wait.assert_called_once_with(current)
        accept.assert_not_called()
        fallback.assert_called_once_with(current)

    def test_expired_initial_provisioning_stays_unaccepted_and_completion_can_be_started_again(
        self,
    ) -> None:
        """Expired initial provisioning stays unaccepted and completion can be started again."""
        value, _ = self.fixture()
        with (
            patch.object(operation, 'policy', return_value=value),
            patch.object(operation, 'load', return_value=None),
            patch.object(operation, 'accepted_identity', return_value=None),
            patch.object(operation, 'operation_lock'),
            patch.object(credential_operation, 'wait_ready', side_effect=[False, True]),
            patch.object(operation, 'rollback_running') as fallback,
            patch.object(operation, 'promote_running') as accept,
        ):
            with self.assertRaisesRegex(ReleaseError, 'deadline'):
                operation.complete()
            operation.complete()
        fallback.assert_not_called()
        accept.assert_called_once_with(value)

    def test_unqualified_fallback_cannot_change_boot_selectors_or_reboot(self) -> None:
        """Unqualified fallback cannot change boot selectors or reboot."""
        value, record = self.fixture()
        current = {**value, **record['candidate']}

        with (
            patch.object(operation, 'policy', return_value=current),
            patch.object(operation, 'load', return_value=record),
            patch.object(operation, 'operation_lock'),
            patch.object(operation.update, 'restore_esp', return_value=Path('/efi')),
            patch.object(operation, 'select_boot_once') as once,
            patch.object(operation, 'require_default') as default,
            patch.object(operation, 'command') as command,
            patch.object(operation, 'save') as save,
            self.assertRaisesRegex(ReleaseError, 'pending recovery qualification'),
        ):
            operation.fallback_boot()
        once.assert_not_called()
        default.assert_not_called()
        command.assert_not_called()
        save.assert_not_called()

    def test_unknown_boot_identity_is_not_accepted(self) -> None:
        """Unknown boot identity is not accepted."""
        value, record = self.fixture()

        with (
            patch.object(
                operation, 'policy', return_value={**value, 'configuration_sha256': 'e' * 64}
            ),
            patch.object(operation, 'load', return_value=record),
            patch.object(operation, 'operation_lock'),
            patch.object(operation, 'promote_running') as accept,
            self.assertRaises(ReleaseError),
        ):
            operation.complete()
        accept.assert_not_called()

    def test_pending_operation_blocks_a_second_trigger_before_upload_inspection(self) -> None:
        """Pending operation blocks a second trigger before upload inspection."""
        value, record = self.fixture()

        with (
            patch.object(operation, 'policy', return_value=value),
            patch.object(operation, 'operation_lock'),
            patch.object(operation, 'load', return_value=record),
            patch.object(operation, 'uploaded') as upload,
            self.assertRaises(ReleaseError),
        ):
            operation.trigger('d' * 64)
        upload.assert_not_called()

    def test_authorized_trigger_orders_verified_copy_durable_intent_stage_and_reboot(self) -> None:
        """Copy, persist intent, stage and reboot in order after an authorized trigger."""
        value, _record = self.fixture()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = {
                'schema': release.SCHEMA,
                'purpose': 'update',
                'image_id': 'lanrith',
                'deployment_sequence': 11,
                'platform_version': '0.2.0',
                'architecture': 'x86-64',
                'configuration_sha256': 'b' * 64,
                'artifacts': [
                    {'role': role, 'name': role + '.raw', 'size': 1, 'sha256': 'a' * 64}
                    for role in release.ROLES['update']
                ],
            }
            (root / 'release.json').write_bytes(release.canonical(manifest))
            events = []

            def promoted(*_args: object, **kwargs: str) -> Path:
                self.assertEqual(kwargs, {'expected_digest': 'c' * 64})
                events.append('verified-copy')
                return root

            def saved(_: object, record: dict) -> None:
                events.append(record['phase'])

            def stage(*_: object) -> None:
                self.assertEqual(events, ['verified-copy', 'staging'])
                events.append('slot-transfer')

            def command(arguments: Sequence[str | Path]) -> None:
                self.assertEqual(events, ['verified-copy', 'staging', 'slot-transfer', 'rebooting'])
                self.assertEqual(arguments, ['systemctl', '--no-block', 'reboot'])
                events.append('reboot-request')

            with (
                patch.object(operation, 'policy', return_value=value),
                patch.object(operation, 'operation_lock'),
                patch.object(operation, 'load', return_value=None),
                patch.object(runtime, 'require_accepted_boot'),
                patch.object(operation, 'uploaded', return_value=(manifest, root)),
                patch.object(operation, 'promote_locked', side_effect=promoted),
                patch.object(operation, 'save', side_effect=saved),
                patch.object(operation, 'stage_locked', side_effect=stage),
                patch.object(operation, 'command', side_effect=command),
            ):
                self.assertEqual(operation.trigger('c' * 64)['phase'], 'rebooting')

            self.assertEqual(events[-1], 'reboot-request')

    def test_executor_cleanup_cannot_cancel_another_invocations_update(self) -> None:
        """Executor cleanup cannot cancel another invocations update."""
        value, record = self.fixture()
        for executor, expected in (('e' * 32, False), ('d' * 32, True)):
            selected = {**record, 'executor_id': executor}
            with (
                patch.object(operation, 'policy', return_value=value),
                patch.object(operation, 'operation_lock'),
                patch.object(operation, 'load', return_value=selected),
                patch.object(runtime, 'require_accepted_boot'),
                patch.object(operation, 'command', return_value='/efi/EFI/Linux/lanrith_10.efi'),
                patch.object(
                    operation.update,
                    'accepted_boot',
                    return_value=Path('/efi/EFI/Linux/lanrith_10.efi'),
                ),
                patch.object(operation.update, 'restore_esp', return_value=Path('/efi')),
                patch.object(operation, 'select_boot_once') as once,
                patch.object(operation, 'require_default') as default,
                patch.object(operation, 'save') as save,
            ):
                operation.cancel_request()

            self.assertEqual(once.called, expected)
            self.assertEqual(default.called, expected)
            self.assertEqual(save.called, expected)
            if expected:
                self.assertEqual(save.call_args.args[1]['phase'], 'failed')

    def test_real_unix_peer_credentials_allow_only_the_configured_uid(self) -> None:
        """Real unix peer credentials allow only the configured UID."""
        value, _ = self.fixture()

        server, client = socket.socketpair()
        try:
            try:
                client.sendall(release.canonical({'schema': 1, 'action': 'status'}))
            except PermissionError:
                self.skipTest('Local socket I/O is restricted by the execution sandbox.')
            with (
                patch.object(operation, 'policy', return_value=value),
                patch.object(
                    operation.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=os.getuid())
                ),
                patch.object(operation, 'load', return_value=None),
                patch.object(operation, 'accepted_identity', return_value=None),
            ):
                operation.serve(server)
            response = json.loads(client.recv(32768))

            self.assertTrue(response['ok'])
            with (
                patch.object(operation, 'policy', return_value=value),
                patch.object(
                    operation.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=os.getuid() + 1)
                ),
                self.assertRaisesRegex(ReleaseError, 'Caller'),
            ):
                operation.serve(server)
        finally:
            server.close()
            client.close()

    def test_root_disabled_build_keeps_operator_transport_and_fixed_executor(self) -> None:
        """Root disabled build keeps operator transport and fixed executor."""
        for mode in ('disabled', 'enabled'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                base = root / 'base.tar'
                base.write_bytes(b'synthetic input')
                value = minimal()
                value['administration']['root_access'] = mode
                build.assembly(value, base, root / 'assembly', version='0.2.0', sequence=11)
                tree = root / 'assembly/mkosi.extra'
                unit = tree / 'usr/lib/systemd/system/lanrith-image-operation.socket'

                self.assertIn('SocketUser=admin\nSocketMode=0600', unit.read_text())
                self.assertNotIn('ListenStream=0.', unit.read_text())
                self.assertIn('Accept=yes', unit.read_text())
                self.assertIn(
                    'CollectMode=inactive-or-failed',
                    (tree / 'usr/lib/systemd/system/lanrith-image-operation@.service').read_text(),
                )
                self.assertIn(' -I\n', (tree / 'usr/bin/lanrith-image').read_text())
                self.assertIn(
                    'd /run/lanrith-image-locks 0700 root root -',
                    (tree / 'usr/lib/tmpfiles.d/80-lanrith-update.conf').read_text().splitlines(),
                )
                self.assertIn(
                    'After=local-fs.target systemd-tmpfiles-setup.service',
                    (tree / 'usr/lib/systemd/system/lanrith-image-completion.service')
                    .read_text()
                    .splitlines(),
                )
                self.assertTrue(
                    (
                        tree / 'usr/lib/systemd/system/multi-user.target.wants/'
                        'lanrith-image-completion.service'
                    ).is_symlink()
                )
                self.assertFalse(any(p.suffix in ('.yml', '.yaml') for p in tree.rglob('*')))
                if mode == 'disabled':
                    ssh = (
                        tree / 'etc/systemd/system/ssh.service.d/60-lanrith-rootless.conf'
                    ).read_text()

                    self.assertIn('ReadWritePaths=/var/tmp/lanrith-update\n', ssh)
                    self.assertIn('PrivateTmp=yes', ssh)
                    self.assertIn('BindPaths=/var/tmp/lanrith-update\n', ssh)
                    self.assertIn('NoNewPrivileges=yes\n', ssh)
                    self.assertIn('SystemCallFilter=~@cpu-emulation @debug @module @mount ', ssh)
                    self.assertIn('SystemCallFilter=chroot\n', ssh)

    def test_root_disabled_build_rejects_serial_login_credential(self) -> None:
        """Root disabled build rejects serial login credential."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base, credential = root / 'base.tar', root / 'serial.hash'
            base.write_bytes(b'synthetic input')
            credential.write_text('synthetic credential')
            credential.chmod(0o600)
            value = minimal()
            value['administration']['root_access'] = 'disabled'

            with self.assertRaisesRegex(ReleaseError, 'cannot include a serial-login credential'):
                build.assembly(
                    value,
                    base,
                    root / 'assembly',
                    version='0.2.0',
                    sequence=11,
                    serial_hash=credential,
                )
            self.assertFalse((root / 'assembly').exists())
