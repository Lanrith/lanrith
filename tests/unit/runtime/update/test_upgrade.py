"""Exercise single-file upgrades as the operator with disposable owner signatures."""

import copy
import fcntl
import io
import os
import pwd
import secrets
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from lanrith.build import runtime_files
from lanrith.build.boot import boot_policy
from lanrith.build.media.distribution import update_archive
from lanrith.build.release.signing import sign
from lanrith.contracts.release import image_contract, release
from lanrith.runtime.factory import payload
from lanrith.runtime.update import image_operation
from tests.support.credentials.certificates import self_signed_rsa
from tests.support.network.intent import minimal


class UpgradeTests(unittest.TestCase):
    """Require a complete, compatible, signed update before requesting any boot changes."""

    @classmethod
    def setUpClass(cls) -> None:
        """Share only disposable signing authorities across cases."""
        keys = tempfile.TemporaryDirectory()
        cls.addClassCleanup(keys.cleanup)
        cls.key = Path(keys.name) / 'signing.key'
        cls.cert = Path(keys.name) / 'signing.crt'
        self_signed_rsa(cls.key, cls.cert, common_name='Update fixture')
        cls.key.chmod(0o600)

    def setUp(self) -> None:
        """Create a source deployment and a newer update on the same base."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inputs = self.root / 'input'
        self.inputs.mkdir()
        self.upload = self.root / 'upload'
        self.bundle = self.upload / 'update.tar.gz'
        files = {role: role + '.raw' for role in release.ROLES['update']}
        for role, name in files.items():
            (self.inputs / name).write_bytes(role.encode())
        base = self.root / 'base'
        base.write_bytes(b'fixture')
        contract = boot_policy.contract(minimal(), base, self.cert, None, {})
        contract['recovery'] = {'mode': 'local-v1'}
        self.installed = {
            'image_id': 'lanrith',
            'update_image_id': 'lanrith',
            'deployment_sequence': 4,
            'platform_version': '1.2.3',
            'configuration_sha256': 'a' * 64,
            'uki_name': 'lanrith_4.efi',
            'operator': pwd.getpwuid(os.geteuid()).pw_name,
            'certificate': str(self.cert),
            'upload_directory': str(self.upload),
            'image_contract': copy.deepcopy(contract),
            'payload_limits': dict.fromkeys(files, 4096),
        }
        self.manifest = release.unsigned_manifest(
            self.inputs,
            identity=release.ManifestIdentity(
                purpose='update', version='1.2.3', sequence=12, configuration_sha256='b' * 64
            ),
            files=files,
            image_contract=contract,
        )
        self.status = {
            'accepted': image_contract.installed_identity(self.installed),
            'operation': None,
        }
        self.send = Mock(side_effect=self.exchange)
        self.enterContext(patch.object(image_operation, 'policy', return_value=self.installed))
        self.enterContext(patch.object(image_operation, 'exchange', self.send))
        self.out = self.enterContext(patch('sys.stdout', new_callable=io.StringIO))
        self.err = self.enterContext(patch('sys.stderr', new_callable=io.StringIO))

    def exchange(self, message: dict) -> dict:
        """Validate the exact public wire contract and independently verify the staged files."""
        image_operation.request(release.canonical(message))
        if message['action'] == 'status':
            return self.status

        directory = self.upload / message['digest']
        self.assertEqual(
            message['digest'], release.file_record(self.inputs / 'release.json')['sha256']
        )
        self.assertEqual(
            release.verify(
                directory, self.cert, policy=release.ReleasePolicy('update', 'lanrith', 4)
            ),
            self.manifest,
        )
        self.assertTrue(all(path.stat().st_mode & 0o077 == 0 for path in directory.iterdir()))
        return {'phase': 'rebooting', 'digest': message['digest'], 'candidate': self.manifest}

    def pack(self, *, password: str | None = None) -> None:
        """Use the same archive writer, manifest and signature as a published update."""
        (self.inputs / 'release.json').write_bytes(release.canonical(self.manifest))
        sign(self.inputs, self.key)
        self.bundle = update_archive(self.inputs, self.upload, password)

    def rejected(self) -> None:
        """No failed local verification may trigger admission or leave extracted files."""
        self.assertEqual(image_operation.main(['upgrade', '--yes']), 1)
        self.send.assert_not_called()
        self.assertEqual(list(self.upload.iterdir()), [self.bundle])

    def test_verified_jump_has_no_predecessor_dependency(self) -> None:
        """On the same platform version the deployment sequence alone orders releases."""
        self.pack()
        result = image_operation.main(['upgrade', '--yes'])

        self.assertEqual(result, 0, self.err.getvalue())
        self.assertIn('Current deployment 4', self.out.getvalue())
        self.assertIn('Update deployment 12', self.out.getvalue())
        self.assertEqual(
            [c.args[0]['action'] for c in self.send.call_args_list], ['status', 'trigger']
        )
        self.assertEqual(list(self.upload.iterdir()), [])

    def test_inspect_and_decline_leave_the_upload(self) -> None:
        """Neither inspection nor declining a reboot can trigger an operation."""
        self.pack()
        self.assertEqual(image_operation.main(['inspect']), 0)
        self.send.assert_not_called()
        self.assertIn('Manifest SHA-256', self.out.getvalue())

        with (
            patch('sys.stdin', io.StringIO('\n')) as terminal,
            patch.object(terminal, 'isatty', return_value=True),
        ):
            self.assertEqual(image_operation.main(['upgrade']), 0)
        self.send.assert_called_once_with({'schema': 1, 'action': 'status'})
        self.assertEqual(list(self.upload.iterdir()), [self.bundle])

    def test_interactive_confirmation_and_combined_asset_name(self) -> None:
        """An explicit affirmative reply authorizes the verified image."""
        self.pack()
        self.bundle.rename(self.upload / 'update.lanrith')

        with (
            patch('sys.stdin', io.StringIO('yes\n')) as terminal,
            patch.object(terminal, 'isatty', return_value=True),
        ):
            self.assertEqual(image_operation.main(['upgrade']), 0)

        self.assertIn('reboot', self.err.getvalue())
        self.assertEqual(list(self.upload.iterdir()), [])

    def test_concurrent_preparation_is_refused(self) -> None:
        """Serialize extraction without locking out the executor's status requests."""
        self.pack()
        descriptor = os.open(self.upload, os.O_DIRECTORY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            self.rejected()
        finally:
            os.close(descriptor)

        self.assertIn('already being prepared', self.err.getvalue())

    def test_lost_trigger_response_never_resubmits(self) -> None:
        """A lost response after admission may mean the reboot is already underway."""
        self.pack()
        self.send.side_effect = [self.status, ConnectionResetError()]

        self.assertEqual(image_operation.main(['upgrade', '--yes']), 1)

        self.assertEqual(
            [c.args[0]['action'] for c in self.send.call_args_list], ['status', 'trigger']
        )
        self.assertIn('lanrith-image status', self.err.getvalue())
        self.assertEqual(list(self.upload.iterdir()), [self.bundle])

    def test_payload_must_follow_signature_and_fit_the_manifest(self) -> None:
        """Reject unverified data before extraction and reject unexpected extra files."""
        self.pack()
        with tarfile.open(self.bundle, 'w:gz') as stream:
            stream.add(self.inputs / 'root.raw', 'root.raw')
        self.rejected()
        self.assertIn('Missing leading', self.err.getvalue())

        with tarfile.open(self.bundle, 'w:gz') as stream:
            for metadata in ('release.json', 'release.json.sig'):
                stream.add(self.inputs / metadata, metadata)
            stream.add(self.inputs / 'root.raw', 'unexpected.raw')
        self.rejected()
        self.assertIn('Unexpected update member', self.err.getvalue())

    def test_replay_downgrade_or_wrong_owner_is_rejected(self) -> None:
        """Replays and old sequences fail against the installed policy."""
        self.pack()
        for sequence in (12, 19):
            self.installed['deployment_sequence'] = sequence
            self.rejected()

        self.installed['deployment_sequence'] = 4
        self.installed['update_image_id'] = 'another-owner'
        self.rejected()

    def test_reject_incompatible_target_and_storage_before_trigger(self) -> None:
        """A valid signature cannot relax machine, state, rollback or capacity checks."""
        self.pack()
        contract = self.installed['image_contract']
        with patch.dict(contract, machine_id='c' * 32):
            self.rejected()
        with patch.dict(self.installed['payload_limits'], root=1):
            self.rejected()
        with patch.object(shutil, 'disk_usage', return_value=Mock(free=1)):
            self.rejected()
        with patch.dict(contract['trust'], generation=99):
            self.rejected()

    def test_incompatible_persistent_state_fails(self) -> None:
        """Reject a new state writer unreadable by the existing rollback image."""
        current = {'writes': 'v1', 'reads': ['v1']}
        self.installed['image_contract']['state']['fixture'] = current
        self.manifest['image_contract']['state']['fixture'] = {
            'writes': 'v2',
            'reads': ['v1', 'v2'],
        }
        self.pack()

        self.rejected()
        self.assertIn('fallback cannot read', self.err.getvalue())

    def test_damaged_metadata_and_payload_never_reach_executor(self) -> None:
        """Reject signature substitution and a changed payload with the right size."""
        self.pack()
        for name in ('release.json.sig', 'root.raw'):
            path = self.inputs / name
            data = path.read_bytes()
            path.write_bytes(bytes(len(data)))
            with tarfile.open(self.bundle, 'w:gz') as stream:
                for member in sorted(self.inputs.iterdir()):
                    stream.add(member, member.name)

            self.rejected()
            path.write_bytes(data)

    def test_refuse_duplicate_and_linked_uploads(self) -> None:
        """Never guess among release assets or follow operator links."""
        self.pack()
        alias = self.upload / 'update.lanrith'
        alias.symlink_to(self.bundle)
        self.assertEqual(image_operation.main(['upgrade', '--yes']), 1)
        self.assertIn('Multiple updates', self.err.getvalue())
        self.send.assert_not_called()

        alias.unlink()
        self.bundle.rename(self.root / 'elsewhere')
        self.bundle.symlink_to(self.root / 'elsewhere')
        self.rejected()

    def test_refuse_unaccepted_and_pending_operations(self) -> None:
        """Require the currently running source to be the accepted default."""
        self.pack()
        for change in ({'accepted': None}, {'operation': {'phase': 'staging'}}):
            with patch.dict(self.status, change):
                self.assertEqual(image_operation.main(['upgrade', '--yes']), 1)
                self.send.assert_called_once_with({'schema': 1, 'action': 'status'})
                self.send.reset_mock()

    def test_rejected_trigger_cleans_only_this_attempt(self) -> None:
        """Clean extracted copies on rejection without removing the original or other files."""
        self.pack()
        other = self.upload / 'unrelated'
        other.mkdir()
        self.send.side_effect = [self.status, release.ReleaseError('Cannot stage')]

        self.assertEqual(image_operation.main(['upgrade', '--yes']), 1)
        self.assertIn('Cannot stage', self.err.getvalue())
        self.assertEqual(set(self.upload.iterdir()), {other, self.bundle})

    def test_preexisting_digest_is_not_replaced(self) -> None:
        """An existing upload may belong to another operator workflow."""
        self.pack()
        target = self.upload / release.file_record(self.inputs / 'release.json')['sha256']
        target.mkdir()
        self.assertEqual(image_operation.main(['upgrade', '--yes']), 1)
        self.assertTrue(target.is_dir())
        self.send.assert_called_once_with({'schema': 1, 'action': 'status'})

    @unittest.skipUnless(shutil.which('lanrith-age'), 'Requires the builder age adapter.')
    def test_encrypted_automation_uses_private_input_and_authenticates_final_chunk(self) -> None:
        """Accept a private pipe and reject the wrong passphrase or a truncated envelope."""
        password = secrets.token_hex(32)
        self.pack(password=password)
        encrypted = self.bundle.read_bytes()
        self.enterContext(patch.object(payload, 'AGE', shutil.which('lanrith-age')))

        for data, secret in (
            (encrypted, 'wrong'),
            (encrypted[:-5], password),
            (encrypted, password),
        ):
            self.bundle.write_bytes(data)
            with patch('sys.stdin', io.TextIOWrapper(io.BytesIO(secret.encode() + b'\n'))):
                result = image_operation.main(['upgrade', '--yes', '--passphrase-stdin'])
            self.assertNotIn(password, self.err.getvalue() + self.out.getvalue())
            if secret == password and data == encrypted:
                self.assertEqual(result, 0, self.err.getvalue())
                self.assertEqual(list(self.upload.iterdir()), [])
            else:
                self.assertEqual(result, 1)
                self.send.assert_not_called()
                self.assertEqual(list(self.upload.iterdir()), [self.bundle])

    def test_installed_runtime_includes_archive_and_unlock_support(self) -> None:
        """Include the command's dependencies in the normal device, independent of factory boot."""
        self.assertTrue(
            {
                'runtime/update/upgrade.py',
                'contracts/release/archive.py',
                'runtime/factory/payload.py',
            }
            <= runtime_files.steady_files(self.root)
        )
