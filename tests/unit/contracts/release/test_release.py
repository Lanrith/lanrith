"""Use real signatures to exercise release identity, tamper and replay rejection."""

import copy
import json
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest.mock import patch

from lanrith.build.release.signing import sign
from lanrith.contracts.release import release
from tests.support.credentials.certificates import self_signed_rsa


class ReleaseTests(unittest.TestCase):
    """Verify signed release records against the expected image and artifact identities."""

    @classmethod
    def setUpClass(cls) -> None:
        """Generate the temporary signing authority shared by the release verification cases."""
        cls.keys = tempfile.TemporaryDirectory(prefix='lanrith-test-keys.')
        cls.addClassCleanup(cls.keys.cleanup)
        cls.key = Path(cls.keys.name) / 'fixture.key'
        cls.certificate = Path(cls.keys.name) / 'fixture.crt'
        self_signed_rsa(cls.key, cls.certificate, common_name='synthetic-lanrith-release-test')
        cls.key.chmod(0o600)

    def setUp(self) -> None:
        """Create synthetic role artifacts and their release manifest in a temporary directory."""
        temporary = tempfile.TemporaryDirectory(prefix='lanrith-release-test.')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.policy = release.ReleasePolicy(purpose='update', image_id='lanrith')
        self.verify = partial(release.verify, self.root, self.certificate, policy=self.policy)

        files = {role: f'synthetic.{role}' for role in ('uki', 'root', 'verity', 'verity-sig')}
        for role, name in files.items():
            (self.root / name).write_bytes(('synthetic-' + role).encode())
        self.value = release.unsigned_manifest(
            self.root,
            identity=release.ManifestIdentity(
                purpose='update', version='0.1.0', sequence=17, configuration_sha256='a' * 64
            ),
            files=files,
        )
        self.write_manifest(self.value)

    def write_manifest(self, value: dict) -> None:
        """Serialize the release manifest and sign the new bytes with the fixture key."""
        (self.root / 'release.json').write_bytes(release.canonical(value))
        (self.root / 'release.json.sig').unlink(missing_ok=True)
        sign(self.root, self.key)

    def test_real_signature_and_expected_identity(self) -> None:
        """Verify a real signature and enforce the expected update identity."""
        sizes = []

        self.assertEqual(
            self.verify(
                policy=release.ReleasePolicy(
                    purpose='update',
                    image_id='lanrith',
                    minimum_sequence=16,
                    expected_version='0.1.0',
                    expected_configuration='a' * 64,
                ),
                before_hashing=sizes.append,
            ),
            self.value,
        )
        self.assertEqual(sizes, [sum(item['size'] for item in self.value['artifacts'])])
        (self.root / 'release.json.sig').write_bytes(b'unsigned')

        with self.assertRaises(release.ReleaseError):
            self.verify(before_hashing=sizes.append)
        self.assertEqual(len(sizes), 1)

    def test_signed_pre_cutover_update_is_refused_before_payload_access(self) -> None:
        """Reject both old update schemas before the verifier opens any artifact."""
        for schema in ('lanrith-release-v1', 'lanrith-release-v2'):
            with self.subTest(schema=schema):
                # Emulate the earlier producer while keeping the real signature verification.
                with patch('lanrith.build.release.signing.document'):
                    self.write_manifest({**self.value, 'schema': schema})
                with self.assertRaisesRegex(release.ReleaseError, 'Unsupported release schema'):
                    self.verify(before_hashing=lambda _: self.fail('Opened an old payload.'))

    def test_tampering_manifest_artifact_and_signature_is_rejected(self) -> None:
        """Tampering manifest artifact and signature is rejected."""
        for name in ('release.json', 'synthetic.root', 'release.json.sig'):
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(original + b'x')

                with self.assertRaises(release.ReleaseError):
                    self.verify()
                path.write_bytes(original)

    def test_replay_wrong_config_wrong_version_wrong_authority_and_extra_files_are_rejected(
        self,
    ) -> None:
        """Replay wrong config wrong version wrong authority and extra files are rejected."""
        for options in (
            {'minimum_sequence': 17},
            {'expected_configuration': 'b' * 64},
            {'expected_version': '9.0.0'},
        ):
            with self.subTest(options=options), self.assertRaises(release.ReleaseError):
                self.verify(
                    policy=release.ReleasePolicy(purpose='update', image_id='lanrith', **options)
                )
        changed = copy.deepcopy(self.value)
        changed['image_id'] = 'other-image'
        self.write_manifest(changed)

        with self.assertRaises(release.ReleaseError):
            self.verify()
        self.write_manifest(self.value)
        (self.root / 'unmanifested').write_text('extra')

        with self.assertRaises(release.ReleaseError):
            self.verify()

    def test_symlink_and_hardlink_payloads_are_rejected(self) -> None:
        """Symlink and hardlink payloads are rejected."""
        path = self.root / 'synthetic.root'
        original = path.read_bytes()
        path.unlink()
        path.symlink_to(self.root / 'synthetic.verity')

        with self.assertRaises((release.ReleaseError, OSError)):
            self.verify()
        path.unlink()
        path.write_bytes(original)
        (self.root / 'linked').hardlink_to(path)

        with self.assertRaises(release.ReleaseError):
            self.verify()

    def test_duplicate_fields_unsafe_names_incomplete_roles_and_boolean_sequence_are_rejected(
        self,
    ) -> None:
        """Duplicate fields unsafe names incomplete roles and boolean sequence are rejected."""
        with self.assertRaises(release.ReleaseError):
            release.document(b'{"schema":1,"schema":2}')
        mutations = (
            lambda value: value.update(deployment_sequence=True),
            lambda value: value['artifacts'][0].update(name='../outside'),
            lambda value: value['artifacts'][0].update(name='release.json'),
            lambda value: value['artifacts'].pop(),
            lambda value: value['artifacts'][0].update(role=value['artifacts'][1]['role']),
        )
        for mutate in mutations:
            value = copy.deepcopy(self.value)
            mutate(value)

            with self.subTest(value=value), self.assertRaises(release.ReleaseError):
                release.document(json.dumps(value).encode())


if __name__ == '__main__':
    unittest.main()
