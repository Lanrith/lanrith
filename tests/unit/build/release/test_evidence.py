"""Private provenance uses independent trust and binds every subject and origin."""

import json
import tempfile
import unittest
from pathlib import Path

from lanrith.build.release import evidence
from lanrith.contracts.release import release
from tests.support.credentials.certificates import self_signed_rsa


class EvidenceTests(unittest.TestCase):
    """Verify the DSSE signature, origin and subjects in release evidence."""

    def test_real_dsse_signature_origin_subjects_and_tampering(self) -> None:
        """Verify the DSSE signature, origin and subjects and detect tampered evidence."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key, certificate = root / 'authority.key', root / 'authority.crt'
            self_signed_rsa(key, certificate, common_name='Synthetic Test Authority')
            key.chmod(0o600)
            subjects = root / 'subjects'
            subjects.mkdir()
            (subjects / 'update.tar.gz').write_bytes(b'synthetic payload')
            context = {
                'repository': 'example/router-config',
                'source_commit': 'a' * 40,
                'workflow_commit': 'b' * 40,
            }

            statement = evidence.predicate(
                subjects,
                workflow=evidence.WorkflowIdentity(**context),
                invocation='7',
                inputs={'synthetic': True},
            )
            envelope = subjects / 'provenance.dsse.json'
            evidence.sign(statement, key, certificate, envelope)
            evidence.verify(
                envelope, subjects, certificate, workflow=evidence.WorkflowIdentity(**context)
            )

            with self.assertRaises(release.ReleaseError):
                evidence.verify(
                    envelope,
                    subjects,
                    certificate,
                    workflow=evidence.WorkflowIdentity(**{**context, 'source_commit': 'c' * 40}),
                )
            (subjects / 'extra').write_bytes(b'unattested')

            with self.assertRaises(release.ReleaseError):
                evidence.verify(
                    envelope, subjects, certificate, workflow=evidence.WorkflowIdentity(**context)
                )
            (subjects / 'extra').unlink()
            original = envelope.read_bytes()
            value = json.loads(original)
            value['payload'] = value['payload'][:-8] + 'AAAAAAAA'
            envelope.write_bytes(release.canonical(value))

            with self.assertRaises((release.ReleaseError, ValueError)):
                evidence.verify(
                    envelope, subjects, certificate, workflow=evidence.WorkflowIdentity(**context)
                )
            envelope.write_bytes(original)
            (subjects / 'update.tar.gz').write_bytes(b'changed payload')

            with self.assertRaises(release.ReleaseError):
                evidence.verify(
                    envelope, subjects, certificate, workflow=evidence.WorkflowIdentity(**context)
                )
