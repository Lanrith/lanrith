"""A lost response cannot duplicate publication or discard unarchived evidence."""

import base64
import copy
import datetime as dt
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Unpack
from unittest.mock import patch

from automation.common import MaintenanceError, canonical, digest
from automation.maintenance import audit_archive as archive
from automation.maintenance import cleanup
from tests.support.automation import GitHubRequestOptions

REPO = 'Lanrith/lanrith'
SOURCE = 'a' * 40


class ArchiveTests(unittest.TestCase):
    """Verify immutable publication and authenticated archive receipts."""

    def setUp(self) -> None:
        """Prepare synthetic run data for archive and retention checks."""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.record = {
            'schema': 1,
            'kind': 'maintenance-archive',
            'repository': REPO,
            'run_id': 123,
            'run_attempt': 1,
            'source_commit': SOURCE,
            'topic': 'decision',
            'source_artifact_id': 456,
            'files': {'update-record.json': 'sha256:' + digest(b'{"schema":1}')},
        }
        (self.root / 'update-record.json').write_bytes(b'{"schema":1}')
        self.bundle = {
            'dsseEnvelope': {
                'payload': base64.b64encode(
                    canonical(
                        {
                            'predicate': {
                                'runDetails': {
                                    'metadata': {
                                        'invocationId': 'https://github.com/'
                                        + REPO
                                        + '/actions/runs/123/attempts/1'
                                    }
                                }
                            }
                        }
                    )
                ).decode()
            }
        }
        self.seal()
        self.release = None
        self.creates = 0
        self.publications = 0
        self.uploads = []
        self.lose_upload = False
        self.lose_publication = False
        self.publication_error = MaintenanceError('GitHub API operation timed out: PATCH')
        self.lose_creation = False

    def seal(self) -> None:
        """Write the manifest and attestation bundle and hash the resulting files."""
        (self.root / archive.MANIFEST).write_bytes(canonical(self.record))
        (self.root / archive.BUNDLE).write_bytes(canonical(self.bundle))
        self.expected = {p.name: 'sha256:' + digest(p.read_bytes()) for p in self.root.iterdir()}

    def api(self, endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | None:
        """Simulate release creation, lookup and publication."""
        method = kwargs.get('method', 'GET')
        if endpoint == 'graphql':
            found = (
                None
                if self.release is None
                else {'databaseId': self.release['id'], 'tagName': self.release['tag_name']}
            )
            return {'data': {'repository': {'release': found}}}
        if '/releases/tags/' in endpoint and (not self.release or self.release['draft']):
            if kwargs.get('missing_ok'):
                return None
            msg = 'gh: Not Found (HTTP 404)'
            raise MaintenanceError(msg)
        if method == 'POST':
            self.creates += 1
            self.assertEqual(kwargs['payload']['target_commitish'], 'main')
            self.assertIn(SOURCE, kwargs['payload']['body'])
            self.release = {
                'id': 99,
                'tag_name': 'audit-decision-123-1',
                'draft': True,
                'prerelease': True,
                'immutable': False,
                'assets': [],
            }
            if self.lose_creation:
                self.lose_creation = False
                msg = 'GitHub API operation timed out: POST'
                raise MaintenanceError(msg)
        if method == 'PATCH':
            self.publications += 1
            self.release.update(draft=False, immutable=True)
            if self.lose_publication:
                self.lose_publication = False
                raise self.publication_error
        return copy.deepcopy(self.release)

    def command(self, *argv: str, **_kwargs: object) -> None:
        """Simulate a release asset upload and optionally drop its response."""
        self.assertEqual(argv[:3], ('gh', 'release', 'upload'))
        name = Path(argv[-1]).name
        self.assertNotIn(name, self.uploads)
        self.uploads.append(name)
        self.release['assets'].append({'name': name, 'digest': self.expected[name]})
        if self.lose_upload:
            self.lose_upload = False
            raise subprocess.CalledProcessError(1, argv, stderr=b'i/o timeout')

    def publish(self) -> str:
        """Publish the fixture envelope with simulated GitHub responses."""
        with (
            patch.object(archive, 'api', side_effect=self.api),
            patch.object(archive, 'run', side_effect=self.command),
            patch.object(archive.time, 'sleep'),
        ):
            return archive.publish(self.root, REPO, 123, 2, SOURCE)

    def test_resume_lost_upload_and_publication_responses_without_overwriting(self) -> None:
        """Resume lost upload and publication responses without overwriting."""
        self.lose_upload = self.lose_publication = True
        self.assertEqual(self.publish(), 'audit-decision-123-1')
        self.assertEqual(self.creates, 1)
        self.assertEqual(set(self.uploads), set(self.expected))
        self.assertTrue(self.release['immutable'])
        # A rerun keeps the original evidence attempt and makes no new writes.
        self.assertEqual(self.publish(), 'audit-decision-123-1')
        self.assertEqual(self.creates, 1)

    def test_conflicting_or_partial_published_release_fails_closed(self) -> None:
        """Conflicting or partial published release fails closed."""
        for draft, assets in (
            (True, [{'name': 'update-record.json', 'digest': 'sha256:' + 'f' * 64}]),
            (False, []),
        ):
            with self.subTest(draft=draft):
                self.release = {
                    'id': 99,
                    'tag_name': 'audit-decision-123-1',
                    'draft': draft,
                    'prerelease': True,
                    'immutable': not draft,
                    'assets': assets,
                }
                with self.assertRaises(MaintenanceError):
                    self.publish()
                self.assertEqual(self.uploads, [])

    def test_changed_source_or_local_bytes_cannot_be_published(self) -> None:
        """Changed source or local bytes cannot be published."""
        with self.assertRaises(MaintenanceError):
            archive.publish(self.root, REPO, 123, 1, 'b' * 40)
        (self.root / 'update-record.json').write_bytes(b'{"schema":1,"changed":true}')
        with self.assertRaises(MaintenanceError):
            self.publish()
        self.assertEqual(self.creates, 0)

    def verify(
        self,
        alteration: Callable[[], None] | None = None,
        signature_error: subprocess.CalledProcessError | None = None,
        artifact_id: int | None = None,
    ) -> str | None:
        """Verify the receipt against the supplied artifact and attestation fixtures."""
        if alteration:
            alteration()
        self.seal()
        release = {
            'tag_name': 'audit-decision-123-1',
            'draft': False,
            'immutable': True,
            'prerelease': True,
            'assets': [{'name': k, 'digest': v} for k, v in self.expected.items()],
        }

        def command(*argv: str, **_kwargs: object) -> None:
            if argv[:3] == ('gh', 'release', 'download'):
                output = Path(argv[argv.index('--dir') + 1])
                for name in (archive.MANIFEST, archive.BUNDLE):
                    (output / name).write_bytes((self.root / name).read_bytes())
            else:
                self.assertEqual(argv[:3], ('gh', 'attestation', 'verify'))
                self.assertIn('--source-digest', argv)
                self.assertEqual(argv[argv.index('--source-digest') + 1], SOURCE)
                if signature_error:
                    raise signature_error

        with patch.object(archive, 'run', side_effect=command):
            return archive.verified(
                REPO,
                123,
                {'head_sha': SOURCE, 'run_attempt': 1},
                archive.ArchiveSelection('decision', artifact_id=artifact_id),
                get=lambda *_args, **_kwargs: release,
            )

    def test_authenticated_complete_receipt_allows_cleanup(self) -> None:
        """Authenticated complete receipt allows cleanup."""
        self.assertEqual(self.verify(), 'audit-decision-123-1')

    def test_receipt_for_a_final_decision_cannot_delete_another_input_artifact(self) -> None:
        """Receipt for a final decision cannot delete another input artifact."""
        self.assertEqual(self.verify(artifact_id=456), 'audit-decision-123-1')
        self.assertIsNone(self.verify(artifact_id=999))

    def test_wrong_invocation_cannot_authorize_cleanup(self) -> None:
        """Wrong invocation cannot authorize cleanup."""

        def wrong_invocation() -> None:
            self.bundle['dsseEnvelope']['payload'] = base64.b64encode(
                canonical(
                    {
                        'predicate': {
                            'runDetails': {
                                'metadata': {
                                    'invocationId': 'https://github.com/'
                                    + REPO
                                    + '/actions/runs/999/attempts/1'
                                }
                            }
                        }
                    }
                )
            ).decode()

        with self.assertRaises(MaintenanceError):
            self.verify(wrong_invocation)

    def test_modified_inventory_cannot_authorize_cleanup(self) -> None:
        """Modified inventory cannot authorize cleanup."""
        with self.assertRaises(MaintenanceError):
            self.verify(
                lambda: self.record['files'].update({'update-record.json': 'sha256:' + 'f' * 64})
            )

    def test_invalid_signature_cannot_authorize_cleanup(self) -> None:
        """Invalid signature cannot authorize cleanup."""
        with self.assertRaises(subprocess.CalledProcessError):
            self.verify(signature_error=subprocess.CalledProcessError(1, 'verify'))

    def test_draft_missing_from_rest_tag_lookup_can_be_created_and_published(self) -> None:
        """Find an unpublished draft even when the tag endpoint hides it."""
        self.assertEqual(self.publish(), 'audit-decision-123-1')
        self.assertTrue(self.release['immutable'])
        self.assertEqual(self.creates, 1)

    def test_lost_create_response_resumes_the_existing_draft(self) -> None:
        """Reuse the matching draft after the create response is lost."""
        self.lose_creation = True
        self.assertEqual(self.publish(), 'audit-decision-123-1')
        self.assertEqual(self.creates, 1)

    def test_graphql_errors_and_wrong_identity_cannot_authorize_creation(self) -> None:
        """Reject lookup errors and mismatched release identities."""
        for response in (
            {'errors': [{'message': 'permission denied'}]},
            {'data': {'repository': None}},
            {'data': {'repository': {'release': {'databaseId': 99, 'tagName': 'other'}}}},
        ):
            with (
                self.subTest(response=response),
                patch.object(archive, 'api', return_value=response) as request,
            ):
                with self.assertRaises(MaintenanceError):
                    archive.find_release(REPO, 'audit-decision-123-1')
                self.assertEqual(request.call_count, 1)

    def test_truncated_publication_response_recovers_without_duplicate_writes(self) -> None:
        """Truncated publication response recovers without duplicate writes."""
        self.lose_publication = True
        self.publication_error = MaintenanceError(
            'GitHub API operation failed: PATCH repos/Lanrith/lanrith/releases/99 '
            'unexpected end of JSON input'
        )
        self.assertEqual(self.publish(), 'audit-decision-123-1')
        self.assertEqual(self.publish(), 'audit-decision-123-1')
        self.assertEqual(self.creates, 1)
        self.assertEqual(self.publications, 1)
        self.assertCountEqual(self.uploads, self.expected)
        self.assertTrue(self.release['immutable'])

    def test_truncated_response_does_not_authorize_partial_or_conflicting_publication(self) -> None:
        """Truncated response does not authorize partial or conflicting publication."""
        original_api = self.api
        for corruption, message in (
            ('missing', 'Published archive is mutable or incomplete'),
            ('changed', 'Existing archive contains conflicting evidence'),
        ):
            with self.subTest(corruption=corruption):
                self.release = None
                self.creates = self.publications = 0
                self.uploads = []
                self.lose_publication = True
                self.publication_error = MaintenanceError('unexpected end of JSON input')

                def damaged_response(
                    endpoint: str, *, damage: str = corruption, **kwargs: object
                ) -> dict:
                    try:
                        return original_api(endpoint, **kwargs)
                    except MaintenanceError:
                        if kwargs.get('method') == 'PATCH':
                            if damage == 'missing':
                                self.release['assets'].pop()
                            else:
                                self.release['assets'][0]['digest'] = 'sha256:' + 'f' * 64
                        raise

                with (
                    patch.object(self, 'api', side_effect=damaged_response),
                    self.assertRaisesRegex(MaintenanceError, message),
                ):
                    self.publish()
                self.assertEqual(self.creates, 1)
                self.assertEqual(self.publications, 1)
                self.assertCountEqual(self.uploads, self.expected)


class EvidenceRetentionTests(unittest.TestCase):
    """Exercise cleanup decisions for protected audit evidence."""

    def setUp(self) -> None:
        """Prepare synthetic run data for archive and retention checks."""
        self.clock = dt.datetime(2026, 11, 29, 8, tzinfo=dt.UTC)
        self.producer = {
            'name': 'Security update review',
            'status': 'completed',
            'conclusion': 'failure',
            'updated_at': (self.clock - dt.timedelta(hours=3)).isoformat(),
            'head_sha': SOURCE,
            'run_attempt': 1,
        }
        self.artifact = {
            'id': 7,
            'name': 'attested-maintenance-decision-1',
            'workflow_run': {'id': 123},
            'size_in_bytes': 8000,
            'expired': False,
        }

    def get(self, endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list | None:
        """Serve the requested run, job or artifact from the fixture."""
        if '/actions/caches?' in endpoint:
            return [{'total_count': 0, 'actions_caches': []}]
        if '/releases/tags/' in endpoint:
            return None
        if kwargs.get('paginate'):
            return [{'artifacts': [self.artifact]}]
        return self.producer

    def test_failed_archive_is_retained_after_the_normal_grace_period(self) -> None:
        """Failed archive is retained after the normal grace period."""
        record = cleanup.plan(REPO, get=self.get, clock=self.clock)
        self.assertEqual(record['artifacts'], [])
        self.assertEqual(record['retained_audit_artifacts'][0]['id'], 7)

    def test_even_a_previously_archived_plan_cannot_force_unarchived_evidence_deletion(
        self,
    ) -> None:
        """Even a previously archived plan cannot force unarchived evidence deletion."""
        with patch.object(archive, 'verified', return_value='audit-decision-123-1'):
            record = cleanup.plan(REPO, get=self.get, clock=self.clock)
        self.assertEqual(record['artifacts'][0]['id'], 7)
        with (
            patch.object(cleanup, 'api', side_effect=self.get) as api,
            self.assertRaisesRegex(MaintenanceError, 'deletion refused'),
        ):
            cleanup.execute(record)
        self.assertFalse(any(c.kwargs.get('method') == 'DELETE' for c in api.call_args_list))
