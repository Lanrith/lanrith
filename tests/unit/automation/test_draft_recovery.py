"""Recovery authenticates existing evidence without executing or re-signing it."""

import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from automation.common import MaintenanceError, canonical, digest
from automation.maintenance import audit_archive
from automation.maintenance import draft_recovery as recovery

REPO = 'Lanrith/lanrith'
SOURCE = 'a' * 40


class DraftRecoveryTests(unittest.TestCase):
    """Verify the original producer, attestation and inventory of retained drafts."""

    def setUp(self) -> None:
        """Build a synthetic release with a matching producer and signed inventory."""
        self.producer = {
            'id': 123,
            'head_branch': 'main',
            'head_repository': {'full_name': REPO},
            'event': 'push',
            'status': 'completed',
            'run_attempt': 2,
            'path': '.github/workflows/release.yml',
            'head_sha': SOURCE,
        }
        self.record = {
            'schema': 1,
            'kind': 'maintenance-archive',
            'repository': REPO,
            'run_id': 123,
            'run_attempt': 1,
            'source_commit': SOURCE,
            'topic': 'publication',
            'source_artifact_id': 789,
            'files': {'publication-verification.json': 'sha256:' + digest(b'{"schema":1}')},
        }
        statement = {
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
        self.files = {
            'publication-verification.json': b'{"schema":1}',
            audit_archive.MANIFEST: canonical(self.record),
            audit_archive.BUNDLE: canonical(
                {'dsseEnvelope': {'payload': base64.b64encode(canonical(statement)).decode()}}
            ),
        }
        self.release = {
            'id': 456,
            'tag_name': 'audit-publication-123-1',
            'draft': True,
            'prerelease': True,
        }
        self.inventory()
        self.signature_error = None
        self.commands = []

    def inventory(self) -> None:
        """Refresh the release asset sizes and digests from the fixture files."""
        self.release['assets'] = [
            {'name': name, 'digest': 'sha256:' + digest(raw), 'size': len(raw)}
            for name, raw in self.files.items()
        ]

    def command(self, *args: str, **_kwargs: object) -> None:
        """Simulate downloading and verifying the signed release assets."""
        self.commands.append(args)
        if args[:3] == ('gh', 'release', 'download'):
            folder = Path(args[args.index('--dir') + 1])
            for name, raw in self.files.items():
                (folder / name).write_bytes(raw)
        else:
            self.assertEqual(args[:3], ('gh', 'attestation', 'verify'))
            self.assertEqual(args[args.index('--source-digest') + 1], SOURCE)
            self.assertEqual(args[args.index('--source-ref') + 1], 'refs/heads/main')
            self.assertIn('--deny-self-hosted-runners', args)
            if self.signature_error:
                raise self.signature_error

    def restore(self) -> str:
        """Run the recovery operation using the synthetic release."""
        with (
            patch.object(recovery, 'api', return_value=self.producer),
            patch.object(recovery, 'run', side_effect=self.command),
        ):
            return recovery.restore(REPO, self.release)

    def test_recovers_the_exact_original_attempt_without_rerunning_or_resigning(self) -> None:
        """Publish the original attempt using its existing signed bytes."""

        def publish(directory: Path, repo: str, run_id: int, attempt: int, source: str) -> str:
            self.assertEqual((repo, run_id, attempt, source), (REPO, 123, 1, SOURCE))
            self.assertEqual({p.name: p.read_bytes() for p in directory.iterdir()}, self.files)
            self.assertEqual(self.commands[-1][:3], ('gh', 'attestation', 'verify'))
            return self.release['tag_name']

        with patch.object(audit_archive, 'publish', side_effect=publish):
            self.assertEqual(self.restore(), 'audit-publication-123-1')

    def test_bad_signature_never_reaches_publication(self) -> None:
        """Reject an invalid attestation before publishing."""
        self.signature_error = subprocess.CalledProcessError(1, 'gh attestation verify')
        with patch.object(audit_archive, 'publish') as publish:
            with self.assertRaises(subprocess.CalledProcessError):
                self.restore()
            publish.assert_not_called()

    def test_batch_records_malformed_draft_and_attempts_the_next_one(self) -> None:
        """Keep the failed draft in the report after recovering a later draft."""
        first = {**self.release, 'created_at': '2026-01-01T00:00:00Z'}
        second = {**first, 'id': first['id'] + 1, 'tag_name': 'audit-publication-124-1'}
        failure = AttributeError('Malformed producer metadata')

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'recovery.json'
            with (
                patch.object(recovery, 'pages', return_value=[second, first]),
                patch.object(recovery, 'restore', side_effect=[failure, second['tag_name']]),
                self.assertRaisesRegex(MaintenanceError, 'requires attention'),
            ):
                recovery.recover(REPO, output)

            report = json.loads(output.read_bytes())
            self.assertEqual(
                report['blocked'], [{'tag': first['tag_name'], 'reason': str(failure)}]
            )
            self.assertEqual(report['recovered'], [second['tag_name']])

    def test_tampered_or_missing_evidence_cannot_be_recovered(self) -> None:
        """Reject incomplete drafts and mismatched evidence."""
        for change in ('missing', 'bytes', 'source', 'invocation'):
            with self.subTest(change=change):
                self.setUp()
                if change == 'missing':
                    del self.files['publication-verification.json']
                elif change == 'bytes':
                    self.files['publication-verification.json'] = b'{"schema":1,"changed":true}'
                elif change == 'source':
                    self.producer['head_sha'] = 'b' * 40
                else:
                    bundle = json.loads(self.files[audit_archive.BUNDLE])
                    statement = json.loads(base64.b64decode(bundle['dsseEnvelope']['payload']))
                    statement['predicate']['runDetails']['metadata']['invocationId'] = (
                        'https://github.com/' + REPO + '/actions/runs/999/attempts/1'
                    )
                    bundle['dsseEnvelope']['payload'] = base64.b64encode(
                        canonical(statement)
                    ).decode()
                    self.files[audit_archive.BUNDLE] = canonical(bundle)
                self.inventory()
                with patch.object(audit_archive, 'publish') as publish:
                    with self.assertRaises((MaintenanceError, ValueError)):
                        self.restore()
                    publish.assert_not_called()

    def test_fork_pr_running_job_and_wrong_producer_workflow_are_rejected(self) -> None:
        """Require a completed trusted producer before recovering a draft."""
        for change in (
            {'head_repository': {'full_name': 'someone/lanrith'}},
            {'event': 'pull_request'},
            {'event': 'repository_dispatch'},
            {'status': 'in_progress'},
            {'path': '.github/workflows/check.yml'},
            {'head_branch': 'feature'},
        ):
            with self.subTest(change=change):
                self.setUp()
                self.producer.update(change)
                with patch.object(audit_archive, 'publish') as publish:
                    with self.assertRaises(MaintenanceError):
                        self.restore()
                    publish.assert_not_called()

    def test_oversized_or_unexpected_draft_assets_are_rejected_before_download(self) -> None:
        """Reject oversized or unexpected assets before downloading them."""
        for asset in (
            {'name': 'unexpected.sh', 'size': 3, 'digest': 'sha256:' + 'f' * 64},
            {'name': 'cleanup-record.json', 'size': 33 * 1024**2, 'digest': 'sha256:' + 'f' * 64},
        ):
            with self.subTest(asset=asset):
                self.setUp()
                self.release['assets'].append(asset)
                with self.assertRaises(MaintenanceError):
                    self.restore()
                self.assertEqual(self.commands, [])

    def test_component_publication_trigger_preserves_the_authenticated_proposal(self) -> None:
        """Component publication trigger preserves the authenticated proposal."""
        self.producer.update(
            path='.github/workflows/update-inputs.yml', event='repository_dispatch'
        )
        self.record['topic'] = 'proposal'
        self.record['files'] = {
            'update-record.json': self.record['files']['publication-verification.json']
        }
        self.files['update-record.json'] = self.files.pop('publication-verification.json')
        self.files[audit_archive.MANIFEST] = canonical(self.record)
        self.release['tag_name'] = 'audit-proposal-123-1'
        self.inventory()

        def publish(directory: Path, repo: str, run_id: int, attempt: int, source: str) -> str:
            self.assertEqual((repo, run_id, attempt, source), (REPO, 123, 1, SOURCE))
            self.assertEqual({p.name: p.read_bytes() for p in directory.iterdir()}, self.files)
            self.assertEqual(self.commands[-1][:3], ('gh', 'attestation', 'verify'))
            return self.release['tag_name']

        with patch.object(audit_archive, 'publish', side_effect=publish):
            self.assertEqual(self.restore(), 'audit-proposal-123-1')
