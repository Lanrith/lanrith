"""The actual workflow seals original evidence before immutable publication."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from automation.common import MaintenanceError, digest
from automation.maintenance import audit_archive

ROOT = Path(__file__).resolve().parents[3]
SOURCE = 'a' * 40


class AuditPublicationTests(unittest.TestCase):
    """Check the workflow that seals evidence before publication."""

    @classmethod
    def setUpClass(cls) -> None:
        """Read the evidence-sealing program from the actual workflow."""
        workflow = yaml.safe_load((ROOT / '.github/workflows/archive-evidence.yml').read_text())
        step = next(s for s in workflow['jobs']['attest']['steps'] if s.get('run'))
        cls.program = step['run'].split("python3 - <<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]

    def seal(self, workspace: Path) -> subprocess.CompletedProcess[str]:
        """Run the reviewed sealing step with only the workflow's declared inputs."""
        return subprocess.run(
            [sys.executable, '-I', '-S', '-'],
            cwd=workspace,
            env={
                'GITHUB_REPOSITORY': 'Lanrith/lanrith',
                'ARCHIVE_TOPIC': 'cleanup',
                'GITHUB_SHA': SOURCE,
                'GITHUB_RUN_ID': '123',
                'GITHUB_RUN_ATTEMPT': '1',
                'SOURCE_ARTIFACT_ID': '456',
            },
            input=self.program,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def execute(self, *, immutable: bool = True, wrong_bytes: bool = False) -> None:
        """Seal the fixture with the workflow program and verify the published assets."""
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            root = workspace / 'evidence'
            root.mkdir()
            raw = b'{"schema":1,"kind":"temporary-artifact-cleanup"}\n'
            (root / 'cleanup-record.json').write_bytes(raw)

            result = self.seal(workspace)
            self.assertEqual(result.returncode, 0, result.stderr)

            record = json.loads((root / 'archive-record.json').read_text())
            self.assertEqual(record['files'], {'cleanup-record.json': 'sha256:' + digest(raw)})
            self.assertEqual(record['source_commit'], SOURCE)
            self.assertEqual(record['source_artifact_id'], 456)
            (root / 'evidence.intoto.jsonl').write_text('offline bundle')
            published = {
                'tag_name': 'audit-cleanup-123-1',
                'immutable': immutable,
                'draft': False,
                'prerelease': True,
                'assets': [
                    {
                        'name': p.name,
                        'digest': 'sha256:' + ('f' * 64 if wrong_bytes else digest(p.read_bytes())),
                    }
                    for p in root.iterdir()
                ],
            }
            with (
                patch.object(audit_archive, 'find_release', return_value=published) as api,
                patch.object(audit_archive, 'run') as run,
            ):
                self.assertEqual(
                    audit_archive.publish(root, 'Lanrith/lanrith', 123, 2, SOURCE),
                    'audit-cleanup-123-1',
                )
                self.assertEqual(api.call_count, 1)
                run.assert_not_called()

    def test_exact_immutable_audit_allows_the_dependent_cleanup(self) -> None:
        """Exact immutable audit allows the dependent cleanup."""
        self.execute()

    def test_disabled_immutability_and_mismatched_asset_bytes_block_cleanup(self) -> None:
        """Disabled immutability and mismatched asset bytes block cleanup."""
        for arguments in ({'immutable': False}, {'wrong_bytes': True}):
            with self.subTest(arguments=arguments), self.assertRaises(MaintenanceError):
                self.execute(**arguments)

    def test_input_cannot_supply_its_own_archive_manifest(self) -> None:
        """Input cannot supply its own archive manifest."""
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            evidence = workspace / 'evidence'
            evidence.mkdir()
            (evidence / 'cleanup-record.json').write_text('{"schema":1}')
            supplied = evidence / 'archive-record.json'
            supplied.write_text('{"schema":1}')

            result = self.seal(workspace)

            self.assertNotEqual(result.returncode, 0)
            self.assertIn('AssertionError', result.stderr)
            self.assertEqual(supplied.read_text(), '{"schema":1}')
