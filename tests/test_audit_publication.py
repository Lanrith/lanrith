"""The actual workflow seals original evidence before immutable publication."""

import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml

from automation import audit_archive
from automation.common import MaintenanceError, digest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = 'a'*40


class AuditPublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workflow = yaml.safe_load((ROOT/'.github/workflows/archive-evidence.yml').read_text())
        step = next(s for s in workflow['jobs']['attest']['steps'] if s.get('run'))
        cls.program = step['run'].split("python3 - <<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]

    def execute(self, *, immutable=True, wrong_bytes=False, forged_manifest=False):
        with tempfile.TemporaryDirectory() as temporary, contextlib.chdir(temporary):
            root = Path('evidence'); root.mkdir()
            raw = b'{"schema":1,"kind":"temporary-artifact-cleanup"}\n'
            (root/'cleanup-record.json').write_bytes(raw)
            if forged_manifest:
                (root/'archive-record.json').write_text('{"schema":1}')
            with patch.dict(os.environ, {'GITHUB_REPOSITORY':'Lanrith/lanrith', 'ARCHIVE_TOPIC':'cleanup',
                    'GITHUB_SHA':SOURCE, 'GITHUB_RUN_ID':'123', 'GITHUB_RUN_ATTEMPT':'1', 'SOURCE_ARTIFACT_ID':'456'}):
                exec(compile(self.program, 'archive-evidence.yml', 'exec'), {})
            record = json.loads((root/'archive-record.json').read_text())
            self.assertEqual(record['files'], {'cleanup-record.json':'sha256:'+digest(raw)})
            self.assertEqual(record['source_commit'], SOURCE)
            self.assertEqual(record['source_artifact_id'], 456)
            (root/'evidence.intoto.jsonl').write_text('offline bundle')
            published = {'tag_name':'audit-cleanup-123-1', 'immutable':immutable, 'draft':False, 'prerelease':True,
                'assets':[{'name':p.name, 'digest':'sha256:'+('f'*64 if wrong_bytes else digest(p.read_bytes()))}
                          for p in root.iterdir()]}
            with patch.object(audit_archive, 'find_release', return_value=published) as api, patch.object(audit_archive, 'run') as run:
                self.assertEqual(audit_archive.publish(root, 'Lanrith/lanrith', 123, 2, SOURCE), 'audit-cleanup-123-1')
                self.assertEqual(api.call_count, 1)
                run.assert_not_called()

    def test_exact_immutable_audit_allows_the_dependent_cleanup(self):
        self.execute()

    def test_disabled_immutability_and_mismatched_asset_bytes_block_cleanup(self):
        for arguments in ({'immutable':False}, {'wrong_bytes':True}):
            with self.subTest(arguments=arguments), self.assertRaises(MaintenanceError):
                self.execute(**arguments)

    def test_input_cannot_supply_its_own_archive_manifest(self):
        with self.assertRaises(AssertionError):
            self.execute(forged_manifest=True)
