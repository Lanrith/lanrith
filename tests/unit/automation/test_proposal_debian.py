"""Retain blocked proposal evidence when the Debian audit cannot complete."""

import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from automation.common import canonical, digest
from automation.release import evidence, releases
from automation.review import proposal

ROOT = Path(__file__).resolve().parents[3]
REPO = 'Lanrith/lanrith'
SOURCE = 'a' * 40


class DebianProposalFailureTests(unittest.TestCase):
    """Exercise the imported scanner through the real proposal command boundary."""

    def download(self, *arguments: str, **_kwargs: object) -> subprocess.CompletedProcess:
        """Provide the authenticated inventory without network or GitHub access."""
        if arguments[1:3] == ('release', 'download'):
            directory = Path(arguments[arguments.index('--dir') + 1])
            sources = canonical({'packages': [{'source': 'linux', 'source_version': '6.12.118-1'}]})
            (directory / 'package-sources.json').write_bytes(sources)
            (directory / 'selection.json').write_bytes(
                canonical(
                    {
                        'source_commit': SOURCE,
                        'signer_commit': SOURCE,
                        'files': {'package-sources.json': digest(sources)},
                    }
                )
            )
        else:
            self.assertEqual(arguments[1:3], ('attestation', 'verify'))
            self.assertIn('--deny-self-hosted-runners', arguments)

        return subprocess.CompletedProcess(arguments, 0)

    def test_incomplete_feed_preserves_blocked_result_and_can_be_archived(self) -> None:
        """Missing Linux data must neither terminate evidence handling nor propose changes."""
        release = {'tag_name': 'v0.1.46', 'draft': False, 'prerelease': False}
        for tracker in ({'zfs-linux': {}}, {'linux': {}}):
            with self.subTest(tracker=tracker), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                report = root / 'proposal-result.json'
                output = root / 'github-output'
                environment = {
                    'GITHUB_RUN_ID': '123',
                    'GITHUB_OUTPUT': str(output),
                    'LANRITH_EVIDENCE_DIR': '',
                }
                arguments = [
                    'security_updates.py',
                    'propose',
                    '--repository',
                    REPO,
                    '--owner',
                    str(root),
                    '--source',
                    SOURCE,
                    '--output',
                    str(report),
                ]
                with (
                    patch.dict(os.environ, environment),
                    patch.object(sys, 'argv', arguments),
                    patch.object(proposal, 'pages', return_value=[release]),
                    patch.object(proposal, 'run', side_effect=self.download),
                    patch.object(proposal, 'fetch', return_value=canonical(tracker)),
                    patch.object(
                        proposal,
                        'propose',
                        side_effect=lambda *_args, **_kwargs: proposal.debian_reasons(ROOT),
                    ),
                    self.assertRaisesRegex(ValueError, 'does not cover the installed Linux'),
                ):
                    runpy.run_path(
                        str(ROOT / 'scripts/maintenance/security_updates.py'), run_name='__main__'
                    )

                result = json.loads(report.read_bytes())

                self.assertEqual(result['state'], 'blocked')
                self.assertIn('does not cover the installed Linux', result['error'])
                self.assertEqual(result['run_url'], f'https://github.com/{REPO}/actions/runs/123')
                self.assertNotIn('candidate', result)
                self.assertFalse(output.exists())
                self.assertFalse((root / evidence.CANDIDATE).exists())

                with patch.dict(os.environ, {'LANRITH_EVIDENCE_DIR': ''}):
                    releases.bundle(report, root / 'audit', root / 'proposal')

                self.assertEqual(evidence.read(root / 'audit/update-record.json'), result)


if __name__ == '__main__':
    unittest.main()
