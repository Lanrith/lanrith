"""An unavailable Debian feed must not erase independently verified npm fixes."""

import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from automation.common import MaintenanceError, canonical
from automation.release import evidence, releases
from automation.review import proposal

ROOT = Path(__file__).resolve().parents[3]
REPO = 'Lanrith/lanrith'


class PartialProposalTests(unittest.TestCase):
    """Keep candidate publication separate from incomplete security assessment."""

    def fixture(self, root: Path) -> None:
        """Create a clean repository containing the minimal proposal inputs."""
        for name, raw in {
            'security/update-policy.json': canonical({'repository': REPO, 'paid_ai': False}),
            'builders/alloy/ui-dependencies.patch': b'old\n',
            'build-inputs.json': b'{}\n',
        }.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        subprocess.run(['/usr/bin/git', 'init', '-q'], cwd=root, check=True, capture_output=True)
        subprocess.run(['/usr/bin/git', 'add', '.'], cwd=root, check=True, capture_output=True)
        subprocess.run(
            [
                '/usr/bin/git',
                '-c',
                'user.name=fixture',
                '-c',
                'user.email=fixture@example.invalid',
                'commit',
                '-qm',
                'fixture',
            ],
            cwd=root,
            check=True,
            capture_output=True,
        )

    def test_partial_candidate_is_audited_and_never_claims_resolver_recovery(self) -> None:
        """A Debian failure preserves the npm candidate but leaves the incident open."""
        self.evaluate(change=True)

    def test_no_independent_candidate_remains_blocked_not_current(self) -> None:
        """Unavailable coverage alone cannot produce an empty PR or a clean result."""
        self.evaluate(change=False)

    def evaluate(self, *, change: bool) -> None:
        """Exercise the real proposal and CLI paths around a failed Debian lookup."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            owner = root / 'owner'
            self.fixture(owner)
            output = root / 'proposal-result.json'
            github_output = root / 'github-output'

            def alloy(
                directory: Path, _policy: dict, reasons: list, *, blocked: list | None = None
            ) -> dict:
                self.assertIsNotNone(blocked)
                if change:
                    (directory / 'builders/alloy/ui-dependencies.patch').write_bytes(b'fixed\n')
                    reasons.append(
                        {
                            'type': 'security-fix',
                            'ecosystem': 'npm',
                            'package': 'cross-spawn',
                            'installed': '7.1.0',
                            'fixed': '7.1.1',
                            'id': 'GHSA-w3gc-668g-rf8f',
                            'source': 'https://api.github.com/advisories/GHSA-w3gc-668g-rf8f',
                            'evidence_sha256': 'd' * 64,
                        }
                    )
                return {}

            with (
                patch.dict(
                    os.environ,
                    {
                        'GITHUB_RUN_ID': '123',
                        'GITHUB_OUTPUT': str(github_output),
                        'LANRITH_EVIDENCE_DIR': '',
                    },
                ),
                patch.object(
                    sys,
                    'argv',
                    [
                        'security_updates.py',
                        'propose',
                        '--repository',
                        REPO,
                        '--source',
                        'c' * 40,
                        '--owner',
                        str(owner),
                        '--output',
                        str(output),
                    ],
                ),
                patch.object(proposal, '_update_project_toolchains'),
                patch.object(proposal, '_update_builder_go_versions'),
                patch.object(proposal, 'update_alloy_dependencies', side_effect=alloy),
                patch.object(
                    proposal,
                    'debian_reasons',
                    side_effect=MaintenanceError('Linux coverage missing'),
                ),
                patch.object(proposal, '_update_component_releases', return_value={}),
                patch.object(proposal, '_write_package_policy'),
                patch.object(proposal.published_go, 'reconcile'),
                patch.object(proposal.inputs, 'validate_changes', return_value=[]),
            ):
                if change:
                    runpy.run_path(
                        str(ROOT / 'scripts/maintenance/security_updates.py'), run_name='__main__'
                    )
                else:
                    with self.assertRaisesRegex(MaintenanceError, 'scans remain blocked'):
                        runpy.run_path(
                            str(ROOT / 'scripts/maintenance/security_updates.py'),
                            run_name='__main__',
                        )

            record = json.loads(output.read_bytes())
            self.assertEqual(
                record['blocked_scans'], [{'scanner': 'debian', 'error': 'Linux coverage missing'}]
            )
            if change:
                self.assertEqual(record['state'], 'proposed-with-blockers')
                evidence.validate_candidate(record['candidate'])
                self.assertIn('changed=true', github_output.read_text())
                with patch.object(releases, 'blocked_issue') as blocked:
                    releases.resolver_recovered(REPO, output)
                blocked.assert_called_once_with(REPO, output)
            else:
                self.assertEqual(record['state'], 'blocked')
                self.assertFalse(github_output.exists())
                self.assertFalse((owner / evidence.CANDIDATE).exists())


if __name__ == '__main__':
    unittest.main()
