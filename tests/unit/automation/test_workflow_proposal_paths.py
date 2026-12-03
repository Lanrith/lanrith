"""Exercise the Git staging boundary for each supported repository layout."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from automation.common import MaintenanceError
from automation.maintenance.control_updates import proposal_paths


class WorkflowProposalPathsTests(unittest.TestCase):
    """Stage only the files that belong to a proposal in each supported checkout layout."""

    def fixture(self, root: Path, repo: str) -> None:
        """Write the workflows and proposal records for the fixture repository."""
        files = {
            '.github/workflows/update.yml': 'name: Update\n',
            'security/automation-update.json': '{}\n',
            'security/slsa-assessment.json'
            if repo == 'Lanrith/lanrith'
            else 'security/maintenance-source.json': '{}\n',
            'security/unrelated.json': 'must stay unstaged\n',
            'unrelated.txt': 'must stay unstaged\n',
        }
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    def test_each_repository_can_commit_its_complete_proposal_without_unrelated_files(self) -> None:
        """Each repository can commit its complete proposal without unrelated files."""

        def check_staged_proposal(repo: str) -> None:
            with self.subTest(repo=repo), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.fixture(root, repo)

                def git(*args: str) -> str:
                    return subprocess.run(
                        ['/usr/bin/git', *args],
                        cwd=root,
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout

                git('init', '--quiet')
                old = subprocess.run(
                    [
                        '/usr/bin/git',
                        'add',
                        '--',
                        '.github/workflows/',
                        'security/maintenance-source.json',
                        'security/slsa-assessment.json',
                        'security/automation-update.json',
                    ],
                    check=False,
                    cwd=root,
                    capture_output=True,
                    text=True,
                )

                self.assertNotEqual(old.returncode, 0)
                self.assertIn('did not match any files', old.stderr)
                git('add', '--', *proposal_paths(root, repo))
                git(
                    '-c',
                    'user.name=Proposal test',
                    '-c',
                    'user.email=proposal@example.invalid',
                    '-c',
                    'commit.gpgsign=false',
                    'commit',
                    '-m',
                    'Stage complete proposal',
                )
                names = set(git('ls-tree', '-r', '--name-only', 'HEAD').splitlines())
                expected = {
                    '.github/workflows/update.yml',
                    'security/automation-update.json',
                    'security/slsa-assessment.json'
                    if repo == 'Lanrith/lanrith'
                    else 'security/maintenance-source.json',
                }

                self.assertEqual(names, expected)
                self.assertIn('?? security/unrelated.json', git('status', '--porcelain'))

        for repo in ('Lanrith/lanrith', 'Lanrith/router-policy-agent', 'Lanrith/discovery-bridge'):
            check_staged_proposal(repo)

    def test_required_evidence_cannot_be_silently_omitted(self) -> None:
        """Required evidence cannot be silently omitted."""
        for repo, name in (
            ('Lanrith/lanrith', 'security/slsa-assessment.json'),
            ('Lanrith/router-policy-agent', 'security/maintenance-source.json'),
            ('Lanrith/discovery-bridge', 'security/automation-update.json'),
        ):
            with self.subTest(repo=repo), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.fixture(root, repo)
                (root / name).unlink()

                with self.assertRaisesRegex(MaintenanceError, 'missing required evidence'):
                    proposal_paths(root, repo)

    def test_symlinked_evidence_or_parent_is_rejected(self) -> None:
        """Symlinked evidence or parent is rejected."""
        for target in ('security/automation-update.json', 'security'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.fixture(root, 'Lanrith/lanrith')
                path = root / target
                moved = root / 'moved-evidence'
                path.rename(moved)
                path.symlink_to(moved, target_is_directory=moved.is_dir())

                with self.assertRaisesRegex(MaintenanceError, 'symlinks'):
                    proposal_paths(root, 'Lanrith/lanrith')

    def test_unknown_repository_is_rejected(self) -> None:
        """Unknown repository is rejected."""
        with self.assertRaisesRegex(MaintenanceError, 'outside the maintenance installation'):
            proposal_paths(Path('/unused'), 'Lanrith/untrusted')
