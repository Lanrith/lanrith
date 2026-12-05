"""Owner-local release jobs use the immutable platform with scoped service inputs."""

import tempfile
import unittest
from pathlib import Path

import yaml

from lanrith.build import owner_workflow
from lanrith.contracts.release.release import ReleaseError


class OwnerWorkflowTests(unittest.TestCase):
    """Check installation, refresh and tamper detection on the normal owner layout."""

    def test_refresh_preserves_owner_jobs_and_verifies_only_the_admitted_signer(self) -> None:
        """Install the pipeline twice, upgrade it, then reject a changed secret-bearing step."""
        owner = Path(self.enterContext(tempfile.TemporaryDirectory()))
        workflow = owner / '.github/workflows/build.yml'
        workflow.parent.mkdir(parents=True)
        sha = 'a' * 40
        successor = 'b' * 40
        workflow.write_text(
            'name: Owner build\njobs:\n  image:\n'
            '    uses: Lanrith/lanrith/.github/workflows/consumer.yml@'
            + sha
            + '\n    with:\n      publish: true\n    secrets:\n'
            '      LANRITH_BOOT_KEY: ${{ secrets.LANRITH_BOOT_KEY }}\n'
            + '  owner-check:\n    runs-on: ubuntu-latest\n    steps: []\n'
        )

        owner_workflow.install(owner, sha)
        initial = workflow.read_text()
        owner_workflow.install(owner, sha)
        self.assertEqual(workflow.read_text(), initial)
        workflow.write_text(initial.replace('consumer.yml@' + sha, 'consumer.yml@' + successor))
        owner_workflow.install(owner, successor)
        text = workflow.read_text()
        jobs = yaml.safe_load(text)['jobs']

        self.assertNotIn(sha, text)
        self.assertIn('owner-check', jobs)
        self.assertFalse(jobs['image']['with']['publish'])
        self.assertNotIn('secrets', jobs['image'])
        self.assertEqual(jobs['sign']['needs'], 'image')
        self.assertEqual(jobs['sign']['steps'][1]['with']['path'], 'owner')
        self.assertIn('secrets[steps.admission.outputs.service_0]', text)
        self.assertNotIn('job.workflow_sha', text)
        workflow.write_text(text.replace('Assemble and sign', 'Modified sign'))
        with self.assertRaisesRegex(ReleaseError, 'Refresh build.yml'):
            owner_workflow.validate(workflow, successor, required=True)
