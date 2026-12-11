"""Assessment drift must block the cheap preflight before expensive package work."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from subprocess import CompletedProcess

ROOT = Path(__file__).resolve().parents[3]


class WorkflowAssessmentPreflightTests(unittest.TestCase):
    """Check workflow contents against their reviewed assessment before package work."""

    def check(self, mutation: Callable[[Path], None] | None = None) -> subprocess.CompletedProcess:
        """Run workflow preflight in a temporary copy with an optional mutation."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / '.github/workflows', root / '.github/workflows')
            shutil.copytree(
                ROOT / 'lanrith', root / 'lanrith', ignore=shutil.ignore_patterns('__pycache__')
            )
            (root / 'security').mkdir()
            for name in (
                'scripts/checks',
                'scripts/release',
                'scripts/maintenance',
                'automation/maintenance',
            ):
                (root / name).mkdir(parents=True)
            shutil.copyfile(
                ROOT / 'automation/maintenance/capacity.py',
                root / 'automation/maintenance/capacity.py',
            )
            shutil.copyfile(
                ROOT / 'security/slsa-assessment.json', root / 'security/slsa-assessment.json'
            )
            shutil.copyfile(
                ROOT / 'scripts/checks/check_workflows.py',
                root / 'scripts/checks/check_workflows.py',
            )
            shutil.copyfile(
                ROOT / 'scripts/release/publish_release.py',
                root / 'scripts/release/publish_release.py',
            )
            shutil.copyfile(
                ROOT / 'scripts/maintenance/prepare_runner.py',
                root / 'scripts/maintenance/prepare_runner.py',
            )
            if mutation:
                mutation(root)
            return subprocess.run(
                [sys.executable, str(root / 'scripts/checks/check_workflows.py')],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )

    def test_exact_reviewed_workflows_pass_the_preflight(self) -> None:
        """Admit the repository's reviewed workflows through preflight."""
        result = self.check()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Workflow trust boundaries verified.', result.stdout)

    def test_workflow_drift_fails_before_package_qualification_with_an_actionable_path(
        self,
    ) -> None:
        """Workflow drift fails before package qualification with an actionable path."""

        def change(root: Path) -> None:
            path = root / '.github/workflows/build-base.yml'
            path.write_bytes(path.read_bytes() + b'\n# Unreviewed workflow change.\n')

        result = self.check(change)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            'Assessed workflow hash differs: .github/workflows/build-base.yml', result.stderr
        )
        self.assertIn('before the package build', result.stderr)

    def test_host_package_installs_reject_unscoped_sources_and_authentication_bypasses(
        self,
    ) -> None:
        """Keep third-party repositories out while failing real Ubuntu transport/auth errors."""
        for old, new in (
            (
                '-o Dir::Etc::sourceparts=/dev/null',
                '-o Dir::Etc::sourceparts=/etc/apt/sources.list.d',
            ),
            ('sudo apt-get "${apt_options[@]}" install', 'sudo apt-get install'),
            ('update -qq', 'update -qq || true'),
            ('install --yes', 'install --yes --allow-unauthenticated'),
            ('-o APT::Update::Error-Mode=any', '-o APT::Update::Error-Mode=persistent'),
            ('test -s /etc/apt/sources.list.d/ubuntu.sources', 'true'),
        ):

            def change(root: Path, old: str = old, new: str = new) -> None:
                name = '.github/workflows/check.yml'
                path = root / name
                path.write_text(path.read_text().replace(old, new))
                assessment = root / 'security/slsa-assessment.json'
                value = json.loads(assessment.read_bytes())
                value['reviewed_workflows'][name] = hashlib.sha256(path.read_bytes()).hexdigest()
                assessment.write_text(json.dumps(value))

            result = self.check(change)
            with self.subTest(change=new):
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Host APT installs must require signed Ubuntu sources', result.stderr)

    def test_canary_cannot_gain_write_authority_even_with_an_updated_assessment_hash(self) -> None:
        """Recorded test advisories must never carry production approval or release authority."""

        def change(root: Path) -> None:
            name = '.github/workflows/automation-canary.yml'
            path = root / name
            path.write_text(path.read_text().replace('contents: read', 'contents: write'))
            assessment = root / 'security/slsa-assessment.json'
            value = json.loads(assessment.read_bytes())
            value['reviewed_workflows'][name] = hashlib.sha256(path.read_bytes()).hexdigest()
            assessment.write_text(json.dumps(value))

        result = self.check(change)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('canary must remain read-only', result.stderr)

    def test_deleting_an_assessed_workflow_cannot_bypass_the_preflight(self) -> None:
        """Deleting an assessed workflow cannot bypass the preflight."""

        def change(root: Path) -> None:
            path = root / 'security/slsa-assessment.json'
            value = json.loads(path.read_bytes())
            del value['reviewed_workflows']['.github/workflows/build-base.yml']
            path.write_text(json.dumps(value))

        result = self.check(change)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('reviewed workflow set is incomplete', result.stderr)

    def test_incomplete_platform_requirements_fail_the_preflight(self) -> None:
        """Incomplete platform requirements fail the preflight."""

        def check_requirement(alteration: str) -> None:
            def change(root: Path) -> None:
                path = root / 'security/slsa-assessment.json'
                value = json.loads(path.read_bytes())
                if alteration == 'missing-requirement':
                    del value['requirements']['isolated-signing']
                elif alteration == 'unsatisfied-requirement':
                    value['requirements']['isolated-signing']['result'] = 'not-assessed'
                elif alteration == 'missing-evidence':
                    del value['requirements']['isolated-signing']['evidence']
                else:
                    value['specification'] = 'unreviewed-specification'
                path.write_text(json.dumps(value))

            with self.subTest(alteration=alteration):
                result = self.check(change)

                self.assertNotEqual(result.returncode, 0)
                self.assertIn('complete requirement assessment', result.stderr)

        for alteration in (
            'missing-requirement',
            'unsatisfied-requirement',
            'missing-evidence',
            'wrong-specification',
        ):
            check_requirement(alteration)

    def test_recovery_workflow_cannot_be_omitted_added_or_changed_after_assessment(self) -> None:
        """Recovery workflow cannot be omitted added or changed after assessment."""

        def check_workflow_change(alteration: str) -> None:
            def change(root: Path) -> None:
                path = root / 'security/slsa-assessment.json'
                value = json.loads(path.read_bytes())
                if alteration == 'missing':
                    del value['reviewed_workflows']['.github/workflows/retry-runner-capacity.yml']
                elif alteration == 'extra':
                    value['reviewed_workflows']['.github/workflows/unreviewed.yml'] = 'a' * 64
                else:
                    (root / '.github/workflows/retry-runner-capacity.yml').write_text(
                        'unreviewed authority'
                    )
                path.write_text(json.dumps(value))

            with self.subTest(alteration=alteration):
                result = self.check(change)

                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    'Assessed workflow hash differs'
                    if alteration == 'changed'
                    else 'reviewed workflow set is incomplete',
                    result.stderr,
                )

        for alteration in ('missing', 'extra', 'changed'):
            check_workflow_change(alteration)

    def changed_workflow(self, name: str, transform: Callable[[str], str]) -> CompletedProcess:
        """Apply a workflow edit and check it against the reviewed assessment."""

        def change(root: Path) -> None:
            path = root / name
            path.write_text(transform(path.read_text()))
            assessment = root / 'security/slsa-assessment.json'
            value = json.loads(assessment.read_text())
            if name in value['reviewed_workflows']:
                value['reviewed_workflows'][name] = hashlib.sha256(path.read_bytes()).hexdigest()
            assessment.write_text(json.dumps(value))

        return self.check(change)

    def test_read_only_version_allocator_is_rejected_even_with_matching_assessment_hash(
        self,
    ) -> None:
        """Read-only version allocator is rejected even with matching assessment hash."""
        result = self.changed_workflow(
            '.github/workflows/build-base.yml',
            lambda s: s.replace('      contents: write', '      contents: read', 1),
        )

        self.assertNotEqual(result.returncode, 0)

    def test_build_token_cannot_be_elevated_to_release_write(self) -> None:
        """Build token cannot be elevated to release write."""
        result = self.changed_workflow(
            '.github/workflows/build-base.yml',
            lambda s: s.replace(
                'timeout-minutes: 360\n    permissions:\n      contents: read',
                'timeout-minutes: 360\n    permissions:\n      contents: write',
                1,
            ),
        )

        self.assertNotEqual(result.returncode, 0)

    def test_version_writer_rejects_moving_checkout_untrusted_events_or_extra_code(self) -> None:
        """Version writer rejects moving checkout untrusted events or extra code."""
        changes = (
            lambda s: s.replace('ref: ${{ job.workflow_sha }}', 'ref: main', 1),
            lambda s: s.replace("github.ref == 'refs/heads/main' && ", '', 1),
            lambda s: s.replace(
                'run: python3 scripts/release/next_version.py',
                'run: python3 scripts/build/build_base.py',
                1,
            ),
            lambda s: s.replace(
                '  packages:\n', '      - run: python3 release/untrusted.py\n  packages:\n', 1
            ),
        )
        for transform in changes:
            with self.subTest(transform=transform):
                self.assertNotEqual(
                    self.changed_workflow('.github/workflows/build-base.yml', transform).returncode,
                    0,
                )

    def test_publisher_rejects_moving_checkout_or_artifact_supplied_executable(self) -> None:
        """Publisher rejects moving checkout or artifact supplied executable."""
        changes = (
            lambda s: s.replace('ref: ${{ job.workflow_sha }}', 'ref: main', 1),
            lambda s: s.replace(
                'python3 tools/scripts/release/publish_release.py',
                'python3 release/publish_release.py',
                1,
            ),
            lambda s: s.replace("github.ref == 'refs/heads/main' && ", '', 1),
        )
        for transform in changes:
            with self.subTest(transform=transform):
                self.assertNotEqual(
                    self.changed_workflow(
                        '.github/workflows/publish-release.yml', transform
                    ).returncode,
                    0,
                )

    def test_current_security_job_cannot_accept_a_snapshot(self) -> None:
        """A successful unsigned PR build must not silently satisfy automatic approval."""
        result = self.changed_workflow(
            '.github/workflows/package-check.yml',
            lambda source: source.replace(
                "needs.build.outputs.security-current == 'true'", 'always()'
            ),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('distinguish current feeds', result.stderr)

    def test_disk_preparation_cannot_be_skipped_even_with_matching_workflow_hash(self) -> None:
        """Disk preparation cannot be skipped even with matching workflow hash."""
        for name in ('.github/workflows/build-base.yml', '.github/workflows/package-check.yml'):
            with self.subTest(workflow=name):
                result = self.changed_workflow(
                    name,
                    lambda s: s.replace('python3 scripts/maintenance/prepare_runner.py', 'true', 1),
                )

                self.assertNotEqual(result.returncode, 0)
                self.assertIn('share the reviewed disk preparation', result.stderr)

    def test_failed_disk_preparation_cannot_hide_its_diagnostics(self) -> None:
        """Failed disk preparation cannot hide its diagnostics."""
        for name in ('.github/workflows/build-base.yml', '.github/workflows/package-check.yml'):
            with self.subTest(workflow=name):
                result = self.changed_workflow(
                    name, lambda s: s.replace('if: always()', 'if: success()', 1)
                )

                self.assertNotEqual(result.returncode, 0)
                self.assertIn('retain bounded one-day diagnostics', result.stderr)

    def test_lowering_the_disk_budget_is_rejected_before_expensive_work(self) -> None:
        """Lowering the disk budget is rejected before expensive work."""

        def change(root: Path) -> None:
            path = root / 'scripts/maintenance/prepare_runner.py'
            path.write_text(
                path.read_text().replace('MINIMUM_FREE_BYTES = 60 *', 'MINIMUM_FREE_BYTES = 30 *')
            )

        result = self.check(change)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('60 GiB build budget', result.stderr)

    def test_capacity_retry_cannot_skip_its_archive_or_use_untrusted_checkout(self) -> None:
        """Capacity retry cannot skip its archive or use untrusted checkout."""
        changes = (
            lambda s: s.replace('needs: [plan, archive-plan]', 'needs: plan', 1),
            lambda s: s.replace('ref: ${{ job.workflow_sha }}', 'ref: main', 1),
            lambda s: s.replace(
                'python3 tools/scripts/maintenance/retry_runner_capacity.py plan',
                'python3 pr/scripts/maintenance/retry_runner_capacity.py plan',
                1,
            ),
            lambda s: s.replace(
                '      contents: read\n      actions: write',
                '      contents: write\n      actions: write',
                1,
            ),
        )
        for transform in changes:
            with self.subTest(transform=transform):
                self.assertNotEqual(
                    self.changed_workflow(
                        '.github/workflows/retry-runner-capacity.yml', transform
                    ).returncode,
                    0,
                )

    def test_reusable_workflow_cannot_silently_require_broader_component_permissions(self) -> None:
        """Catch a shared-controller permission mismatch before a component update PR exists."""

        def change(root: Path) -> None:
            name = '.github/workflows/prepare-workflow-updates.yml'
            path = root / name
            path.write_text(
                path.read_text().replace(
                    '      actions: read\n', '      actions: read\n      issues: write\n'
                )
            )
            assessment = root / 'security/slsa-assessment.json'
            value = json.loads(assessment.read_bytes())
            value['reviewed_workflows'][name] = hashlib.sha256(path.read_bytes()).hexdigest()
            assessment.write_text(json.dumps(value))

        result = self.check(change)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('exceeds component caller permissions', result.stderr)
