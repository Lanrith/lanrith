"""Disk preparation must preserve its budget, diagnostics and cleanup boundary."""

import contextlib
import datetime as dt
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Unpack
from unittest.mock import patch

import yaml

from automation.maintenance import cleanup
from tests.support.automation import GitHubRequestOptions

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    'prepare_runner', ROOT / 'scripts/maintenance/prepare_runner.py'
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
GIB = 1024**3


class RunnerDiskTests(unittest.TestCase):
    """Exercise runner disk reclamation and the diagnostics retained for audit."""

    def environment(self, temporary: str | Path) -> dict:
        """Construct the hosted Linux runner environment for the temporary workspace."""
        return {
            'GITHUB_ACTIONS': 'true',
            'RUNNER_ENVIRONMENT': 'github-hosted',
            'RUNNER_OS': 'Linux',
            'RUNNER_TEMP': str(temporary),
            'ImageVersion': 'synthetic-image',
            'GH_TOKEN': 'private-canary-must-not-appear-in-diagnostics',
        }

    def evaluate(
        self,
        temporary: str | Path,
        after: int,
        *,
        before: int = 18 * GIB,
        command_error: Exception | None = None,
        profile: str = 'platform',
    ) -> tuple | None:
        """Evaluate disk preparation with fixture capacity measurements and command results."""

        def usage(free: int) -> SimpleNamespace:
            return SimpleNamespace(total=100 * GIB, used=100 * GIB - free, free=free)

        with (
            patch.dict(os.environ, self.environment(temporary)),
            patch.object(runner.shutil, 'disk_usage', side_effect=[usage(before), usage(after)]),
            patch.object(runner.subprocess, 'run', side_effect=command_error) as command,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            try:
                value = runner.prepare(profile)
                return value, command, output.getvalue()
            finally:
                self.last_command = command

    def test_cleanup_reclaims_space_and_keeps_only_public_diagnostics(self) -> None:
        """Cleanup reclaims space and keeps only public diagnostics."""
        with tempfile.TemporaryDirectory() as temporary:
            value, command, output = self.evaluate(temporary, 66 * GIB)
            report = json.loads((Path(temporary) / 'runner-disk.json').read_text())

            self.assertEqual(value, report)
            self.assertEqual(value['result'], 'pass')
            self.assertEqual(value['before']['free_bytes'], 18 * GIB)
            self.assertEqual(value['after']['free_bytes'], 66 * GIB)
            self.assertEqual(value['minimum_free_bytes'], 60 * GIB)
            self.assertIn('66.00 GiB free', output)
            self.assertNotIn('private-canary', json.dumps(value))
            self.assertEqual(value['runner']['ImageVersion'], 'synthetic-image')
            self.assertTrue(command.call_args.kwargs['check'])

    def test_sufficient_initial_space_skips_cleanup_at_the_budget(self) -> None:
        """Keep installed SDKs when the initial measurement already meets the budget."""
        with tempfile.TemporaryDirectory() as temporary:
            value, command, _ = self.evaluate(temporary, 60 * GIB, before=60 * GIB)

        command.assert_not_called()
        self.assertEqual(value['cleanup_paths'], [])
        self.assertEqual(value['before'], value['after'])
        self.assertEqual(value['result'], 'pass')

    def test_insufficient_space_fails_with_actual_measurement_and_retained_report(self) -> None:
        """Insufficient space fails with actual measurement and retained report."""
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError, '59.00 GiB free.*60.00 GiB'):
                self.evaluate(temporary, 59 * GIB)

            report = json.loads((Path(temporary) / 'runner-disk.json').read_text())

            self.assertEqual(report['result'], 'fail')
            self.assertEqual(report['after']['free_bytes'], 59 * GIB)
            self.assertIn('60.00 GiB', report['error'])

    def test_exact_original_budget_passes_and_one_byte_less_fails(self) -> None:
        """Exact original budget passes and one byte less fails."""
        for available in (60 * GIB, 60 * GIB - 1):
            with self.subTest(available=available), tempfile.TemporaryDirectory() as temporary:
                if available == 60 * GIB:
                    self.assertEqual(self.evaluate(temporary, available)[0]['result'], 'pass')
                else:
                    with self.assertRaises(RuntimeError):
                        self.evaluate(temporary, available)

    def test_private_canary_uses_its_bounded_assembly_profile(self) -> None:
        """Private canary uses its bounded assembly profile."""
        context = {
            'GITHUB_REPOSITORY': 'Lanrith/config-template-qualification',
            'GITHUB_JOB': 'image',
        }
        with patch.dict(os.environ, context), tempfile.TemporaryDirectory() as temporary:
            value, _, _ = self.evaluate(temporary, 38 * GIB, profile='isolated-consumer')

            self.assertEqual(value['minimum_free_bytes'], 32 * GIB)
            with self.assertRaises(RuntimeError):
                self.evaluate(temporary, 32 * GIB - 1, profile='isolated-consumer')
            with self.assertRaises(RuntimeError):
                self.evaluate(temporary, 38 * GIB)

    def test_consumer_profile_cannot_lower_platform_or_compiler_requirements(self) -> None:
        """Consumer profile cannot lower platform or compiler requirements."""
        for repository, job in [
            ('Lanrith/lanrith', 'image'),
            ('Lanrith/config-template-qualification', 'packages'),
        ]:
            with (
                self.subTest(repository=repository, job=job),
                tempfile.TemporaryDirectory() as temporary,
                patch.dict(
                    os.environ,
                    self.environment(temporary)
                    | {'GITHUB_REPOSITORY': repository, 'GITHUB_JOB': job},
                ),
                patch.object(runner.subprocess, 'run') as command,
            ):
                with self.assertRaisesRegex(RuntimeError, 'restricted to the isolated image'):
                    runner.prepare('isolated-consumer')
                command.assert_not_called()

    def test_cleanup_failure_does_not_claim_space_reclaimed_or_pass(self) -> None:
        """Cleanup failure does not claim space reclaimed or pass."""
        with tempfile.TemporaryDirectory() as temporary:
            error = subprocess.CalledProcessError(1, ['sudo', 'rm'])

            with self.assertRaises(subprocess.CalledProcessError):
                self.evaluate(temporary, 80 * GIB, command_error=error)

            report = json.loads((Path(temporary) / 'runner-disk.json').read_text())

            self.assertEqual(report['result'], 'fail')
            self.assertNotIn('after', report)
            self.assertIn('error', report)

    def test_local_or_self_hosted_execution_never_runs_privileged_cleanup(self) -> None:
        """Local or self-hosted execution never runs privileged cleanup."""
        for key, value in (
            ('GITHUB_ACTIONS', 'false'),
            ('RUNNER_ENVIRONMENT', 'self-hosted'),
            ('RUNNER_OS', 'Windows'),
        ):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as temporary:
                environment = self.environment(temporary) | {key: value}
                with (
                    patch.dict(os.environ, environment),
                    patch.object(runner.subprocess, 'run') as command,
                    patch.object(runner.shutil, 'disk_usage') as usage,
                ):
                    with self.assertRaisesRegex(RuntimeError, 'disposable GitHub-hosted Linux'):
                        runner.prepare()
                    command.assert_not_called()
                    usage.assert_not_called()

                    self.assertFalse((Path(temporary) / 'runner-disk.json').exists())

    def test_diagnostics_symlink_cannot_redirect_privileged_preparation(self) -> None:
        """Diagnostics symlink cannot redirect privileged preparation."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / 'keep.json'
            target.write_text('keep')
            (root / 'runner-disk.json').symlink_to(target)
            with (
                patch.dict(os.environ, self.environment(root)),
                patch.object(runner.subprocess, 'run') as command,
            ):
                with self.assertRaisesRegex(RuntimeError, 'regular file'):
                    runner.prepare()
                command.assert_not_called()

            self.assertEqual(target.read_text(), 'keep')

    def test_runner_temp_alias_can_be_used_without_changing_cleanup_targets(self) -> None:
        """Runner temp alias can be used without changing cleanup targets."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            actual = root / 'actual'
            actual.mkdir()
            alias = root / 'alias'
            alias.symlink_to(actual, target_is_directory=True)
            value, _, _ = self.evaluate(alias, 64 * GIB)

            self.assertEqual(value['after']['path'], str(actual))
            self.assertEqual(
                json.loads((actual / 'runner-disk.json').read_text())['result'], 'pass'
            )

    def test_cleanup_is_fixed_sdk_only_and_cannot_follow_environment_overrides(self) -> None:
        """Cleanup is fixed sdk only and cannot follow environment overrides."""
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / 'keep-source'
            marker.write_text('unchanged')
            with patch.dict(
                os.environ,
                {
                    'GHCUP_INSTALL_BASE_PREFIX': temporary,
                    'SWIFT_PATH': temporary,
                    'GITHUB_WORKSPACE': temporary,
                },
            ):
                _, command, _ = self.evaluate(temporary, 64 * GIB)
            argv = command.call_args.args[0]

            self.assertNotIn(temporary, argv)
            self.assertNotIn('shell', command.call_args.kwargs)
            self.assertIn('--one-file-system', argv)
            self.assertIn('/usr/share/swift', argv)
            self.assertIn('/usr/local/.ghcup', argv)
            for protected in (
                '/opt/hostedtoolcache',
                '/var/lib/docker',
                '/home/runner/work',
                '/usr/local/go',
                '/usr/bin',
            ):
                self.assertNotIn(protected, argv)
            self.assertEqual(marker.read_text(), 'unchanged')


class RunnerDiskHandoffTests(unittest.TestCase):
    """Require disk preparation before a build job downloads its artifacts."""

    def test_every_compiler_and_native_job_prepares_disk_before_artifact_download(self) -> None:
        """Prepare runner disk space before downloading compiler and native artifacts."""
        for name in ('build-base.yml', 'package-check.yml'):
            workflow = yaml.safe_load((ROOT / '.github/workflows' / name).read_text())
            jobs = (
                ('packages', 'build')
                if name == 'build-base.yml'
                else ('packages', 'image', 'profiles')
            )
            for job in jobs:
                with self.subTest(workflow=name, job=job):
                    steps = workflow['jobs'][job]['steps']
                    prepared = next(i for i, s in enumerate(steps) if s.get('id') == 'runner-disk')
                    downloaded = next(
                        i
                        for i, s in enumerate(steps)
                        if s.get('uses', '').startswith('actions/download-artifact@')
                    )

                    self.assertLess(prepared, downloaded)
                    self.assertEqual(
                        steps[prepared]['run'], 'python3 scripts/maintenance/prepare_runner.py'
                    )
                    report = steps[prepared + 1]

                    self.assertEqual(report['if'], 'always()')
                    self.assertEqual(report['with']['path'], '${{ runner.temp }}/runner-disk.json')
                    self.assertEqual(report['with']['retention-days'], 1)

    def test_only_completed_known_disk_reports_enter_short_artifact_cleanup(self) -> None:
        """Select disk reports for short retention only after their known runs finish."""
        clock = dt.datetime(2026, 11, 1, 13, tzinfo=dt.UTC)
        artifacts = [
            {
                'id': i,
                'name': name,
                'size_in_bytes': 1024,
                'expired': False,
                'workflow_run': {'id': i},
            }
            for i, name in enumerate(
                ('runner-disk-packages-1', 'runner-disk-native-1', 'runner-disk-private-key-1'), 1
            )
        ]

        def get(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list:
            if '/actions/caches?' in endpoint:
                return [{'total_count': 0, 'actions_caches': []}]
            if kwargs.get('paginate'):
                return [{'artifacts': artifacts}]
            return {
                'name': 'Release',
                'status': 'completed',
                'updated_at': (clock - dt.timedelta(hours=3)).isoformat(),
            }

        result = cleanup.plan('Lanrith/lanrith', get=get, clock=clock)

        self.assertEqual([a['id'] for a in result['artifacts']], [1, 2])
        self.assertEqual(result['bytes'], 2048)
