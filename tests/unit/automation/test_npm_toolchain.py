"""Npm resolution uses only the reviewed image and never inherits workflow credentials."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from automation.common import MaintenanceError
from automation.dependencies import npm_toolchain


class NpmToolchainTests(unittest.TestCase):
    """Check toolchain identity, cleanup and process isolation."""

    def test_extracts_without_running_container_and_scrubs_workflow_credentials(self) -> None:
        """Digest-pinned tools replace runner npm without exposing the GitHub token."""
        pin = {'node_image': 'docker.io/library/node@sha256:' + 'a' * 64, 'node_version': '24.22.3'}
        outputs = [b'b' * 64, b'', b'', b'v24.22.3\n', b'11.19.1\n']
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.dict(
                os.environ,
                {'GH_TOKEN': 'fixture-private-token', 'npm_config_userconfig': '/private'},
            ),
            patch.object(
                npm_toolchain,
                'run',
                side_effect=[subprocess.CompletedProcess([], 0, v) for v in outputs],
            ) as run,
        ):
            env = npm_toolchain.environment(pin, Path(temporary))

        self.assertEqual(run.call_args_list[0].args[-1], pin['node_image'])
        self.assertIn('none', run.call_args_list[0].args)
        self.assertEqual(run.call_args_list[2].args, ('docker', 'rm', 'b' * 64))
        self.assertNotIn('GH_TOKEN', env)
        self.assertEqual(env['npm_config_userconfig'], '/dev/null')
        self.assertEqual(env['npm_config_ignore_scripts'], 'true')

    def test_unpinned_image_is_rejected_before_any_tool_execution(self) -> None:
        """A mutable tag or foreign image cannot supply the resolver executable."""
        with tempfile.TemporaryDirectory() as temporary, patch.object(npm_toolchain, 'run') as run:
            for image in ('node:24', 'foreign/node@sha256:' + 'a' * 64):
                with self.subTest(image=image), self.assertRaises(MaintenanceError):
                    npm_toolchain.environment({'node_image': image}, Path(temporary))

        run.assert_not_called()

    def test_copy_failure_still_removes_the_created_container(self) -> None:
        """A partial extraction cannot leave containers behind after a failed proposal."""
        pin = {'node_image': 'docker.io/library/node@sha256:' + 'a' * 64, 'node_version': '24.22.3'}
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(
                npm_toolchain,
                'run',
                side_effect=[
                    subprocess.CompletedProcess([], 0, b'b' * 64),
                    subprocess.CalledProcessError(1, ['docker', 'cp']),
                    subprocess.CompletedProcess([], 0, b''),
                ],
            ) as run,
            self.assertRaises(subprocess.CalledProcessError),
        ):
            npm_toolchain.environment(pin, Path(temporary))

        self.assertEqual(run.call_args_list[-1].args, ('docker', 'rm', 'b' * 64))
