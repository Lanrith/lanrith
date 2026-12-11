"""Verify bounded retries for Go downloads and immediate failure for checksum errors."""

import contextlib
import importlib.util
import io
import json
import subprocess
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from lanrith.build.packages import go_download

ERROR = (
    'go: github.com/mattn/go-xmlrpc@v0.0.3: read '
    '"https://proxy.golang.org/github.com/mattn/go-xmlrpc/@v/v0.0.3.zip": '
    'stream error: stream ID 397; INTERNAL_ERROR; received from peer\n'
)


class GoDownloadTests(unittest.TestCase):
    """Exercise download retries and checksum verification for Go modules."""

    def result(self, code: int = 1, stdout: str = '', stderr: str = ERROR) -> CompletedProcess:
        """Construct a Go module download result with the supplied exit status and output."""
        return subprocess.CompletedProcess(('go', 'mod', 'download', 'all'), code, stdout, stderr)

    def test_metadata_queries_cannot_execute_builds_or_mutate_pins(self) -> None:
        """Only the two reviewed manifest/graph inspection commands reach the Go runner."""
        with patch.object(go_download.subprocess, 'run', return_value=self.result(0)) as run:
            for command in (
                ('mod', 'edit', '-json'),
                ('list', '-mod=mod', '-m', '-json', 'golang.org/x/net'),
            ):
                go_download.metadata(*command, cwd='/fixture')
                self.assertEqual(run.call_args.args[0], ('go', *command))
            run.reset_mock()
            for command in (
                (),
                ('test', './...'),
                ('build', '.'),
                ('mod', 'edit', '-replace=golang.org/x/net=/untrusted'),
                ('list', '-mod=mod', '-m', '-json', '-exec=untrusted'),
            ):
                with self.subTest(command=command), self.assertRaises(ValueError):
                    go_download.metadata(*command)
            run.assert_not_called()

    def test_proxy_interruption_retries_identical_download_then_succeeds(self) -> None:
        """Proxy interruption retries identical download then succeeds."""
        success = self.result(0, stderr='')
        environment = {'GOSUMDB': 'sum.golang.org', 'GOPROXY': 'https://proxy.golang.org'}
        with (
            patch.object(
                go_download.subprocess, 'run', side_effect=[self.result(), success]
            ) as run,
            patch.object(go_download.time, 'sleep') as sleep,
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            self.assertIs(go_download.download('all', cwd='/fixture', env=environment), success)

        self.assertEqual(run.call_args_list[0], run.call_args_list[1])
        self.assertEqual(run.call_args.args[0], ('go', 'mod', 'download', 'all'))
        self.assertIs(run.call_args.kwargs['env'], environment)
        sleep.assert_called_once_with(2)

        self.assertIn(ERROR, log.getvalue())

    def test_repeated_transport_failure_stops_after_three_attempts(self) -> None:
        """Repeated transport failure stops after three attempts."""
        with (
            patch.object(go_download.subprocess, 'run', return_value=self.result()) as run,
            patch.object(go_download.time, 'sleep') as sleep,
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            go_download.download('all')

        self.assertEqual(run.call_count, 3)
        self.assertEqual([call.args for call in sleep.call_args_list], [(2,), (5,)])

    def test_checksum_authentication_unknown_modules_and_mixed_errors_never_retry(self) -> None:
        """Checksum authentication unknown modules and mixed errors never retry."""
        for error in (
            'SECURITY ERROR\nchecksum mismatch\n',
            'go: unknown revision v0.0.3\n',
            'go: https://proxy.golang.org/module: 404 Not Found\n',
            ERROR + 'SECURITY ERROR\n',
            'go: updates to go.mod needed\n',
        ):
            with (
                self.subTest(error=error),
                patch.object(
                    go_download.subprocess, 'run', return_value=self.result(stderr=error)
                ) as run,
                patch.object(go_download.time, 'sleep') as sleep,
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                go_download.download('all')
            self.assertEqual(run.call_count, 1)
            sleep.assert_not_called()

    def test_json_download_checks_every_error_and_keeps_successful_records(self) -> None:
        """JSON download checks every error and keeps successful records."""
        successful = json.dumps({'Path': 'example.org/a', 'Sum': 'h1:verified'})
        interrupted = json.dumps({'Path': 'example.org/b', 'Error': ERROR.strip()})

        self.assertTrue(
            go_download.transport_failure(
                self.result(stdout=successful + '\n' + interrupted, stderr='')
            )
        )

        security = json.dumps({'Path': 'example.org/c', 'Error': 'checksum mismatch'})

        self.assertFalse(
            go_download.transport_failure(
                self.result(stdout=interrupted + '\n' + security, stderr='')
            )
        )

        mixed = json.dumps({'Error': 'checksum mismatch\n' + ERROR})

        self.assertFalse(go_download.transport_failure(self.result(stdout=mixed, stderr='')))
        self.assertFalse(
            go_download.transport_failure(self.result(stdout='invalid json', stderr=ERROR))
        )

    def test_timeout_or_process_kill_is_not_classified_as_download_transport(self) -> None:
        """Timeout or process kill is not classified as download transport."""
        self.assertFalse(go_download.transport_failure(self.result(-9)))
        with (
            patch.object(
                go_download.subprocess, 'run', side_effect=subprocess.TimeoutExpired('go', 600)
            ) as run,
            patch.object(go_download.time, 'sleep') as sleep,
            self.assertRaises(subprocess.TimeoutExpired),
        ):
            go_download.download('all')
        self.assertEqual(run.call_count, 1)
        sleep.assert_not_called()

    def test_worker_retries_downloads_but_never_compilers_tests_or_scans(self) -> None:
        """Worker retries downloads but never compilers tests or scans."""
        path = Path(__file__).resolve().parents[4] / 'scripts/build/alloy/alloy_worker.py'
        spec = importlib.util.spec_from_file_location('alloy_worker', path)
        worker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(worker)
        with (
            patch.object(worker.go_download, 'download') as download,
            patch.object(worker.subprocess, 'run') as run,
        ):
            worker.run('go', 'mod', 'download', '-json', 'example.org/a@v1.2.3', cwd='/fixture')
            download.assert_called_once_with('-json', 'example.org/a@v1.2.3', cwd='/fixture')
            run.assert_not_called()
        with (
            patch.object(worker.go_download, 'resolve') as resolve,
            patch.object(worker.subprocess, 'run') as run,
        ):
            worker.run('go', 'get', 'example.org/a@v1.2.3', cwd='/fixture')

            resolve.assert_called_once_with('example.org/a@v1.2.3', cwd='/fixture')
            run.assert_not_called()
        for command in (
            ('go', 'test', './...'),
            ('go', 'build', '.'),
            ('go', 'mod', 'verify'),
            ('/scanner', './...'),
        ):
            with (
                self.subTest(command=command),
                patch.object(worker.go_download, 'download') as download,
                patch.object(
                    worker.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, command)
                ) as run,
                self.assertRaises(subprocess.CalledProcessError),
            ):
                worker.run(*command)
            download.assert_not_called()

            self.assertEqual(run.call_count, 1)

    def test_resolution_retries_same_pins_and_retains_download_diagnostics(self) -> None:
        """Dependency resolution can recover a proxy interruption without changing its pins."""
        progress = 'go: downloading github.com/mattn/go-xmlrpc v0.0.3\n'
        environment = {'GOSUMDB': 'sum.golang.org', 'GOPROXY': 'https://proxy.golang.org'}
        success = self.result(0, stderr='')
        with (
            patch.object(
                go_download.subprocess,
                'run',
                side_effect=[self.result(stderr=progress + ERROR), success],
            ) as run,
            patch.object(go_download.time, 'sleep') as sleep,
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            result = go_download.resolve(
                'github.com/mattn/go-xmlrpc@v0.0.3', cwd='/fixture', env=environment
            )

        self.assertIs(result, success)
        self.assertEqual(run.call_args_list[0], run.call_args_list[1])
        self.assertEqual(run.call_args.args[0], ('go', 'get', 'github.com/mattn/go-xmlrpc@v0.0.3'))
        self.assertIs(run.call_args.kwargs['env'], environment)
        self.assertIn(ERROR, log.getvalue())
        sleep.assert_called_once_with(2)

    def test_resolution_transport_budget_is_bounded_and_other_failures_stay_visible(self) -> None:
        """Retry transport failures at most three times and surface hard failures immediately."""
        for error, count in (
            (ERROR, 3),
            ('go: downloading example.org/a v1.2.3\nSECURITY ERROR: checksum mismatch\n', 1),
            ('go: unknown revision v1.2.3\n', 1),
            ('go: module requires go >= 1.28\n', 1),
            (ERROR + 'SECURITY ERROR: checksum mismatch\n', 1),
        ):
            with (
                self.subTest(error=error),
                patch.object(
                    go_download.subprocess, 'run', return_value=self.result(stderr=error)
                ) as run,
                patch.object(go_download.time, 'sleep') as sleep,
                contextlib.redirect_stderr(io.StringIO()) as log,
                self.assertRaises(subprocess.CalledProcessError),
            ):
                go_download.resolve('example.org/a@v1.2.3')

            self.assertEqual(run.call_count, count)
            self.assertEqual(sleep.call_count, count - 1)
            self.assertIn(error, log.getvalue())


if __name__ == '__main__':
    unittest.main()
