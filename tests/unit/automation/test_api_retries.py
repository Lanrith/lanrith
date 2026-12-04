"""Temporary read failures may retry; writes and authorization failures may not."""

import json
import subprocess
import unittest
from unittest.mock import patch

from automation import common


class GitHubReadRetryTests(unittest.TestCase):
    """Exercise retry and failure handling for GitHub API requests."""

    def response(
        self, code: int = 0, out: bytes = b'{"ok":true}', error: bytes = b''
    ) -> subprocess.CompletedProcess[bytes]:
        """Build a GitHub CLI response for the requested status and output."""
        return subprocess.CompletedProcess([], code, out, error)

    def test_retry_discards_partial_paginated_inventory(self) -> None:
        """Retry discards partial paginated inventory."""
        failure = self.response(1, b'[{"partial":true}]', b'dial tcp: i/o timeout')
        success = self.response(out=b'[{"complete":true}]')
        with (
            patch.object(common.subprocess, 'run', side_effect=[failure, success]) as run,
            patch.object(common.time, 'sleep') as sleep,
        ):
            self.assertEqual(
                common.api('repos/Lanrith/lanrith/releases', paginate=True), [{'complete': True}]
            )
        self.assertEqual(run.call_args_list[0], run.call_args_list[1])
        sleep.assert_called_once_with(1)

    def test_read_retries_are_bounded(self) -> None:
        """Read retries are bounded."""
        for failure in (
            self.response(1, error=b'HTTP 503'),
            self.response(1, error=b'unexpected end of JSON input'),
            subprocess.TimeoutExpired('gh', 180),
        ):
            with (
                self.subTest(failure=failure),
                patch.object(common.subprocess, 'run', side_effect=[failure] * 3) as run,
                patch.object(common.time, 'sleep') as sleep,
            ):
                with self.assertRaises(common.MaintenanceError):
                    common.api('repos/Lanrith/lanrith/actions/runs/123')
                self.assertEqual(run.call_count, 3)
                self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 3])

    def test_rejected_and_malformed_reads_do_not_retry(self) -> None:
        """Rejected and malformed reads do not retry."""
        failures = [
            self.response(1, error=b'HTTP ' + code) for code in (b'401', b'403', b'404', b'422')
        ]
        failures += [
            self.response(out=b'{"x":1,"x":2}'),
            self.response(1, error=b'x509: unknown authority'),
            self.response(1, error=b'gh: Forbidden (HTTP 403): unexpected end of JSON input'),
        ]
        for failure in failures:
            with (
                self.subTest(failure=failure),
                patch.object(common.subprocess, 'run', return_value=failure) as run,
                patch.object(common.time, 'sleep') as sleep,
            ):
                with self.assertRaises(common.MaintenanceError):
                    common.api('repos/Lanrith/lanrith/releases')
                self.assertEqual(run.call_count, 1)
                sleep.assert_not_called()

    def test_mutations_are_never_blindly_retried(self) -> None:
        """Mutations are never blindly retried."""
        for method in ('POST', 'PATCH', 'PUT', 'DELETE'):
            for failure in (
                self.response(1, error=b'HTTP 503'),
                self.response(1, error=b'unexpected end of JSON input'),
                subprocess.TimeoutExpired('gh', 180),
            ):
                with (
                    self.subTest(method=method, failure=failure),
                    patch.object(common.subprocess, 'run', side_effect=[failure]) as run,
                    patch.object(common.time, 'sleep') as sleep,
                ):
                    with self.assertRaises(common.MaintenanceError):
                        common.api(
                            'repos/Lanrith/lanrith/releases', method=method, payload={'value': 1}
                        )
                    self.assertEqual(run.call_count, 1)
                    sleep.assert_not_called()

    def test_expected_missing_artifact_or_audit_remains_an_absence(self) -> None:
        """Expected missing artifact or audit remains an absence."""
        for path in ('actions/artifacts/123', 'releases/tags/audit-decision-123-1'):
            with patch.object(
                common.subprocess, 'run', return_value=self.response(1, error=b'HTTP 404')
            ) as run:
                self.assertIsNone(common.api('repos/Lanrith/lanrith/' + path, missing_ok=True))
                self.assertEqual(run.call_count, 1)

    def test_incomplete_cli_response_restarts_the_read_without_using_partial_output(self) -> None:
        """Incomplete cli response restarts the read without using partial output."""
        failure = self.response(1, b'[{"partial":true}', b'unexpected end of JSON input')
        success = self.response(out=b'[{"complete":true}]')
        with (
            patch.object(common.subprocess, 'run', side_effect=[failure, success]) as run,
            patch.object(common.time, 'sleep') as sleep,
        ):
            self.assertEqual(
                common.api('repos/Lanrith/lanrith/releases', paginate=True), [{'complete': True}]
            )
        self.assertEqual(run.call_args_list[0], run.call_args_list[1])
        sleep.assert_called_once_with(1)

    def test_successful_command_with_malformed_json_is_rejected_without_retry(self) -> None:
        """Successful command with malformed json is rejected without retry."""
        with (
            patch.object(
                common.subprocess, 'run', return_value=self.response(out=b'{"partial":')
            ) as run,
            patch.object(common.time, 'sleep') as sleep,
        ):
            with self.assertRaises(json.JSONDecodeError):
                common.api('repos/Lanrith/lanrith/releases')
            self.assertEqual(run.call_count, 1)
            sleep.assert_not_called()
