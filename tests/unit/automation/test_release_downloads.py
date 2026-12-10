"""Release evidence retries recover transport failures without weakening verification."""

import subprocess
import unittest
from unittest.mock import patch

from automation import common


class ReleaseDownloadTests(unittest.TestCase):
    """Bound retries to read-only downloads and preserve permanent errors."""

    def test_partial_download_retries_same_assets_with_clobber_and_original_timeout(self) -> None:
        """An already downloaded first asset must not prevent the next bounded attempt."""
        command = ('gh', 'release', 'download', 'audit-1', '--pattern', 'evidence.json')
        failed = subprocess.CalledProcessError(1, command, stderr=b'HTTP 503')
        success = subprocess.CompletedProcess(command, 0, b'', b'')
        with (
            patch.object(common.subprocess, 'run', side_effect=[failed, success]) as run,
            patch.object(common.time, 'sleep') as sleep,
        ):
            self.assertIs(common.run(*command, capture_output=True, timeout=17), success)

        self.assertEqual(run.call_args_list[0].args[0], command)
        self.assertEqual(run.call_args_list[1].args[0], (*command, '--clobber'))
        self.assertEqual([call.kwargs['timeout'] for call in run.call_args_list], [17, 17])
        sleep.assert_called_once_with(1)

    def test_permanent_download_failures_do_not_retry_or_expose_response_secrets(self) -> None:
        """Missing or unauthorized evidence remains an error with bounded public diagnostics."""
        for status in (401, 403, 404):
            failure = subprocess.CalledProcessError(
                1, ['gh'], stderr=f'HTTP {status}; secret-response-data'.encode()
            )
            with (
                self.subTest(status=status),
                patch.object(common.subprocess, 'run', side_effect=failure) as run,
                patch.object(common.time, 'sleep') as sleep,
                self.assertRaises(subprocess.CalledProcessError) as caught,
            ):
                common.run('gh', 'release', 'download', 'audit-1', capture_output=True)

            run.assert_called_once()
            sleep.assert_not_called()
            self.assertIn(f'HTTP {status}', caught.exception.__notes__[0])
            self.assertNotIn('secret-response-data', caught.exception.__notes__[0])

    def test_download_timeouts_exhaust_a_finite_budget(self) -> None:
        """A sustained outage produces three attempts and preserves the original failure."""
        failure = subprocess.TimeoutExpired(['gh'], 10)
        with (
            patch.object(common.subprocess, 'run', side_effect=failure) as run,
            patch.object(common.time, 'sleep') as sleep,
            self.assertRaises(subprocess.TimeoutExpired),
        ):
            common.run('gh', 'release', 'download', 'audit-1', timeout=10)

        self.assertEqual(run.call_count, 3)
        self.assertEqual(sleep.call_count, 2)

    def test_evidence_default_does_not_shorten_explicit_large_asset_deadlines(self) -> None:
        """Small evidence uses a short default while existing large-download limits survive."""
        with patch.object(common.subprocess, 'run') as run:
            common.run('gh', 'release', 'download', 'audit-1')
            common.run('gh', 'release', 'download', 'v0.1.47', timeout=300)

        self.assertEqual([call.kwargs['timeout'] for call in run.call_args_list], [60, 300])

    def test_mutations_and_signature_verification_are_never_blindly_retried(self) -> None:
        """Lost writes and rejected attestations need their existing state-aware handling."""
        for command in (('gh', 'release', 'upload'), ('gh', 'attestation', 'verify')):
            failure = subprocess.CalledProcessError(1, command, stderr=b'HTTP 503')
            with (
                self.subTest(command=command),
                patch.object(common.subprocess, 'run', side_effect=failure) as run,
                patch.object(common.time, 'sleep') as sleep,
                self.assertRaises(subprocess.CalledProcessError),
            ):
                common.run(*command, capture_output=True)

            run.assert_called_once()
            sleep.assert_not_called()

    def test_transport_categories_are_bounded_and_do_not_repeat_signed_urls(self) -> None:
        """Recovered network errors retain useful categories without response credentials."""
        for diagnostic, category in (
            (b'Get "https://objects.invalid/?token=secret": EOF', 'truncated response'),
            (b'http2: client connection lost secret', 'connection interrupted'),
            (b'HTTP 404 unexpected EOF secret', 'HTTP 404'),
            (b'x509: certificate verify failed secret', 'TLS verification failure'),
            (b'unknown secret', 'unclassified download error'),
        ):
            with self.subTest(category=category):
                self.assertEqual(common.api_error_category(diagnostic), category)
                error = subprocess.CalledProcessError(1, ['gh'], stderr=diagnostic)
                with (
                    patch.object(common.subprocess, 'run', side_effect=error) as run,
                    patch.object(common.time, 'sleep'),
                    self.assertRaises(subprocess.CalledProcessError) as caught,
                ):
                    common.run('gh', 'release', 'download', 'audit-1', capture_output=True)
                note = caught.exception.__notes__[-1]
                self.assertIn(category, note)
                self.assertIn('sha256=', note)
                self.assertNotIn('secret', note)
                self.assertEqual(run.call_count, 3 if common.transient_api_error(diagnostic) else 1)
