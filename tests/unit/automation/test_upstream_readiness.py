"""Unpublished official images wait without substituting mutable or unverified inputs."""

import io
import unittest
import urllib.error
from http import HTTPStatus
from unittest.mock import patch

from automation.common import canonical
from automation.dependencies import inputs


class UpstreamReadinessTests(unittest.TestCase):
    """Keep registry waiting distinct from authorization, parsing and security failures."""

    def test_eventually_published_manifest_resolves_exact_digest(self) -> None:
        """Retry missing publication within a finite budget and retain digest pinning."""
        raw = canonical(
            {
                'manifests': [
                    {
                        'platform': {'os': 'linux', 'architecture': 'amd64'},
                        'digest': 'sha256:' + 'a' * 64,
                    }
                ]
            }
        )
        missing = urllib.error.HTTPError('https://registry-1.docker.io/', 404, 'missing', {}, None)
        with (
            patch.object(inputs, 'fetch_json', return_value={'token': 'secret'}),
            patch.object(
                inputs.HTTPSRequest, 'open', side_effect=[missing, io.BytesIO(raw)]
            ) as request,
            patch.object(inputs.time, 'sleep') as pause,
        ):
            self.assertEqual(
                inputs.image('node', '24.24.0-bookworm'),
                'docker.io/library/node@sha256:' + 'a' * 64,
            )
        self.assertEqual(request.call_count, 2)
        pause.assert_called_once_with(1)

    def test_waiting_is_bounded_and_does_not_hide_authentication_failures(self) -> None:
        """Only three explicit 404 responses qualify as waiting for publication."""
        for status in (404, 401, 403, 500):
            with self.subTest(status=status):
                error = urllib.error.HTTPError(
                    'https://registry-1.docker.io/', status, 'secret', {}, None
                )
                with (
                    patch.object(inputs, 'fetch_json', return_value={'token': 'secret'}),
                    patch.object(inputs.HTTPSRequest, 'open', side_effect=error) as request,
                    patch.object(inputs.time, 'sleep'),
                    self.assertRaises(
                        inputs.UpstreamImagePendingError
                        if status == HTTPStatus.NOT_FOUND
                        else urllib.error.HTTPError
                    ),
                ):
                    inputs.image('node', '24.24.0-bookworm')
                self.assertEqual(request.call_count, 3 if status == HTTPStatus.NOT_FOUND else 1)
