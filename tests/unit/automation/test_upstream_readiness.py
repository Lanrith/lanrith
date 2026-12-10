"""Unpublished official images wait without substituting mutable or unverified inputs."""

import io
import tempfile
import unittest
import urllib.error
from http import HTTPStatus
from pathlib import Path
from unittest.mock import patch

from automation.common import canonical, document
from automation.dependencies import inputs
from automation.review import proposal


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

    def test_missing_node_image_preserves_independent_alloy_patch(self) -> None:
        """An unavailable image cannot erase another verified fix or publish a partial pin."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            alloy = root / 'builders/alloy'
            alloy.mkdir(parents=True)
            pin = {
                'node_version': '24.22.3',
                'node_image': 'old-pinned-image',
                'security_modules': {},
                'package_version': '1.16.0+lanrith1',
            }
            (alloy / 'source.json').write_bytes(canonical(pin))
            (alloy / 'ui-dependencies.patch').write_bytes(b'old')
            reasons, blocked = [], []
            with (
                patch.object(
                    inputs,
                    'node_security_update',
                    return_value=('24.24.0', [{'id': 'node-security'}]),
                ),
                patch.object(
                    inputs,
                    'image',
                    side_effect=inputs.UpstreamImagePendingError('node', '24.24.0-bookworm'),
                ),
                patch.object(proposal.embedded_go, 'update', return_value=({}, [])),
                patch.object(proposal, 'npm_updates', return_value=(b'fixed', [{'id': 'npm-fix'}])),
            ):
                proposal.update_alloy_dependencies(
                    root, {'node_branches': ['24']}, reasons, blocked=blocked
                )
            written = document((alloy / 'source.json').read_bytes())
            self.assertEqual(written['node_version'], pin['node_version'])
            self.assertEqual(written['node_image'], pin['node_image'])
            self.assertEqual((alloy / 'ui-dependencies.patch').read_bytes(), b'fixed')
            self.assertEqual(reasons, [{'id': 'npm-fix'}])
            self.assertEqual(blocked[0]['state'], 'waiting-for-upstream')
            self.assertEqual(blocked[0]['reasons'], [{'id': 'node-security'}])
