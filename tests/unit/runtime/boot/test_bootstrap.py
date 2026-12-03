"""Bootstrap preserves independent human approval and last-push protection."""

import importlib.util
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
spec = importlib.util.spec_from_file_location(
    'maintenance_setup', ROOT / 'scripts/maintenance/setup_maintenance.py'
)
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class BootstrapTests(unittest.TestCase):
    """Exercise review of repository bootstrap changes with distinct owner and app roles."""

    def setUp(self) -> None:
        """Set up a synthetic Git head and tree and record bootstrap requests."""
        self.head, self.tree, self.created = 'a' * 40, 'b' * 40, 'c' * 40
        self.tamper = False
        self.calls = []

    def app(self, endpoint: str, _key: bytes, identity: int, *, value: dict | None = None) -> dict:
        """Check the app identity and selected repository before returning a fixture token."""
        self.assertEqual(identity, 5355607)
        if endpoint == 'app':
            return {
                'id': 5355607,
                'permissions': {'contents': 'write', 'pull_requests': 'write', 'metadata': 'read'},
            }
        if endpoint.endswith('/installation'):
            return {'id': 99, 'account': {'login': 'Lanrith'}, 'repository_selection': 'selected'}
        self.assertIsNotNone(value)
        self.assertEqual(value['permissions'], {'contents': 'write'})
        self.assertEqual(value['repositories'], ['lanrith'])
        return {'token': 'synthetic-local-test-token'}

    def request(
        self, endpoint: str, _token: str, *, method: str | None = None, value: dict | None = None
    ) -> dict:
        """Record bootstrap requests and verify the non-forced reference update."""
        self.calls.append((endpoint, method))
        if '/ref/heads/' in endpoint:
            return {'object': {'sha': self.head}}
        if endpoint.endswith('/commits/' + self.head):
            return {'tree': {'sha': self.tree}}
        if endpoint.endswith('/commits'):
            self.assertIsNotNone(value)
            self.assertEqual(value['tree'], self.tree)
            self.assertEqual(value['parents'], [self.head])
            return {
                'sha': self.created,
                'tree': {'sha': 'f' * 40 if self.tamper else self.tree},
                'parents': [{'sha': self.head}],
            }
        self.assertEqual(method, 'PATCH')
        self.assertEqual(value, {'sha': self.created, 'force': False})
        return {'object': {'sha': self.created}}

    def bind(self) -> str:
        """Run repository binding against the simulated app and token endpoints."""
        with (
            patch.object(setup, 'app_request', side_effect=self.app),
            patch.object(setup, 'token_request', side_effect=self.request),
        ):
            return setup.bind_bootstrap_push(
                'Lanrith/lanrith', 'security/verified-update-automation', b'local-test-key'
            )

    def test_owner_can_review_an_app_push_without_changing_source_or_forcing_a_ref(self) -> None:
        """Owner can review an app push without changing source or forcing a ref."""
        self.assertEqual(self.bind(), self.created)
        self.assertTrue(
            self.calls[-1][0].endswith('/refs/heads/security/verified-update-automation')
        )

    def test_unexpected_source_changes_never_update_the_branch(self) -> None:
        """Unexpected source changes never update the branch."""
        self.tamper = True

        with self.assertRaises(ValueError):
            self.bind()
        self.assertFalse(any(method == 'PATCH' for _, method in self.calls))

    def test_missing_updater_key_cannot_fall_back_to_the_owner_pushing(self) -> None:
        """Missing updater key cannot fall back to the owner pushing."""
        with self.assertRaises(ValueError):
            setup.bind_bootstrap_push(
                'Lanrith/lanrith', 'security/verified-update-automation', None
            )


class ReviewerInstallationTests(unittest.TestCase):
    """Verify the reviewer's installed permissions before counting its approval."""

    def validate(self, registered: dict, installed: dict) -> None:
        """Validate the registered and installed app permissions using the fixture API."""

        def app(endpoint: str, _key: bytes, identity: int, **_kwargs: object) -> dict:
            self.assertEqual(identity, 5444158)
            if endpoint == 'app':
                return {'id': identity, 'permissions': registered}
            return {
                'id': 99,
                'account': {'login': 'Lanrith'},
                'repository_selection': 'selected',
                'permissions': installed,
            }

        with (
            patch(
                'sys.argv',
                [
                    'setup_maintenance.py',
                    '--reviewer-id',
                    '5444158',
                    '--reviewer-key',
                    '/local/test.pem',
                ],
            ),
            patch.object(setup, 'key_file', return_value=b'local-test-key'),
            patch.object(setup, 'app_request', side_effect=app),
            patch.object(setup, 'gh') as mutate,
            patch('sys.stdout', new_callable=io.StringIO),
        ):
            try:
                setup.main()
            finally:
                mutate.assert_not_called()

    def test_registered_write_permission_without_installation_consent_is_rejected(self) -> None:
        """Registered write permission without installation consent is rejected."""
        expected = json.loads((ROOT / '.github/apps/security-reviewer.json').read_bytes())[
            'default_permissions'
        ]

        self.assertEqual(expected['contents'], 'write')
        pending = dict(expected, contents='read')

        with self.assertRaisesRegex(ValueError, 'Accept the reviewer permission update'):
            self.validate(expected, pending)

    def test_the_old_read_only_app_cannot_be_reconfigured_as_a_counted_approver(self) -> None:
        """The old read-only app cannot be reconfigured as a counted approver."""
        expected = json.loads((ROOT / '.github/apps/security-reviewer.json').read_bytes())[
            'default_permissions'
        ]
        old = dict(expected, contents='read')

        with self.assertRaisesRegex(ValueError, 'Reviewer App permissions differ'):
            self.validate(old, old)

    def test_exact_accepted_permissions_pass_without_changing_any_repository(self) -> None:
        """Accept the exact required permissions without changing repository state."""
        expected = json.loads((ROOT / '.github/apps/security-reviewer.json').read_bytes())[
            'default_permissions'
        ]
        self.validate(expected, expected)
