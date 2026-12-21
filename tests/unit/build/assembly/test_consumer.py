"""Private signing profiles preserve admission and identify their trust model."""

import datetime as dt
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from lanrith.build import credential_image, local
from lanrith.compiler import render
from lanrith.contracts.release import release


class ConsumerSigningTests(unittest.TestCase):
    """Exercise signing profiles, build failures and the cleanup of private inputs."""

    def test_signing_runner_reconstructs_the_request_from_the_preflight_digest(self) -> None:
        """Admit identical inputs without uploading a request or trusting a changed digest."""
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        request = root / 'request.json'
        value = {'schema': 1, 'signing_profile': 'protected'}
        data = release.canonical(value)
        arguments = [
            'consumer',
            'qualify-signing',
            '--owner',
            str(root),
            '--bundle',
            str(root),
            '--request',
            str(request),
            '--request-sha256',
        ]
        with (
            patch.dict(os.environ, {'GITHUB_REPOSITORY': 'example/router'}),
            patch.object(self.consumer, 'preflight', return_value=value),
            patch.object(self.consumer, 'protections', return_value={'private': False}),
            patch.object(
                self.consumer.trust,
                'lock',
                return_value={'builder': 'fixture', 'builder_digest': 'a' * 64},
            ),
            patch.object(self.consumer, 'run') as invoke,
        ):
            with (
                patch.object(self.consumer.sys, 'argv', [*arguments, 'b' * 64]),
                self.assertRaisesRegex(release.ReleaseError, 'preflight digest'),
            ):
                self.consumer.main()
            invoke.assert_not_called()
            self.assertFalse(request.exists())

            with patch.object(
                self.consumer.sys, 'argv', [*arguments, hashlib.sha256(data).hexdigest()]
            ):
                self.consumer.main()
        self.assertEqual(request.read_bytes(), data)
        self.assertFalse(
            json.loads((root / 'signing-admission.json').read_bytes())['private_repository']
        )

    def _service_names(self, value: dict) -> list[str]:
        inventory = credential_image.inventory(value, {})
        return self.consumer.service_environment(
            credential_image.selected_sources(value, inventory)
        )

    def test_pppoe_signing_selects_only_its_two_declared_secrets(self) -> None:
        """Keep values out of the request and consume them in stable signing slot order."""
        value = render.load(Path(__file__).resolve().parents[4] / 'examples/pppoe.yaml')
        value['credentials']['unused'] = '${LANRITH_SERVICE_UNUSED}'
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        inputs = {'OWNER_SERVICE_0': 'test #password', 'OWNER_SERVICE_1': 'synthetic-login'}

        names = self._service_names(value)
        self.assertEqual(
            names, ['LANRITH_SERVICE_PPPOE_PASSWORD', 'LANRITH_SERVICE_PPPOE_USERNAME']
        )
        with patch.dict(os.environ, inputs, clear=True):
            digest = self.consumer.stage_credentials(value, root, root, names)
            self.assertFalse(os.environ)

        expected = {'pppoe_username': b'synthetic-login', 'pppoe_password': b'test #password'}
        staged = root / 'credentials.json'
        self.assertEqual(credential_image.load(staged, value, {}), expected)
        self.assertEqual(digest, credential_image.digest(expected))
        self.assertEqual(staged.stat().st_mode & 0o777, 0o600)

    def test_hosted_pppoe_rejects_ambiguous_or_incomplete_secrets(self) -> None:
        """Reject missing, mixed and reordered inputs before writing a private bundle."""
        value = render.load(Path(__file__).resolve().parents[4] / 'examples/pppoe.yaml')
        names = self._service_names(value)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        inputs = {'OWNER_SERVICE_0': 'synthetic-password'}

        for selected, environment in (
            (names, inputs),
            (list(reversed(names)), inputs),
            (names, {**inputs, 'LANRITH_SERVICE_CREDENTIALS': 'legacy'}),
            (names, {**inputs, 'OWNER_SERVICE_1': 'invalid\nlogin'}),
        ):
            with (
                self.subTest(names=selected, keys=list(environment)),
                patch.dict(os.environ, environment, clear=True),
                self.assertRaises(release.ReleaseError) as failure,
            ):
                self.consumer.stage_credentials(value, root, root, selected)
            self.assertNotIn('synthetic-password', str(failure.exception))
            self.assertFalse(any(root.iterdir()))

        value['credentials']['pppoe_username'] = {'file': '/run/private/user'}
        with self.assertRaisesRegex(release.ReleaseError, 'one source mode'):
            self._service_names(value)

    def test_failed_container_restores_cleanup_ownership_and_keeps_original_error(self) -> None:
        """Failed container restores cleanup ownership and keeps original error."""
        consumer = local.consumer()
        failure = subprocess.CalledProcessError(17, ['docker', 'run'])
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with (
            patch.object(consumer, 'run', side_effect=[failure, None]) as invoke,
            self.assertRaises(subprocess.CalledProcessError) as raised,
        ):
            consumer.run_assembly(['docker', 'run'], root)

        self.assertIs(raised.exception, failure)
        self.assertEqual(
            invoke.call_args_list[-1].args,
            (
                'sudo',
                'chown',
                '--recursive',
                '--no-dereference',
                str(os.getuid()) + ':' + str(os.getgid()),
                '--',
                str(root),
            ),
        )

    def test_successful_container_also_restores_cleanup_ownership(self) -> None:
        """Successful container also restores cleanup ownership."""
        consumer = local.consumer()
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))

        with patch.object(consumer, 'run') as invoke:
            consumer.run_assembly(['docker', 'run'], root)

        self.assertEqual(len(invoke.call_args_list), 2)
        self.assertEqual(invoke.call_args_list[0].args, ('docker', 'run'))
        self.assertEqual(
            invoke.call_args_list[1].args[:4], ('sudo', 'chown', '--recursive', '--no-dereference')
        )

    def setUp(self) -> None:
        """Load the consumer definition and isolate the workflow environment used for signing."""
        self.consumer = local.consumer()
        self.context = patch.dict(
            os.environ,
            {
                'GITHUB_REF': 'refs/heads/main',
                'GITHUB_EVENT_NAME': 'push',
                'LANRITH_SIGNING_PROFILE': 'protected',
            },
        )
        self.context.start()
        self.addCleanup(self.context.stop)

    def metadata(
        self, *, private: bool = True, branch: str = 'main', rules: list[dict] | None = None
    ) -> Callable[..., CompletedProcess]:
        """Simulate repository metadata and the protection rules for the default branch."""
        values = {
            '': {'private': private, 'default_branch': branch},
            '/rules/branches/main?per_page=100': rules
            if rules is not None
            else [
                {
                    'type': 'pull_request',
                    'parameters': {
                        'required_approving_review_count': 1,
                        'dismiss_stale_reviews_on_push': True,
                    },
                },
                {
                    'type': 'required_status_checks',
                    'parameters': {'required_status_checks': [{'context': 'Configuration checks'}]},
                },
            ],
        }
        for name in ('lanrith-signing', 'lanrith-evidence'):
            values['/environments/' + name] = {
                'deployment_branch_policy': {
                    'protected_branches': True,
                    'custom_branch_policies': False,
                }
            }

        def run(*args: str | Path, **_kwargs: object) -> CompletedProcess:
            suffix = args[2].removeprefix('repos/example/router')
            return subprocess.CompletedProcess(args, 0, json.dumps(values[suffix]), '')

        return run

    def test_solo_requires_a_main_only_environment_and_configuration_check(self) -> None:
        """A sole maintainer may merge a checked PR without opening secrets to other branches."""
        metadata = self.metadata()

        def answer(*args: str, **options: object) -> CompletedProcess:
            path = args[2]
            if path.endswith('/deployment-branch-policies'):
                value = {'total_count': 1, 'branch_policies': [{'type': 'branch', 'name': 'main'}]}
            elif '/environments/' in path:
                value = {'deployment_branch_policy': {'custom_branch_policies': True}}
            else:
                response = metadata(*args, **options)
                value = json.loads(response.stdout)
                if '/rules/branches/' in path:
                    value[0]['parameters']['required_approving_review_count'] = 0
            return subprocess.CompletedProcess(args, 0, json.dumps(value), '')

        with (
            patch.dict(os.environ, LANRITH_SIGNING_PROFILE='solo'),
            patch.object(self.consumer, 'run', side_effect=answer),
        ):
            self.assertEqual(
                self.consumer.protections('example/router')['credential_scope'], 'environment'
            )

    def test_protected_is_the_default_and_requires_actual_controls(self) -> None:
        """Protected is the default and requires actual controls."""
        with patch.dict(os.environ):
            os.environ.pop('LANRITH_SIGNING_PROFILE', None)

            self.assertEqual(self.consumer.signing_profile(), 'protected')
        with patch.object(self.consumer, 'run', side_effect=self.metadata()) as run:
            value = self.consumer.protections('example/router')

        self.assertEqual(value['signing_profile'], 'protected')
        self.assertTrue(value['protected_signing'])
        self.assertEqual(run.call_count, 4)
        with (
            patch.object(self.consumer, 'run', side_effect=self.metadata(rules=[])),
            self.assertRaises(release.ReleaseError),
        ):
            self.consumer.protections('example/router')

    def test_repository_mode_does_not_claim_or_require_paid_controls(self) -> None:
        """Repository mode does not claim or require paid controls."""
        with (
            patch.dict(os.environ, {'LANRITH_SIGNING_PROFILE': 'repository'}),
            patch.object(self.consumer, 'run', side_effect=self.metadata()) as run,
        ):
            value = self.consumer.protections('example/router')

        self.assertFalse(value['protected_signing'])
        self.assertEqual(value['credential_scope'], 'repository')
        self.assertEqual(value['writer_trust'], 'all-repository-writers')
        self.assertEqual(run.call_count, 1)

    def test_unknown_profile_or_non_release_context_fails_before_api_access(self) -> None:
        """Unknown profile or non release context fails before API access."""
        for context in (
            {'LANRITH_SIGNING_PROFILE': 'unreviewed'},
            {'GITHUB_REF': 'refs/heads/change'},
            {'GITHUB_EVENT_NAME': 'pull_request'},
            {'GITHUB_EVENT_NAME': 'pull_request_target'},
        ):
            with (
                self.subTest(context=context),
                patch.dict(os.environ, context),
                patch.object(self.consumer, 'run') as run,
            ):
                with self.assertRaises(release.ReleaseError):
                    self.consumer.protections('example/router')
                run.assert_not_called()

    def test_profiles_record_visibility_and_reject_other_release_branches(self) -> None:
        """Bind public repository visibility before any signing decision."""
        for profile in ('protected', 'repository'):
            with (
                self.subTest(profile=profile),
                patch.dict(os.environ, {'LANRITH_SIGNING_PROFILE': profile}),
            ):
                with patch.object(self.consumer, 'run', side_effect=self.metadata(private=False)):
                    self.assertFalse(self.consumer.protections('example/router')['private'])
                with (
                    patch.object(self.consumer, 'run', side_effect=self.metadata(branch='other')),
                    self.assertRaises(release.ReleaseError),
                ):
                    self.consumer.protections('example/router')

    def test_public_handoff_requires_password_before_signing(self) -> None:
        """A public handoff with no secret must stop before touching signing material."""
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(release.ReleaseError, 'public owner release'):
                self.consumer.stage_release_password(Path(temporary), {'private_repository': False})
            self.assertFalse(any(Path(temporary).iterdir()))

    def test_changed_profile_rejects_assembly_before_key_materialization(self) -> None:
        """Changed profile rejects assembly before key materialization."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / 'bundle'
            bundle.mkdir()
            request = root / 'request.json'
            value = {'signing_profile': 'repository'}
            request.write_text(json.dumps(value))
            (bundle / 'signing-admission.json').write_text(
                json.dumps(
                    {
                        'request': value,
                        'admitted_at': dt.datetime.now(dt.UTC).isoformat(),
                        'assessment_sha256': None,
                    }
                )
            )
            with patch.object(self.consumer.tempfile, 'TemporaryDirectory') as private:
                with self.assertRaisesRegex(release.ReleaseError, 'Signing profile changed'):
                    self.consumer.assemble(root, bundle, request, root / 'output')
                private.assert_not_called()

            self.assertFalse((root / 'output').exists())

    def test_boot_and_evidence_certificates_cannot_share_an_authority(self) -> None:
        """Boot and evidence certificates cannot share an authority."""
        with (
            patch.object(self.consumer.trust, 'lock'),
            patch.object(self.consumer, 'fetch'),
            patch.object(self.consumer.config, 'load'),
            patch.object(self.consumer.release, 'public_key', return_value=b'same-public-key'),
            self.assertRaisesRegex(release.ReleaseError, 'authorities must be separate'),
        ):
            self.consumer.preflight(Path('/synthetic-owner'), Path('/synthetic-platform'))
