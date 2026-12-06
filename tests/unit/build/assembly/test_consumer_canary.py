"""The disposable canary must not run as a production signing path."""

import hashlib
import importlib.util
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.build import build_inputs, credential_image
from lanrith.build.boot import boot_policy
from lanrith.contracts.release import release
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.recovery.recovery_console import HASH

ROOT = Path(__file__).resolve().parents[4]
spec = importlib.util.spec_from_file_location(
    'consumer_canary', ROOT / 'scripts/qualify/qualify_consumer.py'
)
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)
spec = importlib.util.spec_from_file_location(
    'canary_archive', ROOT / 'scripts/qualify/archive_consumer_qualification.py'
)
archive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)


class CanaryBoundaryTests(unittest.TestCase):
    """Keep disposable canary credentials within their designated build profile."""

    def test_canary_key_is_an_active_and_declared_image_credential(self) -> None:
        """Exercise hosted credential admission and detect a disclosure across read boundaries."""
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        keys = root / 'keys'
        keys.mkdir(mode=0o700)
        shutil.copyfile(ROOT / 'examples/minimal.yaml', root / 'config.yaml')

        supplied = canary.canary_credential(root, keys)
        profile = canary.config.load(root / 'config.yaml')

        self.assertEqual(credential_image.validate(profile, {}, supplied), supplied)
        marker = supplied[profile['administration']['host_key_credential']].splitlines()[2]
        with self.assertRaisesRegex(ReleaseError, 'public handoff'):
            canary.check_markers((b'prefix' + marker[:20], marker[20:] + b'suffix'), (marker,))

    def test_disposable_pcr_authority_passes_real_owner_admission(self) -> None:
        """Disposable PCR authority passes real owner admission."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'trust').mkdir()
            keys = root / 'keys'
            keys.mkdir(mode=0o700)
            authorities = canary.disposable_authorities(root, keys, tpm_required=True)

            self.assertEqual(set(authorities), {'boot', 'evidence', 'pcr'})

            public = boot_policy.public_key(keys / 'pcr.key', root / 'trust/pcr.crt')

            self.assertNotEqual(public, release.public_key(root / 'trust/boot.crt'))
            self.assertNotEqual(public, release.public_key(root / 'trust/evidence.crt'))
            with self.assertRaisesRegex(ReleaseError, 'RSA-2048'):
                boot_policy.public_key(keys / 'boot.key', root / 'trust/boot.crt')
            self.assertEqual(boot_policy.certificate_key(root / 'trust/pcr.crt'), public)
            with self.assertRaisesRegex(ReleaseError, 'RSA-2048'):
                boot_policy.certificate_key(root / 'trust/boot.crt')

            record = build_inputs.record(
                {'pcr_key': keys / 'pcr.key', 'pcr_certificate': root / 'trust/pcr.crt'},
                certificate=root / 'trust/boot.crt',
                image_id='lanrith',
                sequence=1,
                tpm_required=True,
            )

            self.assertEqual(record['pcr_public_key_sha256'], hashlib.sha256(public).hexdigest())

    def test_optional_tpm_does_not_generate_an_unexpected_pcr_authority(self) -> None:
        """Optional TPM does not generate an unexpected PCR authority."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'trust').mkdir()
            (root / 'keys').mkdir(mode=0o700)
            authorities = canary.disposable_authorities(root, root / 'keys', tpm_required=False)

            self.assertEqual(set(authorities), {'boot', 'evidence'})
            self.assertFalse((root / 'trust/pcr.crt').exists())

    def test_disk_budget_uses_expanded_authenticated_inputs_and_configured_image_bounds(
        self,
    ) -> None:
        """Disk budget uses expanded authenticated inputs and configured image bounds."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('lanrith-base.tar.gz', 'lanrith-initrd-base.tar.gz'):
                with tarfile.open(root / name, 'w:gz') as archive:
                    member = tarfile.TarInfo('usr/lib/sample')
                    member.size = 4096
                    archive.addfile(member, io.BytesIO(b'a' * 4096))
            value = {
                'hardware': {'storage': {'root_mib': 4096, 'esp_mib': 1024, 'state_mib': 65536}}
            }
            with (
                patch.object(canary.config, 'load', return_value=value),
                patch.object(
                    canary.shutil, 'disk_usage', return_value=SimpleNamespace(free=38 * 1024**3)
                ),
            ):
                result = canary.require_assembly_space(root, root, root)

            self.assertEqual(result['expanded_input_bytes'], 8192)
            self.assertLess(result['required_bytes'], result['available_bytes'])
            with (
                patch.object(canary.config, 'load', return_value=value),
                patch.object(
                    canary.shutil,
                    'disk_usage',
                    return_value=SimpleNamespace(free=result['required_bytes'] - 1),
                ),
                self.assertRaisesRegex(ReleaseError, 'Insufficient disk'),
            ):
                canary.require_assembly_space(root, root, root)
            value['hardware']['storage']['root_mib'] = 32768

            with (
                patch.object(canary.config, 'load', return_value=value),
                patch.object(
                    canary.shutil, 'disk_usage', return_value=SimpleNamespace(free=38 * 1024**3)
                ),
                self.assertRaisesRegex(ReleaseError, 'Insufficient disk'),
            ):
                canary.require_assembly_space(root, root, root)

    def report(self) -> tuple:
        """Build the canary report and hosted workflow context used for archive admission."""
        context = {
            'GITHUB_REPOSITORY': archive.REPOSITORY,
            'GITHUB_REF': 'refs/heads/main',
            'GITHUB_SHA': 'a' * 40,
            'LANRITH_WORKFLOW_COMMIT': 'b' * 40,
            'GITHUB_RUN_ID': '123',
        }
        report = {
            'schema': 1,
            'kind': 'isolated-consumer-qualification',
            'result': 'pass',
            'repository': archive.REPOSITORY,
            'source_commit': 'a' * 40,
            'workflow_commit': 'b' * 40,
            'platform_version': 'v0.1.32',
            'platform_lock_sha256': 'c' * 64,
            'configuration_sha256': 'd' * 64,
            'deployment_record_sha256': 'e' * 64,
            'deployable': False,
            'signing_authority': 'disposable-per-run',
            'run_url': 'https://github.com/' + archive.REPOSITORY + '/actions/runs/123',
        }
        return context, report

    def test_archive_rejects_another_run_source_or_production_claim(self) -> None:
        """Archive rejects another run source or production claim."""
        context, report = self.report()

        self.assertEqual(archive.validate_report(json.dumps(report).encode(), context), report)
        for change in (
            {'source_commit': 'f' * 40},
            {'workflow_commit': 'f' * 40},
            {'run_url': report['run_url'] + '4'},
            {'deployable': True},
            {'private_key': 'unwanted'},
            {'configuration_sha256': '../configuration'},
        ):
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                archive.validate_report(json.dumps({**report, **change}).encode(), context)
        for change in (
            {'GITHUB_REPOSITORY': 'Lanrith/lanrith'},
            {'GITHUB_REF': 'refs/pull/1/merge'},
        ):
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                archive.validate_report(json.dumps(report).encode(), {**context, **change})

    def test_canary_archive_requires_immutable_exact_report_bytes(self) -> None:
        """Canary archive requires immutable exact report bytes."""
        context, report = self.report()
        raw = json.dumps(report).encode()
        published = {
            'immutable': True,
            'draft': False,
            'prerelease': True,
            'tag_name': 'audit-test',
            'target_commitish': context['GITHUB_SHA'],
            'assets': [
                {'name': archive.NAME, 'digest': 'sha256:' + hashlib.sha256(raw).hexdigest()}
            ],
        }
        archive.verify_archive(published, raw, 'audit-test', context['GITHUB_SHA'])
        for change in (
            {'immutable': False},
            {'draft': True},
            {'target_commitish': 'f' * 40},
            {'assets': []},
            {'assets': [{'name': archive.NAME, 'digest': 'sha256:' + 'f' * 64}]},
        ):
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                archive.verify_archive(
                    {**published, **change}, raw, 'audit-test', context['GITHUB_SHA']
                )

    def test_serial_fixture_uses_the_same_credential_contract_as_owner_assembly(self) -> None:
        """Serial fixture uses the same credential contract as owner assembly."""
        first, second = canary.disposable_serial_hash(), canary.disposable_serial_hash()

        self.assertIsNotNone(HASH.fullmatch(first))
        self.assertNotEqual(first, second)

    def test_only_the_isolated_repository_can_use_disposable_qualification(self) -> None:
        """Only the isolated repository can use disposable qualification."""
        with (
            patch.dict(os.environ, {'GITHUB_REPOSITORY': 'Lanrith/config-template'}, clear=True),
            self.assertRaisesRegex(ReleaseError, 'isolated canary'),
        ):
            canary.qualification(Path('/unused'), Path('/unused'))

    def test_deployment_secrets_are_rejected_before_any_build_or_key_generation(self) -> None:
        """Deployment secrets are rejected before any build or key generation."""
        for name in (
            'LANRITH_BOOT_KEY',
            'LANRITH_EVIDENCE_KEY',
            'LANRITH_SERIAL_PASSPHRASE_HASH',
            'LANRITH_PCR_KEY',
            'LANRITH_PCR_CERTIFICATE',
        ):
            with (
                self.subTest(name=name),
                patch.dict(
                    os.environ,
                    {'GITHUB_REPOSITORY': 'Lanrith/config-template-qualification', name: 'fixture'},
                    clear=True,
                ),
                self.assertRaisesRegex(ReleaseError, 'must not receive deployment credentials'),
            ):
                canary.qualification(Path('/unused'), Path('/unused'))
