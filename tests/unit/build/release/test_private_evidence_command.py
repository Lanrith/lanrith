"""Exercise the isolated evidence command with real signed handoff archives."""

import base64
import datetime as dt
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from typing import NamedTuple
from unittest.mock import patch

import yaml

from lanrith.build import assembly as build
from lanrith.build import build_inputs, local, owner_inputs
from lanrith.build.media import distribution
from lanrith.build.release import evidence
from lanrith.build.release.signing import SIGNING_TMPFS, sign
from lanrith.compiler import render as config
from lanrith.contracts.release import release
from tests.support.credentials.certificates import self_signed_rsa
from tests.unit.build.test_owner_inputs import declaration, write_inputs

PROJECT = Path(__file__).resolve().parents[4]


class _HandoffFixture(NamedTuple):
    """Payload identities and owner inputs for the synthetic signing handoff."""

    factory_configuration: str | None = None
    update_configuration: str | None = None
    factory_root: bytes = b'synthetic-root'
    profile: str = 'repository'
    serial: bool = False
    integration: bool = False
    sidecars: bool = False


_HANDOFF_FIXTURE_DEFAULTS = _HandoffFixture()


class PrivateEvidenceCommandTests(unittest.TestCase):
    """Exercise private signing against verified factory and update artifacts."""

    @classmethod
    def setUpClass(cls) -> None:
        """Create independent boot and evidence signing authorities for the command fixtures."""
        cls.authorities = tempfile.TemporaryDirectory(prefix='lanrith-evidence-command-keys.')
        cls.addClassCleanup(cls.authorities.cleanup)
        cls.keys = Path(cls.authorities.name)
        for name in ('boot', 'evidence'):
            self_signed_rsa(
                cls.keys / (name + '.key'),
                cls.keys / (name + '.crt'),
                common_name='Lanrith Disposable Evidence Command ' + name,
            )
            (cls.keys / (name + '.key')).chmod(0o600)

    def setUp(self) -> None:
        """Build a temporary owner checkout, release selection and artifact directory."""
        self.temporary = tempfile.TemporaryDirectory(prefix='lanrith-evidence-command.')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.owner = self.root / 'owner'
        (self.owner / 'trust').mkdir(parents=True)
        for name in ('boot', 'evidence'):
            shutil.copyfile(self.keys / (name + '.crt'), self.owner / 'trust' / (name + '.crt'))
        value = yaml.safe_load((PROJECT / 'examples/minimal.yaml').read_text())
        value['hostname'] = 'evidence-command-test'
        value['hardware']['machine_id'] = '5' * 32
        value['release'] = {'sequence_floor': 100}
        (self.owner / 'config.yaml').write_text(yaml.safe_dump(value))
        self.value = config.load(self.owner / 'config.yaml')
        self.configuration = hashlib.sha256(release.canonical(self.value)).hexdigest()
        self.selection = {
            'schema': 1,
            'repository': 'Lanrith/lanrith',
            'version': 'v1.2.3',
            'source_commit': 'b' * 40,
            'signer_commit': 'b' * 40,
            'security_workflow_commit': 'b' * 40,
            'manifest_sha256': 'c' * 64,
            'builder': 'ghcr.io/lanrith/lanrith-builder',
            'builder_digest': 'd' * 64,
            'files': {'inventory.json': 'e' * 64},
        }
        (self.owner / 'platform.lock').write_bytes(release.canonical(self.selection))
        self.artifacts = self.root / 'artifacts'
        self.context = {
            'repository': 'example/router-config',
            'source_commit': 'a' * 40,
            'workflow_commit': 'b' * 40,
        }

    def _write_handoff_manifests(self, fixture: _HandoffFixture) -> dict:
        manifests = {}
        for purpose in ('update', 'factory'):
            directory = self.root / purpose
            directory.mkdir()
            files = {role: 'synthetic.' + role for role in release.ROLES[purpose]}
            for role, name in files.items():
                data = ('synthetic-' + role).encode()
                if purpose == 'factory' and role == 'root':
                    data = fixture.factory_root
                (directory / name).write_bytes(data)
            manifest = release.unsigned_manifest(
                directory,
                identity=release.ManifestIdentity(
                    purpose=purpose,
                    version='1.2.3',
                    sequence=107,
                    configuration_sha256=(
                        fixture.factory_configuration
                        if purpose == 'factory'
                        else fixture.update_configuration
                    )
                    or self.effective_configuration,
                ),
                files=files,
            )
            (directory / 'release.json').write_bytes(release.canonical(manifest))
            sign(directory, self.keys / 'boot.key')
            manifests[purpose] = manifest
        distribution.publish(
            self.root / 'factory',
            self.root / 'update',
            self.artifacts,
            self.keys / 'boot.key',
            distribution.DistributionOptions(),
        )
        return manifests

    def _stage_example_extension(self, value: dict, integrations: dict) -> None:
        value['extensions'] = ['example']
        directory = self.owner / 'extensions/example'
        name = 'usr/share/lanrith/integrations/example/settings.json'
        path = directory / 'root' / name
        path.parent.mkdir(parents=True)
        path.write_text('{"setting":"synthetic"}\n')
        path.chmod(0o644)
        manifest = {
            'schema': 1,
            'id': 'example',
            'features': [],
            'health_units': [],
            'files': {
                name: {
                    'sha256': release.file_record(path)['sha256'],
                    'size': path.stat().st_size,
                    'mode': 0o644,
                }
            },
        }
        (directory / 'extension.json').write_bytes(release.canonical(manifest))
        pin = release.file_record(directory / 'extension.json')['sha256']
        integrations['example'] = (directory, pin)
        (self.owner / 'extensions.lock').write_bytes(release.canonical({'example': pin}))

    def handoff(self, *, fixture: _HandoffFixture = _HANDOFF_FIXTURE_DEFAULTS) -> None:
        """Write the factory and update artifacts and bind them into a deployment handoff."""
        value = yaml.safe_load((self.owner / 'config.yaml').read_text())
        if fixture.sidecars:
            value, options = declaration()
            value['hardware']['machine_id'] = '5' * 32
            value['release'] = {'sequence_floor': 100}
            write_inputs(self.owner, options)
        serial_hash, integrations = None, {}
        if fixture.serial:
            value['administration']['serial'] = {'enabled': True, 'tty': 'ttyS0'}
            serial_hash = self.root / 'serial.hash'
            serial_hash.write_text('scrypt:32768:8:1:' + '1' * 32 + ':' + '2' * 64 + '\n')
            serial_hash.chmod(0o600)
        if fixture.integration:
            self._stage_example_extension(value, integrations)
        (self.owner / 'config.yaml').write_text(yaml.safe_dump(value))
        self.value = config.load(self.owner / 'config.yaml')
        self.configuration = hashlib.sha256(release.canonical(self.value)).hexdigest()
        owner_options, self.owner_records = owner_inputs.load(self.owner, self.value)
        # Use the assembly producer's identity, rather than manufacturing a
        # manifest from the evidence command's expected configuration digest.
        base = self.root / 'base.tar'
        with tarfile.open(base, 'w') as archive:
            for name, data in {
                'etc/passwd': b'root:*:0:0:root:/root:/bin/bash\n',
                'etc/group': b'root:x:0:\n',
            }.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                member.mode = 0o644
                archive.addfile(member, io.BytesIO(data))
        workspace = self.root / 'assembly'
        identity = build.assembly(
            self.value,
            base.resolve(),
            workspace,
            version='1.2.3',
            sequence=107,
            integrations=integrations,
            serial_hash=serial_hash,
            certificate=self.keys / 'boot.crt',
            private_key=self.keys / 'boot.key',
            **owner_options,
        )
        self.boot_inputs = build_inputs.record(
            {},
            certificate=self.keys / 'boot.crt',
            image_id='lanrith',
            sequence=107,
            tpm_required=True,
        )
        self.effective_configuration = identity['configuration_sha256']
        self.serial_digest = release.file_record(serial_hash)['sha256'] if serial_hash else None
        self.serial_hash = serial_hash
        self.integration_digests = {name: pin[1] for name, pin in integrations.items()}
        self.assertNotEqual(self.effective_configuration, self.configuration)
        installed = json.loads(
            (workspace / 'mkosi.extra/usr/share/lanrith/installed.json').read_bytes()
        )
        self.assertEqual(installed['configuration_sha256'], self.effective_configuration)
        manifests = self._write_handoff_manifests(fixture)
        self.deployment = {
            'schema': 1,
            'configuration_sha256': self.configuration,
            'boot_inputs': self.boot_inputs,
            'effective_configuration_sha256': self.effective_configuration,
            'serial_provisioning_sha256': self.serial_digest,
            'integration_digests': self.integration_digests,
            'platform_lock_sha256': release.file_record(self.owner / 'platform.lock')['sha256'],
            'boot_certificate_sha256': release.file_record(self.owner / 'trust/boot.crt')['sha256'],
            'evidence_certificate_sha256': release.file_record(self.owner / 'trust/evidence.crt')[
                'sha256'
            ],
            **self.context,
            'signing_profile': fixture.profile,
            'deployment_sequence': 107,
            'release': manifests['update'],
            'factory': manifests['factory'],
            'factory_signature': base64.b64encode(
                (self.root / 'factory/release.json.sig').read_bytes()
            ).decode(),
        }
        if self.owner_records:
            self.deployment['owner_inputs'] = self.owner_records
        (self.artifacts / 'deployment.json').write_bytes(release.canonical(self.deployment))

    def environment(self, profile: str = 'repository') -> dict:
        """Construct the signing command environment for the selected evidence profile."""
        environment = {
            name: value for name, value in os.environ.items() if not name.startswith('LANRITH_')
        }
        environment.update(
            GITHUB_REPOSITORY=self.context['repository'],
            GITHUB_SHA=self.context['source_commit'],
            GITHUB_RUN_NUMBER='7',
            GITHUB_RUN_ID='101',
            LANRITH_WORKFLOW_COMMIT=self.context['workflow_commit'],
            LANRITH_SIGNING_PROFILE=profile,
            LANRITH_EVIDENCE_KEY=(self.keys / 'evidence.key').read_text(),
            LANRITH_EVIDENCE_CERTIFICATE=(self.keys / 'evidence.crt').read_text(),
        )
        return environment

    def command(
        self, profile: str = 'repository', *, phrase: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """Run the private evidence command with the fixture owner, keys and artifacts."""
        environment = self.environment(profile)
        if phrase is not None:
            environment['LANRITH_RELEASE_PASSPHRASE'] = phrase
        return subprocess.run(
            [
                sys.executable,
                '-B',
                str(PROJECT / 'scripts/release/private_evidence.py'),
                '--owner',
                str(self.owner),
                '--artifacts',
                str(self.artifacts),
            ],
            check=False,
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def assemble_handoff(self) -> Path:
        """Assemble the consumer handoff with the fixture build commands."""
        consumer = local.consumer()
        bundle = self.root / 'platform'
        bundle.mkdir()
        (bundle / 'inventory.json').write_text('{"synthetic":true}\n')
        with tarfile.open(bundle / 'tools.tar.gz', 'w:gz') as archive:
            member = tarfile.TarInfo('scripts/reviewed-tool.py')
            member.size = 1
            archive.addfile(member, io.BytesIO(b'\n'))
        self.selection['files'] = {
            name: release.file_record(bundle / name)['sha256']
            for name in ('inventory.json', 'tools.tar.gz')
        }
        (self.owner / 'platform.lock').write_bytes(release.canonical(self.selection))
        request = {
            name: value
            for name, value in self.deployment.items()
            if name
            not in {
                'effective_configuration_sha256',
                'serial_provisioning_sha256',
                'deployment_sequence',
                'release',
                'factory',
                'boot_inputs',
            }
        }
        request['platform_lock_sha256'] = release.file_record(self.owner / 'platform.lock')[
            'sha256'
        ]
        path = self.root / 'request.json'
        path.write_bytes(release.canonical(request))
        (bundle / 'signing-admission.json').write_bytes(
            release.canonical(
                {
                    'request': request,
                    'private_repository': True,
                    'admitted_at': dt.datetime.now(dt.UTC).isoformat(),
                    'assessment_sha256': None,
                }
            )
        )

        def run(*arguments: str | Path, **_kwargs: object) -> CompletedProcess:
            if arguments[0] == 'docker':
                payload = Path(arguments[arguments.index('--output') + 1])
                private = Path(arguments[arguments.index('--private') + 1])
                receipt = json.loads((private / 'admitted.json').read_bytes())
                self.assertEqual(
                    receipt['effective_configuration_sha256'], self.effective_configuration
                )
                self.assertEqual(receipt['serial_provisioning_sha256'], self.serial_digest)
                self.assertEqual(receipt.get('owner_inputs', {}), self.owner_records)
                shutil.copytree(self.root / 'update', payload)
                shutil.copytree(self.root / 'factory', payload.parent / 'factory')
                distribution.publish(
                    payload.parent / 'factory',
                    payload,
                    payload.parent / 'products',
                    self.keys / 'boot.key',
                    distribution.DistributionOptions(part_bytes=distribution.PART_BYTES),
                )
            else:
                self.assertEqual(arguments[:3], ('sudo', 'chown', '--recursive'))
            return subprocess.CompletedProcess(arguments, 0)

        environment = self.environment()
        environment.update(
            RUNNER_TEMP=str(self.root),
            LANRITH_BOOT_KEY=(self.keys / 'boot.key').read_text(),
            LANRITH_BOOT_CERTIFICATE=(self.keys / 'boot.crt').read_text(),
        )
        if self.serial_hash:
            environment['LANRITH_SERIAL_PASSPHRASE_HASH'] = self.serial_hash.read_text()
        output = self.root / 'host-handoff'
        with (
            patch.dict(os.environ, environment, clear=True),
            patch.object(consumer, 'run', side_effect=run),
        ):
            consumer.assemble(self.owner, bundle, path, output)
        return output

    @unittest.skipUnless(shutil.which('lanrith-age'), 'requires the builder age adapter')
    def test_protected_evidence_checks_inner_releases_and_omits_credential_digests(self) -> None:
        """Publish only encrypted owner metadata and authenticate the downloadable bytes."""
        self.handoff(fixture=_HandoffFixture(serial=True))
        protected = self.root / 'protected'
        phrase = self.root.name + ' disposable fixture phrase'
        distribution.publish(
            self.root / 'factory',
            self.root / 'update',
            protected,
            self.keys / 'boot.key',
            distribution.DistributionOptions(password=phrase),
        )
        distribution.protect(
            self.artifacts / 'deployment.json', protected / 'deployment.json.age', phrase
        )
        self.artifacts = protected

        result = self.command(phrase=phrase)

        self.assertEqual(result.returncode, 0, result.stderr)
        statement = evidence.verify(
            protected / 'provenance.dsse.json',
            protected,
            self.owner / 'trust/evidence.crt',
            workflow=evidence.WorkflowIdentity(**self.context),
        )
        inputs = statement['predicate']['buildDefinition']['externalParameters']['inputs']
        self.assertNotIn('serial_provisioning_sha256', inputs)
        self.assertNotIn('effective_configuration_sha256', inputs)
        self.assertNotIn('configuration_sha256', inputs)
        self.assertEqual(
            {s['name'] for s in statement['subject']},
            {
                'deployment.json.age',
                'distribution.json',
                'distribution.json.sig',
                'installer.img',
                'update.tar.gz.age',
            },
        )

    def test_complete_command_signs_verified_factory_and_update_in_both_profiles(self) -> None:
        """Sign verified factory and update artifacts under both evidence profiles."""
        self.handoff()
        for profile in ('repository', 'protected'):
            with self.subTest(profile=profile):
                self.deployment['signing_profile'] = profile
                (self.artifacts / 'deployment.json').write_bytes(release.canonical(self.deployment))
                result = self.command(profile)

                self.assertEqual(result.returncode, 0, result.stderr)
                envelope = self.artifacts / 'provenance.dsse.json'
                statement = evidence.verify(
                    envelope,
                    self.artifacts,
                    self.owner / 'trust/evidence.crt',
                    workflow=evidence.WorkflowIdentity(**self.context),
                )
                inputs = statement['predicate']['buildDefinition']['externalParameters']['inputs']

                self.assertEqual(inputs['platform'], self.selection)
                self.assertEqual(inputs['configuration_sha256'], self.configuration)
                self.assertEqual(
                    inputs['effective_configuration_sha256'], self.effective_configuration
                )
                self.assertEqual(inputs['integration_digests'], self.integration_digests)
                self.assertEqual(inputs['serial_provisioning_sha256'], self.serial_digest)
                self.assertEqual(inputs['signing_profile'], profile)
                self.assertIs(inputs['protected_signing'], profile == 'protected')
                self.assertEqual(
                    {subject['name'] for subject in statement['subject']},
                    {
                        'deployment.json',
                        'installer.img',
                        'update.tar.gz',
                        'distribution.json',
                        'distribution.json.sig',
                    },
                )
                envelope.unlink()

    def test_real_assembly_serial_and_integration_identity_is_admitted(self) -> None:
        """Real assembly serial and integration identity is admitted."""
        self.handoff(fixture=_HandoffFixture(serial=True, integration=True))
        result = self.command()

        self.assertEqual(result.returncode, 0, result.stderr)

        statement = evidence.verify(
            self.artifacts / 'provenance.dsse.json',
            self.artifacts,
            self.owner / 'trust/evidence.crt',
            workflow=evidence.WorkflowIdentity(**self.context),
        )
        inputs = statement['predicate']['buildDefinition']['externalParameters']['inputs']

        self.assertEqual(inputs['effective_configuration_sha256'], self.effective_configuration)
        self.assertEqual(inputs['integration_digests'], self.integration_digests)
        self.assertEqual(inputs['serial_provisioning_sha256'], self.serial_digest)

    def test_hardware_and_allocations_survive_host_and_independent_evidence(self) -> None:
        """Hardware and allocations survive host and independent evidence."""
        self.handoff(fixture=_HandoffFixture(sidecars=True, integration=True))
        self.artifacts = self.assemble_handoff()

        result = self.command()

        self.assertEqual(result.returncode, 0, result.stderr)

        statement = evidence.verify(
            self.artifacts / 'provenance.dsse.json',
            self.artifacts,
            self.owner / 'trust/evidence.crt',
            workflow=evidence.WorkflowIdentity(**self.context),
        )
        inputs = statement['predicate']['buildDefinition']['externalParameters']['inputs']

        self.assertEqual(inputs['owner_inputs'], self.owner_records)
        self.assertEqual(inputs['effective_configuration_sha256'], self.effective_configuration)

    def test_changed_sidecar_is_rejected_before_evidence_signing(self) -> None:
        """Changed sidecar is rejected before evidence signing."""
        self.handoff(fixture=_HandoffFixture(sidecars=True))
        path = self.owner / 'translation-allocations.json'
        path.write_bytes(path.read_bytes() + b'\n')
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Owner build inputs differ', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_changed_sidecar_fails_host_admission_before_private_material(self) -> None:
        """Changed sidecar fails host admission before private material."""
        self.handoff(fixture=_HandoffFixture(sidecars=True))
        path = self.owner / 'hardware-facts.json'
        path.write_bytes(path.read_bytes() + b'\n')
        consumer = local.consumer()
        with patch.object(consumer.tempfile, 'TemporaryDirectory') as private:
            with self.assertRaisesRegex(release.ReleaseError, 'Owner build inputs changed'):
                # The existing helper constructs the real admission receipt before
                # invoking the host signer. No private file may be opened here.
                self.assemble_handoff()
            private.assert_not_called()

    @unittest.skipUnless(SIGNING_TMPFS.is_mount(), 'Run in a builder with private tmpfs.')
    def test_host_and_evidence_handoff_share_real_assembly_identity(self) -> None:
        """Match local assembly identity to the identity recorded in the evidence handoff."""
        self.handoff(fixture=_HandoffFixture(serial=True, integration=True))
        self.artifacts = self.assemble_handoff()

        result = self.command()

        self.assertEqual(result.returncode, 0, result.stderr)

        deployment = json.loads((self.artifacts / 'deployment.json').read_bytes())

        self.assertEqual(deployment['configuration_sha256'], self.configuration)
        self.assertEqual(deployment['effective_configuration_sha256'], self.effective_configuration)
        self.assertEqual(deployment['serial_provisioning_sha256'], self.serial_digest)

    @unittest.skipUnless(SIGNING_TMPFS.is_mount(), 'Run in a builder with private tmpfs.')
    def test_host_rejects_trusted_manifests_with_wrong_effective_configuration(self) -> None:
        """Host rejects trusted manifests with wrong effective configuration."""
        self.handoff(
            fixture=_HandoffFixture(factory_configuration='f' * 64, update_configuration='f' * 64)
        )

        with self.assertRaisesRegex(release.ReleaseError, 'Configuration digest differs.'):
            self.assemble_handoff()
        self.assertFalse((self.root / 'host-handoff').exists())

    def test_config_only_hash_in_both_manifests_cannot_replace_assembly_identity(self) -> None:
        """Config only hash in both manifests cannot replace assembly identity."""
        self.handoff(
            fixture=_HandoffFixture(
                factory_configuration=self.configuration, update_configuration=self.configuration
            )
        )
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Configuration digest differs.', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_changed_pcr_authority_is_rejected_before_evidence_signing(self) -> None:
        """Changed PCR authority is rejected before evidence signing."""
        self.handoff()
        self.deployment['boot_inputs']['pcr_public_key_sha256'] = 'f' * 64
        (self.artifacts / 'deployment.json').write_bytes(release.canonical(self.deployment))
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('PCR authority differs from reviewed owner trust.', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_changed_recovery_digest_cannot_replace_signed_assembly_identity(self) -> None:
        """Changed recovery digest cannot replace signed assembly identity."""
        self.handoff()
        self.deployment['boot_inputs']['recovery_credential_sha256'] = 'f' * 64
        (self.artifacts / 'deployment.json').write_bytes(release.canonical(self.deployment))
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Build output differs from the immutable workflow inputs.', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_changed_serial_provisioning_digest_is_rejected(self) -> None:
        """Changed serial provisioning digest is rejected."""
        self.handoff(fixture=_HandoffFixture(serial=True))
        self.deployment['serial_provisioning_sha256'] = 'f' * 64
        (self.artifacts / 'deployment.json').write_bytes(release.canonical(self.deployment))
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_serial_provisioning_digest_must_match_selectedness(self) -> None:
        """Serial provisioning digest must match selectedness."""
        self.handoff()
        self.deployment['serial_provisioning_sha256'] = 'f' * 64
        (self.artifacts / 'deployment.json').write_bytes(release.canonical(self.deployment))
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Effective serial provisioning differs from configuration.', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_selected_serial_provisioning_digest_cannot_be_omitted(self) -> None:
        """Selected serial provisioning digest cannot be omitted."""
        self.handoff(fixture=_HandoffFixture(serial=True))
        self.deployment['serial_provisioning_sha256'] = None
        (self.artifacts / 'deployment.json').write_bytes(release.canonical(self.deployment))
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Effective serial provisioning differs from configuration.', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_changed_integration_cannot_be_attested(self) -> None:
        """Changed integration cannot be attested."""
        self.handoff(fixture=_HandoffFixture(integration=True))
        (
            self.owner
            / 'extensions/example/root/usr/share/lanrith/integrations/example/settings.json'
        ).write_text('changed\n')
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Integration file differs from the reviewed bytes or mode.', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_changed_effective_configuration_digest_is_rejected(self) -> None:
        """Changed effective configuration digest is rejected."""
        self.handoff()
        self.deployment['effective_configuration_sha256'] = 'f' * 64
        (self.artifacts / 'deployment.json').write_bytes(release.canonical(self.deployment))
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_factory_signed_for_another_configuration_is_rejected_before_evidence(self) -> None:
        """Factory signed for another configuration is rejected before evidence."""
        self.handoff(fixture=_HandoffFixture(factory_configuration='f' * 64))
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Configuration digest differs.', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_matching_signed_pair_for_another_owner_configuration_is_rejected(self) -> None:
        """Matching signed pair for another owner configuration is rejected."""
        self.handoff(
            fixture=_HandoffFixture(factory_configuration='f' * 64, update_configuration='f' * 64)
        )
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Configuration digest differs.', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_factory_and_update_with_different_signed_root_files_are_rejected(self) -> None:
        """Factory and update with different signed root files are rejected."""
        self.handoff(fixture=_HandoffFixture(factory_root=b'another-signed-root'))
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            'Factory and update do not contain the same verified-root triplet and UKI.',
            result.stderr,
        )
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())

    def test_deployment_for_another_source_is_rejected_before_evidence(self) -> None:
        """Deployment for another source is rejected before evidence."""
        self.handoff()
        self.deployment['source_commit'] = 'f' * 40
        (self.artifacts / 'deployment.json').write_bytes(release.canonical(self.deployment))
        result = self.command()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Build output differs from the immutable workflow inputs.', result.stderr)
        self.assertFalse((self.artifacts / 'provenance.dsse.json').exists())
