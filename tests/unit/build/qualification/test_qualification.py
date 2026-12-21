"""Production claims require exact native subjects and reviewed hosted workflows."""

import ast
import datetime as dt
import importlib.util
import json
import os
import shutil
import tempfile
import traceback
import unittest
from pathlib import Path
from unittest import mock

from lanrith.build.qualification.assessment import REQUIREMENTS, REVIEWED_WORKFLOWS
from lanrith.contracts.release import release
from tests.support.dns.dns_fixture import report as dns_report
from tests.support.dns.dns_fixture import sources as dns_sources
from tests.support.firewall.firewall_fixture import (
    report as firewall_report,
)
from tests.support.firewall.firewall_fixture import (
    sources as firewall_sources,
)
from tests.support.ids.ids_fixture import report as ids_report
from tests.support.ids.ids_fixture import sources as ids_sources

spec = importlib.util.spec_from_file_location(
    'qualify_base', Path(__file__).parents[4] / 'scripts/qualify/qualify_base.py'
)
qualification = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qualification)


class QualificationTests(unittest.TestCase):
    """Compare qualification profiles with their independent admission requirements."""

    def test_vm_profile_catalogs_match_independent_admission_requirements(self) -> None:
        """VM profile catalogs match independent admission requirements."""
        tree = ast.parse(
            (Path(__file__).resolve().parents[4] / 'tests/vm/platform/vm.py').read_text()
        )
        profiles = {}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Dict):
                continue
            fields = {
                key.value: value
                for key, value in zip(node.keys, node.values, strict=False)
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            }
            profile = fields.get('profile')
            if not isinstance(profile, ast.Constant) or profile.value not in qualification.CHECKS:
                continue
            checks = ast.literal_eval(fields['checks'])

            self.assertNotIn(profile.value, profiles)
            self.assertEqual(len(checks), len(set(checks)))
            profiles[profile.value] = set(checks)
        self.assertEqual(profiles, qualification.CHECKS)

    def test_networkd_route_preservation_evidence_is_required_for_both_profiles(self) -> None:
        """Networkd route preservation evidence is required for both profiles."""
        for name in ('tpm2-ab', 'manual-encryption'):
            with self.subTest(profile=name), tempfile.TemporaryDirectory() as temporary:
                directory, project, now, native = self.fixture(Path(temporary))

                profile = next(item for item in native['profiles'] if item['profile'] == name)
                profile['checks'].remove('networkd-preserves-foreign-routes-and-nexthops')
                (directory / 'native-qualification.json').write_bytes(release.canonical(native))

                with self.assertRaisesRegex(release.ReleaseError, 'incomplete profile'):
                    qualification.qualify(directory, project, {}, now=now)

    def test_native_catalogs_match_independent_admission_requirements(self) -> None:
        """Native catalogs match independent admission requirements."""
        # Synthetic reports built from admission's own constants cannot detect
        # drift in the real producers. Check their declarations before building.
        source = Path(__file__).resolve().parents[4]
        for filename, field, expected in (
            (
                'tests/native/directory/directory_native.py',
                'IMPLEMENTATION',
                qualification.DIRECTORY_IMPLEMENTATION,
            ),
            (
                'tests/native/credentials/credentials_native.py',
                'IMPLEMENTATION',
                qualification.CREDENTIAL_IMPLEMENTATION,
            ),
            (
                'tests/native/directory/directory_native.py',
                'CHECKS',
                qualification.DIRECTORY_CHECKS,
            ),
            ('tests/native/logs/logs_native.py', 'CHECKS', qualification.LOG_CHECKS),
        ):
            with self.subTest(producer=filename, field=field):
                tree = ast.parse((source / filename).read_text())
                actual = next(
                    ast.literal_eval(node.value)
                    for node in tree.body
                    if isinstance(node, ast.Assign)
                    and any(
                        isinstance(target, ast.Name) and target.id == field
                        for target in node.targets
                    )
                )

                self.assertEqual(set(actual), expected)
                self.assertEqual(len(actual), len(expected))

    def copy_repository_assessment(self, project: Path) -> None:
        """Copy the reviewed workflows and their assessment into the fixture project."""
        source = Path(__file__).resolve().parents[4]
        shutil.copytree(
            source / '.github/workflows', project / '.github/workflows', dirs_exist_ok=True
        )
        shutil.copyfile(
            source / 'security/slsa-assessment.json', project / 'security/slsa-assessment.json'
        )

    def test_actual_repository_assessment_reaches_local_native_qualification(self) -> None:
        """Reach local native qualification with the repository's reviewed workflow assessment."""
        # Use the repository assessment and real workflow bytes. A synthetic
        # catalog can repeat a stale qualifier list and conceal this mismatch.
        with tempfile.TemporaryDirectory() as temporary:
            directory, project, now, _ = self.fixture(Path(temporary))
            self.copy_repository_assessment(project)

            self.assertFalse(qualification.qualify(directory, project, {}, now=now))
            self.assertFalse(
                json.loads((directory / 'security.json').read_text())['production_qualified']
            )

    def test_assessment_errors_stop_before_native_evidence_is_read(self) -> None:
        """Assessment errors stop before native evidence is read."""
        for alteration in (
            'missing-recovery',
            'extra-workflow',
            'recovery-drift',
            'missing-requirement',
            'unsatisfied-requirement',
            'missing-evidence',
            'wrong-specification',
        ):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                directory, project, now, _ = self.fixture(Path(temporary))
                self.copy_repository_assessment(project)
                path = project / 'security/slsa-assessment.json'
                assessment = json.loads(path.read_text())
                if alteration == 'missing-recovery':
                    del assessment['reviewed_workflows'][
                        '.github/workflows/retry-runner-capacity.yml'
                    ]
                elif alteration == 'extra-workflow':
                    assessment['reviewed_workflows']['.github/workflows/unreviewed.yml'] = 'a' * 64
                elif alteration == 'recovery-drift':
                    (project / '.github/workflows/retry-runner-capacity.yml').write_text(
                        'unreviewed authority'
                    )
                elif alteration == 'missing-requirement':
                    del assessment['requirements']['isolated-signing']
                elif alteration == 'unsatisfied-requirement':
                    assessment['requirements']['isolated-signing']['result'] = 'not-assessed'
                elif alteration == 'missing-evidence':
                    del assessment['requirements']['isolated-signing']['evidence']
                else:
                    assessment['specification'] = 'unreviewed-specification'
                path.write_bytes(release.canonical(assessment))

                with (
                    mock.patch.object(
                        qualification, 'value', side_effect=AssertionError('Native evidence read')
                    ),
                    self.assertRaises(release.ReleaseError),
                ):
                    qualification.qualify(directory, project, {}, now=now)

    def hosted_environment(self) -> dict:
        """Construct the hosted main-branch job environment for the qualification fixture."""
        return {
            'GITHUB_ACTIONS': 'true',
            'GITHUB_REF': 'refs/heads/main',
            'GITHUB_REPOSITORY': 'Lanrith/lanrith',
            'RUNNER_ENVIRONMENT': 'github-hosted',
            'GITHUB_WORKFLOW_REF': 'Lanrith/lanrith/.github/workflows/release.yml@refs/heads/main',
            'LANRITH_REUSABLE_WORKFLOW_REPOSITORY': 'Lanrith/lanrith',
            'LANRITH_REUSABLE_WORKFLOW_SHA': 'a' * 40,
            'GITHUB_SHA': 'a' * 40,
            'GITHUB_RUN_ID': '123',
            'GITHUB_RUN_ATTEMPT': '1',
        }

    @staticmethod
    def write_sources(project: Path) -> None:
        """Provide distinct fixture files for independent checks of the native probes."""
        for name in ('tests/vm/platform', 'tests/vm/recovery', 'lanrith/runtime/factory'):
            (project / name).mkdir(parents=True)
        (project / 'tests/vm/platform/vm.py').write_text('synthetic unit-test source')
        (project / 'tests/vm/platform/readiness.py').write_text('synthetic readiness probe')
        (project / 'lanrith/runtime/factory/factory_console.py').write_text(
            'synthetic console implementation'
        )
        for module in ('wizard', 'payload'):
            (project / f'lanrith/runtime/factory/{module}.py').write_text('synthetic ' + module)
        (project / 'tests/vm/recovery/qualify_factory_consoles_vm.py').write_text(
            'synthetic console test'
        )

    def fixture(self, root: Path) -> tuple:
        """Prepare a release manifest, native result and project for qualification."""
        directory, project = root / 'release', root / 'project'
        directory.mkdir()
        self.write_sources(project)
        for name in (
            'lanrith-base.tar.gz',
            'lanrith-initrd-base.tar.gz',
            'inventory.json',
            'inputs.json',
            'tools.tar.gz',
            'sbom.spdx.json',
        ):
            (directory / name).write_bytes(b'synthetic unit-test subject: ' + name.encode())
        now = dt.datetime(2026, 1, 2, tzinfo=dt.UTC)
        native = {
            'schema': 1,
            'result': 'pass',
            'test': 'x86-64-uefi-factory-ab',
            'assessed_at': now.isoformat(),
            'filesystem_sha256': release.file_record(directory / 'lanrith-base.tar.gz')['sha256'],
            'initrd_sha256': release.file_record(directory / 'lanrith-initrd-base.tar.gz')[
                'sha256'
            ],
            'source_sha256': release.file_record(project / 'tests/vm/platform/vm.py')['sha256'],
            'readiness_sha256': release.file_record(project / 'tests/vm/platform/readiness.py')[
                'sha256'
            ],
            'factory_consoles': {
                'wizard_sha256': release.file_record(project / 'lanrith/runtime/factory/wizard.py')[
                    'sha256'
                ],
                'payload_sha256': release.file_record(
                    project / 'lanrith/runtime/factory/payload.py'
                )['sha256'],
                'implementation_sha256': release.file_record(
                    project / 'lanrith/runtime/factory/factory_console.py'
                )['sha256'],
                'test_sha256': release.file_record(
                    project / 'tests/vm/recovery/qualify_factory_consoles_vm.py'
                )['sha256'],
                'profiles': [
                    {
                        'owner': owner,
                        'result': 'pass',
                        'choices_visible_on_monitor_and_serial': True,
                        'private_output_on_selected_console_only': True,
                    }
                    for owner in ('serial', 'monitor')
                ],
            },
            'profiles': [
                {
                    'profile': name,
                    'result': 'pass',
                    'checks': sorted(checks),
                    **({'shared_update_sha256': 'e' * 64} if name == 'tpm2-ab' else {}),
                }
                for name, checks in qualification.CHECKS.items()
            ],
        }
        (directory / 'native-qualification.json').write_bytes(release.canonical(native))
        (directory / 'storage-qualification.json').write_bytes(
            release.canonical(
                {
                    'schema': 1,
                    'result': 'pass',
                    'test': 'factory-slot-expansion',
                    'initial_partitions': 4,
                    'expanded_partitions': 8,
                }
            )
        )
        implementation = {}
        for name in (
            'lanrith/compiler/logs/logs.py',
            'lanrith/runtime/logs/logs_runtime.py',
            'lanrith/runtime/observations/log_health.py',
            'lanrith/compiler/network/service_plane.py',
            'lanrith/compiler/network/uplink.py',
            'lanrith/compiler/network/pppoe.py',
            'lanrith/compiler/network/live.py',
            'lanrith/contracts/network/wan.py',
            'lanrith/runtime/network/wan_runtime.py',
            'lanrith/compiler/dns/resolver.py',
            'lanrith/compiler/ntp/chrony.py',
            'lanrith/compiler/extensions/extension_observations.py',
            'lanrith/build/extension_observations.py',
            'lanrith/runtime/observations/dns_metadata.py',
            'tests/support/checks.py',
            'tests/native/logs/logs_native.py',
        ):
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('synthetic logging source: ' + name)
            implementation[name] = release.file_record(path)['sha256']
        (directory / 'custom-security.json').write_bytes(
            release.canonical({'components': {'alloy': {'binary_sha256': 'e' * 64}}})
        )
        (directory / 'logs-qualification.json').write_bytes(
            release.canonical(
                {
                    'schema': 1,
                    'result': 'pass',
                    'test': 'offline-journal-https-outage',
                    'assessed_at': now.isoformat(),
                    'source_sha256': implementation.pop('tests/native/logs/logs_native.py'),
                    'implementation_sha256': implementation,
                    'alloy_sha256': 'e' * 64,
                    'checks': sorted(qualification.LOG_CHECKS),
                    'queue_capacity_bytes': 67108864,
                    'queue_physical_bytes': 80 * 1024 * 1024,
                    'auth_rejection_failed_records': 1,
                    'fresh_heartbeat_receipts': 2,
                    'overflow_records': 1000,
                    'delivered_batches': 8,
                    'local_output_bytes': 2000000,
                    'local_output_files': 3,
                    'local_failed_records': 20,
                }
            )
        )
        implementation = {}
        for name in qualification.DIRECTORY_IMPLEMENTATION | {
            'tests/native/directory/directory_native.py'
        }:
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_text('synthetic directory source: ' + name)
            implementation[name] = release.file_record(path)['sha256']
        (directory / 'directory-qualification.json').write_bytes(
            release.canonical(
                {
                    'schema': 1,
                    'result': 'pass',
                    'test': 'offline-directory-tls-egress',
                    'assessed_at': now.isoformat(),
                    'source_sha256': implementation.pop(
                        'tests/native/directory/directory_native.py'
                    ),
                    'implementation_sha256': implementation,
                    'external_network': False,
                    'checks': sorted(qualification.DIRECTORY_CHECKS),
                }
            )
        )
        implementation = {}
        for name in qualification.CREDENTIAL_IMPLEMENTATION | {
            'tests/native/credentials/credentials_native.py'
        }:
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_text('synthetic credential source: ' + name)
            implementation[name] = release.file_record(path)['sha256']
        (directory / 'credential-qualification.json').write_bytes(
            release.canonical(
                {
                    'schema': 1,
                    'result': 'pass',
                    'test': 'offline-systemd-credential-provisioning',
                    'assessed_at': now.isoformat(),
                    'source_sha256': implementation.pop(
                        'tests/native/credentials/credentials_native.py'
                    ),
                    'implementation_sha256': implementation,
                    'external_network': False,
                    'checks': sorted(qualification.CREDENTIAL_CHECKS),
                    'private_image_qualified': False,
                    'container_cleanup': 'removed',
                    'builder_image_sha256': 'f' * 64,
                    'container_runtime': 'docker',
                }
            )
        )
        ids_sources(project)
        (directory / 'ids-qualification.json').write_bytes(
            release.canonical(
                ids_report(
                    release.file_record(directory / 'lanrith-base.tar.gz')['sha256'], now, project
                )
            )
        )
        dns_sources(project)
        (directory / 'dns-qualification.json').write_bytes(
            release.canonical(
                dns_report(
                    release.file_record(directory / 'lanrith-base.tar.gz')['sha256'], now, project
                )
            )
        )
        firewall_sources(project)
        (directory / 'firewall-qualification.json').write_bytes(
            release.canonical(
                firewall_report(
                    release.file_record(directory / 'lanrith-base.tar.gz')['sha256'], now, project
                )
            )
        )
        workflows = {}
        for name in REVIEWED_WORKFLOWS:
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('synthetic workflow fixture')
            workflows[name] = release.file_record(path)['sha256']
        (project / 'security').mkdir(exist_ok=True)
        (project / 'security/slsa-assessment.json').write_bytes(
            release.canonical(
                {
                    'schema': 1,
                    'specification': 'SLSA v1.2',
                    'target': 'Build L3',
                    'result': 'design-assessed',
                    'reviewed_workflows': workflows,
                    'requirements': {
                        name: {
                            'result': 'satisfied-by-design',
                            'evidence': 'synthetic unit-test control',
                        }
                        for name in REQUIREMENTS
                    },
                }
            )
        )
        (directory / 'security.json').write_bytes(
            release.canonical(
                {
                    'schema': 1,
                    'production_qualified': False,
                    'custom': {'result': 'pass'},
                    'assessed_at': now.isoformat(),
                    'inventory_sha256': release.file_record(directory / 'inventory.json')['sha256'],
                }
            )
        )
        manifest = release.unsigned_manifest(
            directory,
            identity=release.ManifestIdentity(
                purpose='base',
                version='0.1.0',
                sequence=0,
                configuration_sha256=release.file_record(directory / 'inputs.json')['sha256'],
            ),
            files={
                'filesystem': 'lanrith-base.tar.gz',
                'initrd-filesystem': 'lanrith-initrd-base.tar.gz',
                'inventory': 'inventory.json',
                'security': 'security.json',
                'inputs': 'inputs.json',
                'tools': 'tools.tar.gz',
                'sbom': 'sbom.spdx.json',
            },
        )
        (directory / 'release.json').write_bytes(release.canonical(manifest))
        return directory, project, now, native

    def test_local_and_pull_request_results_cannot_claim_production_qualification(self) -> None:
        """Local and pull request results cannot claim production qualification."""
        with tempfile.TemporaryDirectory() as temporary:
            directory, project, now, _ = self.fixture(Path(temporary))
            for environment in ({}, {'GITHUB_ACTIONS': 'true', 'GITHUB_REF': 'refs/pull/1/merge'}):
                self.assertFalse(qualification.qualify(directory, project, environment, now=now))
                self.assertFalse(
                    json.loads((directory / 'security.json').read_text())['production_qualified']
                )
                self.assertFalse((directory / 'qualification.json').exists())

    def test_pr_snapshot_allows_behavior_checks_but_blocks_hosted_production_promotion(
        self,
    ) -> None:
        """The same qualified filesystem cannot promote fallback evidence on main."""
        with tempfile.TemporaryDirectory() as temporary:
            directory, project, now, _ = self.fixture(Path(temporary))
            path = directory / 'security.json'
            security = json.loads(path.read_bytes())
            security['debian_feed'] = {'mode': 'snapshot'}
            path.write_bytes(release.canonical(security))

            self.assertFalse(qualification.qualify(directory, project, {}, now=now))
            with self.assertRaisesRegex(release.ReleaseError, 'current Debian coverage'):
                qualification.qualify(directory, project, self.hosted_environment(), now=now)
            self.assertFalse(json.loads(path.read_bytes())['production_qualified'])
            self.assertFalse((directory / 'qualification.json').exists())

    def test_hosted_main_claim_is_bound_to_native_subjects_and_the_new_security_manifest(
        self,
    ) -> None:
        """Hosted main claim is bound to native subjects and the new security manifest."""
        with tempfile.TemporaryDirectory() as temporary:
            directory, project, now, _ = self.fixture(Path(temporary))

            environment = self.hosted_environment()

            self.assertTrue(qualification.qualify(directory, project, environment, now=now))

            security = json.loads((directory / 'security.json').read_text())
            record = json.loads((directory / 'qualification.json').read_text())

            self.assertEqual(
                record['native_sha256'],
                release.file_record(directory / 'native-qualification.json')['sha256'],
            )
            self.assertEqual(
                record['logs_sha256'],
                release.file_record(directory / 'logs-qualification.json')['sha256'],
            )
            self.assertEqual(
                record['directory_sha256'],
                release.file_record(directory / 'directory-qualification.json')['sha256'],
            )
            self.assertEqual(
                record['credentials_sha256'],
                release.file_record(directory / 'credential-qualification.json')['sha256'],
            )
            self.assertEqual(
                record['ids_sha256'],
                release.file_record(directory / 'ids-qualification.json')['sha256'],
            )
            self.assertEqual(
                record['dns_sha256'],
                release.file_record(directory / 'dns-qualification.json')['sha256'],
            )
            self.assertEqual(
                record['firewall_sha256'],
                release.file_record(directory / 'firewall-qualification.json')['sha256'],
            )
            self.assertEqual(
                security['qualification']['record_sha256'],
                release.file_record(directory / 'qualification.json')['sha256'],
            )

            artifact = next(
                item
                for item in release.document((directory / 'release.json').read_bytes())['artifacts']
                if item['role'] == 'security'
            )

            self.assertEqual(
                artifact['sha256'], release.file_record(directory / 'security.json')['sha256']
            )
            self.assertEqual(artifact['size'], (directory / 'security.json').stat().st_size)

    def test_hosted_main_publishes_non_writable_container_evidence(self) -> None:
        """Hosted main publishes non writable container evidence."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, project, now, _ = self.fixture(root)
            for name in ('security.json', 'release.json'):
                (directory / name).chmod(0o444)
            worker = os.geteuid()
            if worker == 0:
                # Reproduce root-owned container files in a directory owned by
                # the unprivileged workflow user, including actual UID changes.
                worker = 65534
                root.chmod(0o755)
                os.chown(directory, worker, worker)
                child = os.fork()
                if child == 0:
                    exit_code = 1
                    try:
                        os.setgroups([])
                        os.setgid(worker)
                        os.setuid(worker)

                        self.assertTrue(
                            qualification.qualify(
                                directory, project, self.hosted_environment(), now=now
                            )
                        )
                        exit_code = 0
                    finally:
                        if exit_code:
                            traceback.print_exc()
                        os._exit(exit_code)
                _, status = os.waitpid(child, 0)

                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            else:
                self.assertTrue(
                    qualification.qualify(directory, project, self.hosted_environment(), now=now)
                )
            self.assertTrue(
                json.loads((directory / 'security.json').read_text())['production_qualified']
            )
            for name in ('security.json', 'release.json', 'qualification.json'):
                self.assertEqual((directory / name).stat().st_uid, worker)
            manifest = release.document((directory / 'release.json').read_bytes())
            artifact = next(item for item in manifest['artifacts'] if item['role'] == 'security')

            self.assertEqual(
                artifact['sha256'], release.file_record(directory / 'security.json')['sha256']
            )
            self.assertEqual(artifact['size'], (directory / 'security.json').stat().st_size)

    def test_failed_evidence_publication_preserves_ineligible_security_and_manifest(self) -> None:
        """Failed evidence publication preserves ineligible security and manifest."""
        with tempfile.TemporaryDirectory() as temporary:
            directory, project, now, _ = self.fixture(Path(temporary))
            previous = {
                name: (directory / name).read_bytes() for name in ('security.json', 'release.json')
            }
            replace = os.replace

            def fail_security(source: str, destination: Path) -> None:
                if Path(destination).name == 'security.json':
                    msg = 'synthetic failed evidence publication'
                    raise OSError(msg)
                return replace(source, destination)

            with (
                mock.patch.object(qualification.os, 'replace', side_effect=fail_security),
                self.assertRaises(OSError),
            ):
                qualification.qualify(directory, project, self.hosted_environment(), now=now)
            self.assertEqual(previous, {name: (directory / name).read_bytes() for name in previous})
            self.assertFalse(
                json.loads((directory / 'security.json').read_text())['production_qualified']
            )
            self.assertEqual(list(directory.glob('.security.json.*')), [])

    def test_parallel_profiles_share_the_exact_filesystem_and_probe(self) -> None:
        """Reject a successful profile from another build even when its name matches."""
        with tempfile.TemporaryDirectory() as temporary:
            directory, project, _, native = self.fixture(Path(temporary))
            stamp = dt.datetime.now(dt.UTC).isoformat()
            for name, identity in (
                ('consoles', None),
                ('manual', 'manual-encryption'),
                ('rootless', 'rootless-administration'),
                ('tpm2', 'tpm2-ab'),
                ('tpm2-provisioning-failure', 'tpm2-provisioning-failure'),
            ):
                shard = {
                    **native,
                    'assessed_at': stamp,
                    'profiles': [p for p in native['profiles'] if p['profile'] == identity],
                }
                (directory / f'vm-{name}.json').write_bytes(release.canonical(shard))

            qualification.combine_vm_profiles(directory, project)
            merged = json.loads((directory / 'native-qualification.json').read_bytes())
            self.assertEqual(
                {item['profile'] for item in merged['profiles']}, set(qualification.CHECKS)
            )

            path = directory / 'vm-tpm2-provisioning-failure.json'
            wrong = json.loads(path.read_bytes()) | {'filesystem_sha256': '0' * 64}
            path.write_bytes(release.canonical(wrong))
            with self.assertRaises(release.ReleaseError):
                qualification.combine_vm_profiles(directory, project)

    def test_incomplete_stale_and_wrong_subject_native_reports_are_rejected(self) -> None:
        """Incomplete stale and wrong subject native reports are rejected."""
        for alteration in (
            'subject',
            'stale',
            'missing-failure-path',
            'protected-single-file-upgrade',
            'skipped-release-automatic-fallback',
            'missing-automatic-observation',
            'missing-provisioning-failure-boundary',
            'missing-firewall-failure-boundary',
        ):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                directory, project, now, native = self.fixture(Path(temporary))
                if alteration == 'subject':
                    native['filesystem_sha256'] = 'f' * 64
                elif alteration == 'stale':
                    native['assessed_at'] = (now - dt.timedelta(hours=7)).isoformat()
                elif alteration in (
                    'protected-single-file-upgrade',
                    'skipped-release-automatic-fallback',
                ):
                    native['profiles'][0]['checks'].remove(alteration)
                elif alteration == 'missing-failure-path':
                    native['profiles'][0]['checks'].remove('interrupted-staging')
                elif alteration == 'missing-provisioning-failure-boundary':
                    next(
                        p for p in native['profiles'] if p['profile'] == 'tpm2-provisioning-failure'
                    )['checks'].remove('initrd-provisioning-failure-boundary')
                elif alteration == 'missing-firewall-failure-boundary':
                    native['profiles'][0]['checks'].remove('firewall-listener-failure-boundary')
                else:
                    native['profiles'][0]['checks'].remove('automatic-boot-observation')
                (directory / 'native-qualification.json').write_bytes(release.canonical(native))

                with self.assertRaises(release.ReleaseError):
                    qualification.qualify(directory, project, {}, now=now)

    def test_workflow_changes_invalidate_the_requirement_assessment(self) -> None:
        """Workflow changes invalidate the requirement assessment."""
        with tempfile.TemporaryDirectory() as temporary:
            directory, project, now, _ = self.fixture(Path(temporary))
            (project / '.github/workflows/build-base.yml').write_text(
                'unreviewed signing authority change'
            )

            with self.assertRaises(release.ReleaseError):
                qualification.qualify(directory, project, {}, now=now)

    def test_monitor_serial_and_secret_isolation_evidence_is_required_for_the_exact_source(
        self,
    ) -> None:
        """Monitor serial and secret isolation evidence is required for the exact source."""
        for alteration in (
            'missing',
            'serial-only',
            'duplicate-console',
            'public-secret',
            'implementation',
            'test',
        ):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                directory, project, now, native = self.fixture(Path(temporary))
                consoles = native['factory_consoles']
                if alteration == 'missing':
                    del native['factory_consoles']
                elif alteration == 'serial-only':
                    consoles['profiles'].pop()
                elif alteration == 'duplicate-console':
                    consoles['profiles'][1] = consoles['profiles'][0]
                elif alteration == 'public-secret':
                    consoles['profiles'][0]['private_output_on_selected_console_only'] = False
                else:
                    consoles[
                        'implementation_sha256' if alteration == 'implementation' else 'test_sha256'
                    ] = '0' * 64
                (directory / 'native-qualification.json').write_bytes(release.canonical(native))

                with self.assertRaisesRegex(release.ReleaseError, 'monitor and serial'):
                    qualification.qualify(directory, project, {}, now=now)

    def test_missing_stale_altered_and_wrong_subject_log_results_are_rejected(self) -> None:
        """Missing stale altered and wrong subject log results are rejected."""
        for alteration in (
            'missing',
            'binary',
            'test-source',
            'runtime-source',
            'missing-check',
            'stale',
            'no-overflow',
            'no-delivery',
            'no-auth-failure',
            'no-fresh-recovery',
            'storage-limit',
            'changed-capacity',
            'no-local-rotation',
            'local-storage-limit',
            'no-local-failure',
            'local-source',
            'local-count-type',
        ):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                directory, project, now, _ = self.fixture(Path(temporary))
                path = directory / 'logs-qualification.json'
                logs = json.loads(path.read_bytes())
                if alteration == 'missing':
                    path.unlink()
                else:
                    _alter_logs_receipt(logs, project, now, alteration)
                    path.write_bytes(release.canonical(logs))
                with self.assertRaises((release.ReleaseError, OSError)):
                    qualification.qualify(directory, project, {}, now=now)

    def test_directory_results_bind_failure_coverage_freshness_and_all_implementation_inputs(
        self,
    ) -> None:
        """Bind directory results to failure coverage, freshness and the implementation digests."""
        for alteration in (
            'missing',
            'test-source',
            'runtime-source',
            'fixture-source',
            'missing-check',
            'extra-input',
            'missing-input',
            'stale',
            'future',
            'external-network',
        ):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                directory, project, now, _ = self.fixture(Path(temporary))
                path = directory / 'directory-qualification.json'
                report = json.loads(path.read_bytes())
                if alteration == 'missing':
                    path.unlink()
                else:
                    _alter_directory_receipt(report, project, now, alteration)
                    path.write_bytes(release.canonical(report))
                with self.assertRaises((release.ReleaseError, OSError)):
                    qualification.qualify(directory, project, {}, now=now)

    def test_credential_gate_requires_current_coverage_sources_isolation_and_cleanup(self) -> None:
        """Credential gate requires current coverage sources isolation and cleanup."""
        changes = (
            'missing',
            'test-source',
            'runtime-source',
            'runner-source',
            'missing-check',
            'extra-input',
            'missing-input',
            'stale',
            'future',
            'naive-time',
            'invalid-time',
            'external-network',
            'not-cleaned',
            'wrong-builder',
            'invalid-schema',
        )
        for alteration in changes:
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                directory, project, now, _ = self.fixture(Path(temporary))
                path = directory / 'credential-qualification.json'
                report = json.loads(path.read_bytes())
                if alteration == 'missing':
                    path.unlink()
                else:
                    _alter_credential_receipt(report, project, now, alteration)
                    path.write_bytes(release.canonical(report))
                with self.assertRaises((release.ReleaseError, OSError)):
                    qualification.qualify(directory, project, {}, now=now)

    def test_ids_gate_is_required_before_any_production_promotion(self) -> None:
        """IDS gate is required before any production promotion."""
        for alteration in (
            'missing',
            'test-source',
            'runtime-source',
            'runner-source',
            'missing-check',
            'wrong-base',
            'wrong-binary',
            'no-match',
            'stale',
            'not-cleaned',
            'invalid-schema',
        ):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                directory, project, now, _ = self.fixture(Path(temporary))
                path = directory / 'ids-qualification.json'
                report = json.loads(path.read_bytes())
                if alteration == 'missing':
                    path.unlink()
                else:
                    _alter_ids_receipt(report, project, now, alteration)
                    path.write_bytes(release.canonical(report))
                with self.assertRaises((release.ReleaseError, OSError)):
                    qualification.qualify(directory, project, self.hosted_environment(), now=now)
                self.assertFalse(
                    json.loads((directory / 'security.json').read_bytes())['production_qualified']
                )
                self.assertFalse((directory / 'qualification.json').exists())


def _alter_ids_receipt(report: dict, project: Path, now: dt.datetime, alteration: str) -> None:
    replacements = {
        'test-source': {'source_sha256': 'd' * 64},
        'wrong-base': {'filesystem_sha256': 'd' * 64},
        'wrong-binary': {'base_binary_sha256': 'd' * 64},
        'no-match': {'base_binary_match': False},
        'stale': {'assessed_at': (now - dt.timedelta(hours=7)).isoformat()},
        'not-cleaned': {'container_cleanup': 'pending'},
        'invalid-schema': {'schema': True},
    }
    if alteration in replacements:
        report.update(replacements[alteration])
    elif alteration in ('runtime-source', 'runner-source'):
        selected = (
            'lanrith/compiler/ids/ids.py'
            if alteration == 'runtime-source'
            else 'scripts/qualify/ids/qualify_ids.py'
        )
        (project / selected).write_text('changed after native qualification')
    elif alteration == 'missing-check':
        report['checks'].remove('generated-command-root-working-directory')
    else:
        raise AssertionError(alteration)


def _alter_credential_receipt(
    report: dict, project: Path, now: dt.datetime, alteration: str
) -> None:
    replacements = {
        'test-source': {'source_sha256': 'b' * 64},
        'stale': {'assessed_at': (now - dt.timedelta(hours=7)).isoformat()},
        'future': {'assessed_at': (now + dt.timedelta(hours=1)).isoformat()},
        'naive-time': {'assessed_at': now.replace(tzinfo=None).isoformat()},
        'external-network': {'external_network': True},
        'not-cleaned': {'container_cleanup': 'pending'},
        'wrong-builder': {'builder_image_sha256': 'unbound-tag'},
        'invalid-schema': {'schema': True},
    }
    if alteration in replacements:
        report.update(replacements[alteration])
    elif alteration in ('runtime-source', 'runner-source'):
        selected = (
            'lanrith/runtime/update/image_operation.py'
            if alteration == 'runtime-source'
            else 'scripts/qualify/credentials/qualify_credentials.py'
        )
        (project / selected).write_text('changed after qualification')
    elif alteration == 'missing-check':
        report['checks'].remove('native-loadcredential-unprivileged-reader')
    elif alteration == 'extra-input':
        report['implementation_sha256']['unreviewed.py'] = 'b' * 64
    elif alteration == 'missing-input':
        report['implementation_sha256'].pop('lanrith/contracts/credentials/credential_values.py')
    elif alteration == 'invalid-time':
        report.pop('assessed_at')
    else:
        raise AssertionError(alteration)


def _alter_directory_receipt(
    report: dict, project: Path, now: dt.datetime, alteration: str
) -> None:
    replacements = {
        'test-source': {'source_sha256': 'b' * 64},
        'stale': {'assessed_at': (now - dt.timedelta(hours=7)).isoformat()},
        'future': {'assessed_at': (now + dt.timedelta(seconds=1)).isoformat()},
        'external-network': {'external_network': True},
    }
    if alteration in replacements:
        report.update(replacements[alteration])
    elif alteration == 'runtime-source':
        (project / 'lanrith/runtime/directory/directory_runtime.py').write_text(
            'changed after qualification'
        )
    elif alteration == 'fixture-source':
        (project / 'tests/unit/runtime/directory/test_directory.py').write_text(
            'changed after qualification'
        )
    elif alteration == 'missing-check':
        report['checks'].remove('expired-certificate-rejection')
    elif alteration == 'extra-input':
        report['implementation_sha256']['unreviewed.py'] = 'b' * 64
    elif alteration == 'missing-input':
        report['implementation_sha256'].pop('lanrith/compiler/firewall/firewall.py')
    else:
        raise AssertionError(alteration)


def _alter_logs_receipt(logs: dict, project: Path, now: dt.datetime, alteration: str) -> None:
    replacements = {
        'binary': {'alloy_sha256': 'b' * 64},
        'test-source': {'source_sha256': 'b' * 64},
        'stale': {'assessed_at': (now - dt.timedelta(hours=7)).isoformat()},
        'no-overflow': {'overflow_records': 0},
        'no-delivery': {'delivered_batches': 0},
        'no-auth-failure': {'auth_rejection_failed_records': 0},
        'no-fresh-recovery': {'fresh_heartbeat_receipts': 1},
        'storage-limit': {'queue_physical_bytes': 161 * 1024 * 1024},
        'changed-capacity': {'queue_capacity_bytes': 65536},
        'no-local-rotation': {'local_output_files': 1},
        'local-storage-limit': {'local_output_bytes': 3 * 1024 * 1024 + 1},
        'no-local-failure': {'local_failed_records': 0},
        'local-count-type': {'local_failed_records': True},
    }
    if alteration in replacements:
        logs.update(replacements[alteration])
    elif alteration == 'runtime-source':
        (project / 'lanrith/runtime/logs/logs_runtime.py').write_text('changed after qualification')
    elif alteration == 'missing-check':
        logs['checks'].remove('own-journal-exclusion')
    elif alteration == 'local-source':
        (project / 'lanrith/compiler/extensions/extension_observations.py').write_text(
            'changed observation admission'
        )
    else:
        raise AssertionError(alteration)
