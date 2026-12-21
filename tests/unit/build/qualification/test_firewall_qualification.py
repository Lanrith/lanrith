"""Exact nft/library subjects and mandatory producer/consumer evidence."""

import copy
import datetime as dt
import importlib.util
import io
import json
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import tests.unit.build.qualification.test_admission as admission_tests
import tests.unit.build.qualification.test_qualification as qualification_tests
from lanrith.build.qualification import admission
from lanrith.build.qualification import firewall_qualification as gate
from lanrith.compiler.firewall import observations
from lanrith.contracts.release.release import ReleaseError, canonical, file_record
from tests.native.firewall import firewall_userspace
from tests.native.firewall.firewall_metadata_native import metadata_firewall_rules
from tests.support.firewall.firewall_fixture import report, sources

LIBRARY = 'usr/lib/x86_64-linux-gnu/libnftables.so.1.1.0'
NOW = admission_tests.NOW
spec = importlib.util.spec_from_file_location(
    'firewall_runner', Path(__file__).parents[4] / 'scripts/qualify/firewall/qualify_firewall.py'
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def archive(path: Path, *, alteration: str | None = None) -> None:
    """Create a synthetic base archive containing nft and its library."""
    with tarfile.open(path, 'w:gz', format=tarfile.PAX_FORMAT) as stream:
        for name in (gate.NFT, LIBRARY):
            data = ('synthetic target ' + name).encode()
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o755
            if (name == gate.NFT and alteration != 'library-mode') or (
                alteration == 'library-mode' and name == LIBRARY
            ):
                if alteration == 'duplicate':
                    stream.addfile(info, io.BytesIO(data))
                prefixes = {'alias': '././', 'absolute': '/', 'traversal': '../'}
                info.name = prefixes.get(alteration, '') + name
                if alteration == 'owner':
                    info.uid = 1000
                if alteration in ('mode', 'library-mode'):
                    info.mode = 0o777
                if alteration == 'link':
                    info.type, info.linkname, info.size = tarfile.LNKTYPE, 'other', 0
                if alteration == 'missing':
                    continue
            stream.addfile(info, io.BytesIO(data) if info.isfile() else None)


class FirewallArchiveTests(unittest.TestCase):
    """Verify the firewall binary and its library dependencies in the base archive."""

    def test_only_the_fixed_executable_is_extracted_and_all_library_bytes_are_bound(self) -> None:
        """Only the fixed executable is extracted and all library bytes are bound."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, destination = root / 'base.tar.gz', root / 'candidate'
            archive(path)
            destination.mkdir(mode=0o700)
            result = gate.subject(path, [LIBRARY], destination=destination)

            self.assertEqual(set(result), {gate.NFT, LIBRARY})
            self.assertEqual(result, gate.subject(path, [LIBRARY]))
            self.assertEqual([item.name for item in destination.iterdir()], ['nft'])
            self.assertEqual(file_record(destination / 'nft')['sha256'], result[gate.NFT])
            with self.assertRaises(ReleaseError):
                gate.subject(path, destination=destination)

    def test_explicit_library_extraction_uses_only_validated_fixed_targets(self) -> None:
        """Explicit library extraction uses only validated fixed targets."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path, destination = root / 'base.tar.gz', root / 'candidate'
            archive(path)
            destination.mkdir(mode=0o700)
            result = gate.subject(path, [LIBRARY], destination=destination, extract_libraries=True)

            self.assertEqual(
                {
                    str(item.relative_to(destination))
                    for item in destination.rglob('*')
                    if item.is_file()
                },
                {'nft', LIBRARY},
            )
            self.assertEqual(file_record(destination / LIBRARY)['sha256'], result[LIBRARY])
            self.assertEqual((destination / LIBRARY).stat().st_mode & 0o7777, 0o755)
            with self.assertRaises(ReleaseError):
                gate.subject(path, [LIBRARY], extract_libraries=True)
            with self.assertRaises(ReleaseError):
                gate.subject(path, [LIBRARY], destination=root, extract_libraries=1)

    def test_staged_libraries_reject_links_aliases_duplicates_and_unsafe_custody(self) -> None:
        """Staged libraries reject links aliases duplicates and unsafe custody."""
        for alteration in ('link', 'alias', 'duplicate', 'owner', 'mode', 'missing'):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                path = root / 'base.tar.gz'
                destination = root / 'candidate'
                destination.mkdir()
                with tarfile.open(path, 'w:gz') as stream:
                    for name in (gate.NFT, LIBRARY):
                        data = b'synthetic userspace'

                        info = tarfile.TarInfo(name)
                        info.size = len(data)
                        info.mode = 0o755
                        if name == LIBRARY:
                            if alteration == 'link':
                                info.type, info.linkname, info.size = (
                                    tarfile.SYMTYPE,
                                    '/etc/shadow',
                                    0,
                                )
                            if alteration == 'alias':
                                info.name = '././' + name
                            if alteration == 'duplicate':
                                stream.addfile(info, io.BytesIO(data))
                            if alteration == 'owner':
                                info.uid = 1000
                            if alteration == 'mode':
                                info.mode = 0o777
                            if alteration == 'missing':
                                continue
                        stream.addfile(info, io.BytesIO(data) if info.isfile() else None)

                with self.assertRaises(ReleaseError):
                    gate.subject(path, [LIBRARY], destination=destination, extract_libraries=True)

    def test_links_aliases_overlaps_and_unsafe_library_or_executable_metadata_fail(self) -> None:
        """Links aliases overlaps and unsafe library or executable metadata fail."""
        for alteration in (
            'duplicate',
            'alias',
            'absolute',
            'traversal',
            'owner',
            'mode',
            'link',
            'missing',
            'library-mode',
        ):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / 'base.tar.gz'
                archive(path, alteration=alteration)

                with self.assertRaises(ReleaseError):
                    gate.subject(path, [LIBRARY])

    def test_dependency_names_cannot_select_credentials_or_noncanonical_paths(self) -> None:
        """Dependency names cannot select credentials or noncanonical paths."""
        for name in (
            'etc/shadow',
            '/' + LIBRARY,
            'usr/lib/../private.so',
            'usr/lib//libx.so',
            'usr/lib/libx.so/../../secret',
            'usr/lib/keys.json',
            'usr/lib/libx.so\n',
            None,
        ):
            with self.subTest(name=name):
                self.assertFalse(gate.library_path(name))
        self.assertTrue(gate.library_path(LIBRARY))
        self.assertTrue(gate.library_path('usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1'))


class FirewallEvidenceTests(unittest.TestCase):
    """Require fresh firewall evidence for the exact image and implementation."""

    def test_qualification_covers_all_generated_observer_files(self) -> None:
        """Bind every generated observer file to the native qualification report."""
        with tempfile.TemporaryDirectory() as directory:
            _, baseline, instrumented = metadata_firewall_rules(Path(directory))
        observer = {'user': 'example-agent', 'uid': 1801, 'gid': 1801}

        files = observations.render(observer, baseline)

        self.assertEqual(files[observations.RULESET], instrumented)
        self.assertLessEqual(set(files), gate.ASSEMBLY)

    def test_producer_requires_current_complete_cleaned_and_exact_subject_evidence(self) -> None:
        """Producer requires current complete cleaned and exact subject evidence."""
        helper = qualification_tests.QualificationTests()
        for alteration in (
            'missing',
            'runtime-source',
            'test-source',
            'runner-source',
            'checks',
            'filesystem_sha256',
            'builder_libraries_sha256',
            'nft_sha256',
            'schema',
            'assessed_at',
            'container_cleanup',
        ):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                directory, project, now, _ = helper.fixture(Path(temporary))
                path = directory / 'firewall-qualification.json'
                value = json.loads(path.read_bytes())
                if alteration == 'missing':
                    path.unlink()
                elif alteration.endswith('-source'):
                    selected = {
                        'runtime-source': 'lanrith/runtime/observations/'
                        'firewall_observations_runtime.py',
                        'test-source': 'tests/native/firewall/firewall_service_native.py',
                        'runner-source': 'scripts/qualify/firewall/qualify_firewall.py',
                    }[alteration]
                    (project / selected).write_text('changed after native test')
                else:
                    value[alteration] = {
                        'checks': [],
                        'filesystem_sha256': 'a' * 64,
                        'builder_libraries_sha256': {},
                        'nft_sha256': 'a' * 64,
                        'schema': True,
                        'assessed_at': (now - dt.timedelta(hours=7)).isoformat(),
                        'container_cleanup': 'pending',
                    }[alteration]
                    path.write_bytes(canonical(value))
                with self.assertRaises((ReleaseError, OSError)):
                    qualification_tests.qualification.qualify(
                        directory, project, helper.hosted_environment(), now=now
                    )
                self.assertFalse((directory / 'qualification.json').exists())
                self.assertFalse(
                    json.loads((directory / 'security.json').read_bytes())['production_qualified']
                )

    def test_consumer_rejects_bad_claims_even_if_all_artifact_hashes_are_rebound(self) -> None:
        """Consumer rejects bad claims even if all artifact hashes are rebound."""
        helper = admission_tests.AdmissionTests()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            selection, record, security = helper.fixture(root)

            original = report(record['filesystem_sha256'], NOW)
            receiver = original['receiver']
            changes = [
                {'schema': True},
                {'checks': []},
                {'nft_sha256': 'a' * 64},
                {'builder_libraries_sha256': {}},
                {'base_userspace_sha256': {}},
                {'filesystem_sha256': 'a' * 64},
                {'source_sha256': {}},
                {'assembly_sha256': {}},
                {'container_cleanup': 'pending'},
                {'receiver': 'malformed'},
                {'receiver': {**receiver, 'uid': 0}},
                {
                    'receiver': {
                        **receiver,
                        'capabilities': {**receiver['capabilities'], 'CapPrm': '0000000000001000'},
                    }
                },
                {
                    'receiver': {
                        **receiver,
                        'capabilities': {**receiver['capabilities'], 'NoNewPrivs': '0'},
                    }
                },
                {'unconditional_forward_drops': 0},
                {'allowed_echoes': True},
                {'generated_service_tested': False},
                {'assessed_at': (NOW - dt.timedelta(hours=7)).isoformat()},
                {'assessed_at': (NOW + dt.timedelta(seconds=1)).isoformat()},
            ]
            for changed in changes:
                (root / 'firewall-qualification.json').write_bytes(
                    canonical({**copy.deepcopy(original), **changed})
                )
                helper.bind(root, selection, record, security)

                with self.subTest(fields=sorted(changed)), self.assertRaises(ReleaseError):
                    admission.assess(root, selection, NOW)


class FirewallStagingBoundaryTests(unittest.TestCase):
    """Reject firewall staging from outside the qualification namespace."""

    def test_system_staging_refuses_outer_namespaces_before_reading_or_writing_subjects(
        self,
    ) -> None:
        """Reject the outer namespaces before opening or writing the staged files."""
        env = {
            'LANRITH_FIXTURE_OUTER_NET': str(Path('/proc/self/ns/net').stat().st_ino),
            'LANRITH_FIXTURE_OUTER_MNT': str(Path('/proc/self/ns/mnt').stat().st_ino),
        }
        with (
            mock.patch.dict(os.environ, env),
            mock.patch.object(firewall_userspace.gate, 'subject') as subject,
        ):
            with self.assertRaises(ReleaseError):
                firewall_userspace.stage(Path('/not-a-subject'))
            subject.assert_not_called()


def _simulate_execution(
    base: Path, project: Path, stage: Path, expected: dict, failure: str | None
) -> SimpleNamespace:
    receipt = report(
        file_record(base)['sha256'],
        dt.datetime.now(dt.UTC),
        project,
    )
    receipt.update(
        nft_sha256=expected[gate.NFT],
        builder_libraries_sha256={LIBRARY: expected[LIBRARY]},
        base_userspace_sha256=expected,
    )
    if failure == 'incomplete':
        receipt['checks'] = []
    (stage / 'native.json').write_bytes(canonical(receipt))
    if failure == 'source':
        (project / 'lanrith/runtime/observations/firewall_metadata.py').write_text(
            'changed during execution'
        )
    if failure == 'base':
        base.write_bytes(b'changed during execution')
    if failure == 'native':
        msg = 'synthetic execution failure'
        raise ReleaseError(msg)
    return SimpleNamespace(returncode=0, stdout=b'')


class FirewallRunnerTests(unittest.TestCase):
    """Keep the firewall qualification isolated through execution and cleanup."""

    def fixture(self, root: Path, failure: str | None = None) -> tuple:
        """Prepare the firewall qualification project, base archive and simulated runner."""
        project = root / 'project'
        project.mkdir()
        sources(project)
        base = root / 'base.tar.gz'
        archive(base)
        expected = gate.subject(base, [LIBRARY])
        result, calls, stage = root / 'firewall-qualification.json', [], None

        def command(_runtime: str, *args: str | Path, **_kwargs: object) -> SimpleNamespace:
            nonlocal stage
            calls.append(args)
            if args[:2] == ('image', 'inspect'):
                return SimpleNamespace(returncode=0, stdout=('sha256:' + 'a' * 64 + '\n').encode())
            if args[0] == 'run':
                stage = Path(
                    next(
                        item.removesuffix(':/output') for item in args if item.endswith(':/output')
                    )
                )
                if failure in ('launch', 'wrong-label'):
                    msg = 'synthetic launch'
                    raise subprocess.TimeoutExpired(msg, 30)
                return SimpleNamespace(returncode=0, stdout=('c' * 64 + '\n').encode())
            if args[0] == 'exec':
                if args[-1] == 'basic.target':
                    return SimpleNamespace(returncode=0, stdout=b'')
                return _simulate_execution(base, project, stage, expected, failure)
            if args[0] == 'inspect':
                return SimpleNamespace(
                    returncode=0,
                    stdout=canonical(
                        {
                            'io.lanrith.firewall-gate': 'd' * 32
                            if failure == 'wrong-label'
                            else 'b' * 32
                        }
                    ),
                )
            if args[0] == 'rm':
                if failure == 'cleanup':
                    msg = 'synthetic cleanup failure'
                    raise ReleaseError(msg)
                self.assertFalse(result.exists())
                return SimpleNamespace(returncode=0, stdout=b'')
            raise AssertionError(args)

        return project, base, result, calls, command

    def test_success_publishes_after_cleanup_and_uses_no_network_or_mutable_builder_tag(
        self,
    ) -> None:
        """Success publishes after cleanup and uses no network or mutable builder tag."""
        for runtime in ('docker', 'podman'):
            with self.subTest(runtime=runtime), tempfile.TemporaryDirectory() as temporary:
                project, base, result, calls, command = self.fixture(Path(temporary))
                with (
                    mock.patch.object(runner, 'command', side_effect=command),
                    mock.patch.object(
                        runner.uuid, 'uuid4', return_value=SimpleNamespace(hex='b' * 32)
                    ),
                ):
                    value = runner.qualify(
                        project, 'synthetic:builder', base, result, runtime=runtime
                    )

                self.assertEqual(value['container_cleanup'], 'removed')
                self.assertEqual(value['builder_image_sha256'], 'a' * 64)

                invocation = next(args for args in calls if args[0] == 'run')

                self.assertEqual(
                    invocation[invocation.index('--label') + 1],
                    'io.lanrith.firewall-gate=' + 'b' * 32,
                )
                self.assertIn('--network=none', invocation)
                self.assertIn('sha256:' + 'a' * 64, invocation)
                self.assertFalse(
                    any(
                        root.name.startswith('.firewall-native-')
                        for root in Path(temporary).iterdir()
                    )
                )

    def test_failures_cannot_publish_a_passing_receipt_or_leave_owned_staging(self) -> None:
        """Failures cannot publish a passing receipt or leave owned staging."""
        for failure in (
            'native',
            'incomplete',
            'source',
            'base',
            'cleanup',
            'launch',
            'wrong-label',
        ):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                project, base, result, _calls, command = self.fixture(root, failure)

                with (
                    mock.patch.object(runner, 'command', side_effect=command),
                    mock.patch.object(
                        runner.uuid, 'uuid4', return_value=SimpleNamespace(hex='b' * 32)
                    ),
                    self.assertRaises((ReleaseError, subprocess.TimeoutExpired)),
                ):
                    runner.qualify(project, 'synthetic:builder', base, result, runtime='podman')
                self.assertFalse(result.exists())
                self.assertFalse(
                    any(item.name.startswith('.firewall-native-') for item in root.iterdir())
                )


if __name__ == '__main__':
    unittest.main()
