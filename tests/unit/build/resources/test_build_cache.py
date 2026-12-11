"""Authenticate cached image data before it reaches Docker."""

import hashlib
import io
import os
import subprocess
import tarfile
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from lanrith.build.resources import build_cache as cache
from lanrith.contracts.release.release import canonical, file_record


class BuildCacheTests(unittest.TestCase):
    """Verify a cached build's signature, subjects and source before import."""

    def setUp(self) -> None:
        """Isolate the cache environment and clear the inherited cache location."""
        self.enterContext(
            patch.object(cache, 'build_tool', side_effect=lambda name: f'/tool/{name}')
        )
        self.environment = patch.dict(os.environ)
        self.environment.start()
        os.environ.pop('LANRITH_BUILD_CACHE', None)
        self.addCleanup(self.environment.stop)

    def fixture(
        self,
        root: Path,
        *,
        member: str = 'images.tar',
        image_tag: str | None = None,
    ) -> tuple:
        """Stage a cache candidate with its image, archive and workflow metadata."""
        project, candidate, work = root / 'project', root / 'candidate', root / 'work'
        for name in (
            'scripts/build.py',
            'lanrith/build/resources/build_cache.py',
            'builders/probe/Containerfile',
            'builders/mkosi/go-toolchain.json',
            '.github/workflows/build-base.yml',
            'requirements.txt',
            'pyproject.toml',
            'build-inputs.json',
        ):
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('synthetic reviewed input: ' + name)
        candidate.mkdir()
        work.mkdir()
        tag = 'lanrith-mkosi:' + ('a' * 64)
        image = io.BytesIO()
        with tarfile.open(fileobj=image, mode='w', format=tarfile.USTAR_FORMAT) as stream:
            data = canonical([{'RepoTags': [image_tag or tag], 'Layers': []}])
            entry = tarfile.TarInfo('manifest.json')
            entry.size = len(data)
            stream.addfile(entry, io.BytesIO(data))
        with tarfile.open(
            candidate / 'cache.tar.gz', 'w:gz', format=tarfile.USTAR_FORMAT
        ) as stream:
            data = image.getvalue()
            entry = tarfile.TarInfo(member)
            entry.size = len(data)
            entry.mode = 0o600
            stream.addfile(entry, io.BytesIO(data))
        metadata = {
            'schema': 2,
            'source_commit': 'a' * 40,
            'key': cache.key(project),
            'payload': file_record(candidate / 'cache.tar.gz'),
            'images': {'mkosi': tag},
        }
        (candidate / 'cache.json').write_bytes(canonical(metadata))
        (candidate / 'cache.intoto.jsonl').write_text('synthetic provenance test fixture')
        tree = {
            'truncated': False,
            'tree': [
                {
                    'path': name,
                    'mode': '100644',
                    'type': 'blob',
                    'sha': hashlib.sha1(
                        b'blob ' + str(len(data)).encode() + b'\0' + data, usedforsecurity=False
                    ).hexdigest(),
                }
                for name, data in cache.producer_files(project).items()
            ],
        }
        tree['tree'].append(
            {
                'path': 'builders/mkosi/age-adapter',
                'mode': '040000',
                'type': 'tree',
                'sha': 'b' * 40,
            }
        )
        environment = {
            'GITHUB_ACTIONS': 'true',
            'RUNNER_ENVIRONMENT': 'github-hosted',
            'GITHUB_REPOSITORY': 'Lanrith/lanrith',
            'GITHUB_SHA': 'a' * 40,
            'GITHUB_REF': 'refs/heads/main',
            'LANRITH_REUSABLE_WORKFLOW_REPOSITORY': 'Lanrith/lanrith',
            'LANRITH_REUSABLE_WORKFLOW_SHA': 'a' * 40,
            'GITHUB_WORKFLOW_REF': 'Lanrith/lanrith/.github/workflows/release.yml@refs/heads/main',
        }
        return project, candidate, work, metadata, tree, environment

    def runner(
        self, tree: dict, calls: list, *, signature: int = 0
    ) -> Callable[..., CompletedProcess]:
        """Simulate cache verification and record the commands issued."""

        def run(argv: Sequence[str | Path], **_kwargs: object) -> CompletedProcess:
            calls.append(argv)
            if argv[:3] == ['/tool/gh', 'attestation', 'verify']:
                self.assertIn('--deny-self-hosted-runners', argv)
                self.assertEqual(argv[argv.index('--source-ref') + 1], 'refs/heads/main')
                self.assertEqual(argv[argv.index('--source-digest') + 1], 'a' * 40)
                self.assertEqual(argv[argv.index('--signer-digest') + 1], 'a' * 40)
                self.assertEqual(
                    argv[argv.index('--predicate-type') + 1], 'https://slsa.dev/provenance/v1'
                )
                return subprocess.CompletedProcess(argv, signature)
            if argv[:2] == ['/tool/gh', 'api']:
                return subprocess.CompletedProcess(argv, 0, canonical(tree))
            self.assertEqual(argv[:2], ['/tool/docker', 'load'])
            return subprocess.CompletedProcess(argv, 0)

        return run

    def test_signed_compatible_cache_is_imported_only_after_both_subjects_and_source_are_verified(
        self,
    ) -> None:
        """Signed compatible cache is imported only after both subjects and source are verified."""
        with tempfile.TemporaryDirectory() as temporary:
            project, candidate, work, metadata, tree, environment = self.fixture(Path(temporary))
            calls = []
            with patch.object(cache.subprocess, 'run', side_effect=self.runner(tree, calls)):
                result = cache.initialize(project, work, candidate, environment)

            self.assertEqual(result['status'], 'verified')
            self.assertEqual(
                [argv[:2] for argv in calls],
                [
                    ['/tool/gh', 'attestation'],
                    ['/tool/gh', 'attestation'],
                    ['/tool/gh', 'api'],
                    ['/tool/docker', 'load'],
                ],
            )
            self.assertIn(metadata['images']['mkosi'], cache.image_arguments('mkosi'))
            self.assertTrue(cache.reuse_image('mkosi', metadata['images']['mkosi']))
            self.assertFalse(cache.reuse_image('mkosi', 'lanrith-mkosi:' + ('f' * 64)))

    def test_corruption_and_bad_signature_never_reach_docker(self) -> None:
        """Corruption and bad signature never reach docker."""
        for alteration in (
            'payload',
            'signature',
            'producer',
            'mkosi-toolchain',
            'truncated-tree',
            'added-producer',
            'added-root-module',
            'missing-bundle',
        ):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                project, candidate, work, _, tree, environment = self.fixture(Path(temporary))
                if alteration == 'payload':
                    with (candidate / 'cache.tar.gz').open('ab') as stream:
                        stream.write(b'tampering')
                elif alteration == 'producer':
                    tree['tree'][0]['sha'] = 'f' * 40
                elif alteration == 'mkosi-toolchain':
                    (project / 'builders/mkosi/go-toolchain.json').write_text(
                        'changed source selection'
                    )
                elif alteration == 'truncated-tree':
                    tree['truncated'] = True
                elif alteration in ('added-producer', 'added-root-module'):
                    tree['tree'].append(
                        {
                            'path': 'scripts/hidden.py'
                            if alteration == 'added-producer'
                            else 'subprocess.py',
                            'sha': 'f' * 40,
                            'type': 'blob',
                            'mode': '100644',
                        }
                    )
                elif alteration == 'missing-bundle':
                    (candidate / 'cache.intoto.jsonl').unlink()
                calls = []
                with patch.object(
                    cache.subprocess,
                    'run',
                    side_effect=self.runner(
                        tree, calls, signature=1 if alteration == 'signature' else 0
                    ),
                ):
                    result = cache.initialize(project, work, candidate, environment)

                self.assertEqual(result['status'], 'rejected')
                self.assertFalse(any(argv[0] == '/tool/docker' for argv in calls))
                self.assertNotIn('--cache-from', cache.image_arguments('mkosi'))
                self.assertFalse((work / 'build-cache/incoming').exists())

    def test_signed_but_unsafe_payloads_and_base_image_replacement_are_rejected(self) -> None:
        """Signed but unsafe payloads and base image replacement are rejected."""
        for member, tag in (
            ('../escaped', None),
            ('scripts/execute.py', None),
            ('images.tar', 'debian:trixie'),
        ):
            with self.subTest(member=member, tag=tag), tempfile.TemporaryDirectory() as temporary:
                project, candidate, work, _, tree, environment = self.fixture(
                    Path(temporary), member=member, image_tag=tag
                )
                calls = []
                with patch.object(cache.subprocess, 'run', side_effect=self.runner(tree, calls)):
                    self.assertEqual(
                        cache.initialize(project, work, candidate, environment)['status'],
                        'rejected',
                    )

                self.assertFalse(any(argv[0] == '/tool/docker' for argv in calls))
                self.assertFalse((work / 'build-cache/escaped').exists())

    def test_cache_miss_and_service_failure_leave_a_clean_build_available(self) -> None:
        """Keep clean builds available after a cache miss or cache service failure."""
        for failure in (False, True):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                project, candidate, work, _, _, environment = self.fixture(Path(temporary))
                with patch.object(
                    cache.subprocess, 'run', side_effect=subprocess.TimeoutExpired('gh', 60)
                ):
                    result = cache.initialize(
                        project, work, candidate if failure else None, environment
                    )

                self.assertEqual(result['status'], 'rejected' if failure else 'miss')
                cache.record_image('mkosi', 'lanrith-mkosi:' + ('b' * 64))

                self.assertNotIn('--cache-from', cache.image_arguments('mkosi'))

    def test_only_main_can_offer_a_cache_to_the_signing_job(self) -> None:
        """Only main can offer a cache to the signing job."""
        with tempfile.TemporaryDirectory() as temporary:
            project, _, work, _, _, environment = self.fixture(Path(temporary))
            environment['GITHUB_REF'] = 'refs/pull/1/merge'
            environment['GITHUB_WORKFLOW_REF'] = (
                'Lanrith/lanrith/.github/workflows/package-check.yml@refs/pull/1/merge'
            )
            cache.initialize(project, work, None, environment)
            with patch.object(cache.subprocess, 'run') as command:
                self.assertFalse(cache.export(work / 'export', environment))
            command.assert_not_called()

            self.assertFalse((work / 'export').exists())

    def test_export_failure_is_optional_and_cannot_emit_a_cache_ready_output(self) -> None:
        """Export failure is optional and cannot emit a cache ready output."""
        with tempfile.TemporaryDirectory() as temporary:
            project, _, work, _, _, environment = self.fixture(Path(temporary))
            cache.initialize(project, work, None, environment)
            outputs = work / 'outputs'
            environment['GITHUB_OUTPUT'] = str(outputs)
            with patch.object(
                cache.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, 'docker')
            ):
                self.assertFalse(cache.export(work / 'export', environment))

            self.assertFalse(outputs.exists())
            self.assertFalse((work / 'export').exists())

    def test_export_round_trip_retains_only_public_acceleration_data(self) -> None:
        """Export round trip retains only public acceleration data."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project, candidate, work, metadata, tree, environment = self.fixture(root)
            with tarfile.open(candidate / 'cache.tar.gz', 'r:gz') as stream:
                image_data = stream.extractfile('images.tar').read()
            cache.initialize(project, work, None, environment)
            cache.record_image('mkosi', metadata['images']['mkosi'])

            def save(argv: Sequence[str | Path], **_: object) -> CompletedProcess:
                self.assertEqual(argv[:3], ['/tool/docker', 'save', '--output'])
                Path(argv[3]).write_bytes(image_data)
                return subprocess.CompletedProcess(argv, 0)

            environment['GITHUB_OUTPUT'] = str(work / 'github-output')
            exported = root / 'export'
            with (
                patch.object(cache.subprocess, 'run', side_effect=save),
                patch.object(
                    cache.shutil, 'disk_usage', return_value=unittest.mock.Mock(free=64 * 1024**3)
                ),
            ):
                seal = cache.export(exported, environment)

                self.assertTrue(seal)

            self.assertEqual({p.name for p in exported.iterdir()}, {'cache.json', 'cache.tar.gz'})
            self.assertFalse((work / 'github-output').exists())
            self.assertTrue(cache.offer(exported, seal, environment))
            self.assertIn('cache-ready=true\n', (work / 'github-output').read_text())
            (exported / 'cache.intoto.jsonl').write_text('synthetic independently signed cache')
            next_work = root / 'next-build'
            next_work.mkdir()
            calls = []
            with patch.object(cache.subprocess, 'run', side_effect=self.runner(tree, calls)):
                self.assertEqual(
                    cache.initialize(project, next_work, exported, environment)['status'],
                    'verified',
                )
            self.assertTrue(cache.reuse_image('mkosi', metadata['images']['mkosi']))

    def test_qualification_cannot_offer_modified_or_extra_cache_data(self) -> None:
        """Qualification cannot offer modified or extra cache data."""
        for alteration in ('changed', 'extra'):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                root.joinpath('cache.json').write_bytes(b'synthetic metadata')
                root.joinpath('cache.tar.gz').write_bytes(b'synthetic payload')
                seal = {
                    'key': cache.PREFIX + 'a' * 64,
                    'files': {
                        name: file_record(root / name) for name in ('cache.json', 'cache.tar.gz')
                    },
                }
                if alteration == 'changed':
                    root.joinpath('cache.tar.gz').write_bytes(b'modified by a later stage')
                else:
                    root.joinpath('unselected').write_bytes(b'unselected data')
                outputs = root / 'outputs'

                with self.assertRaises(ValueError):
                    cache.offer(root, seal, {'GITHUB_OUTPUT': str(outputs)})
                self.assertFalse(outputs.exists())
