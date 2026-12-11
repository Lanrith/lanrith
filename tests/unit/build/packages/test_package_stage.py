"""A same-run package handoff cannot change source identity or payload bytes."""

import hashlib
import io
import json
import stat
import tarfile
import tempfile
import unittest
from pathlib import Path

from lanrith.build.packages import package_stage
from lanrith.contracts.release.release import ReleaseError, canonical


class PackageStageTests(unittest.TestCase):
    """Check that staged packages retain their modes and builder evidence."""

    def fixture(self, root: Path) -> tuple:
        """Stage the compiler package and return the project and staged artifact paths."""
        project, work, output = root / 'project', root / 'compiler', root / 'output'
        project.mkdir()
        (project / 'build-inputs.json').write_text('synthetic pinned inputs')
        (work / 'packages').mkdir(parents=True)
        output.mkdir()
        for name in (
            'pam-rssh_1.2.3-2_amd64.deb',
            'alloy-beyla.scan',
            'alloy_1.0_amd64.deb',
            'example_2.0~rc1-1~bpo13+2_amd64.deb',
        ):
            (work / 'packages' / name).write_bytes(('synthetic ' + name).encode())
        (work / 'packages/pam-rssh_1.2.3-2_amd64.deb').chmod(0o755)
        for name in (
            'builder.tar',
            'build-cache.json',
            'custom-security.json',
            'package-checkpoint.json',
        ):
            (output / name).write_bytes(('synthetic ' + name).encode())
        builder = 'lanrith-mkosi:' + ('a' * 64)
        stage = package_stage.StageWorkspace(project, work, output)
        stage.write(builder, '0.1.0', 'b' * 40)
        return project, output / 'package-stage.tar.gz', builder

    def restore(self, root: Path, source: Path, project: Path, **kwargs: str) -> str:
        """Restore the staged package into a fresh native build workspace."""
        work, output = root / 'native', root / 'native-output'
        work.mkdir()
        output.mkdir()
        stage = package_stage.StageWorkspace(project, work, output)

        return stage.restore(
            source,
            kwargs.get('version', '0.1.0'),
            kwargs.get('commit', 'b' * 40),
        )

    def test_complete_handoff_preserves_packages_builder_evidence_and_file_modes(self) -> None:
        """Complete handoff preserves packages builder evidence and file modes."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project, source, builder = self.fixture(root)

            self.assertEqual(self.restore(root, source, project), builder)
            self.assertEqual(
                (root / 'native/packages/pam-rssh_1.2.3-2_amd64.deb').read_bytes(),
                b'synthetic pam-rssh_1.2.3-2_amd64.deb',
            )
            backport = root / 'native/packages/example_2.0~rc1-1~bpo13+2_amd64.deb'

            self.assertEqual(backport.read_bytes(), ('synthetic ' + backport.name).encode())
            self.assertEqual(
                stat.S_IMODE((root / 'native/packages/pam-rssh_1.2.3-2_amd64.deb').stat().st_mode),
                0o755,
            )
            self.assertEqual(
                (root / 'native-output/builder.tar').read_bytes(), b'synthetic builder.tar'
            )
            self.assertEqual(
                (root / 'native/custom-security.json').read_bytes(),
                b'synthetic custom-security.json',
            )

    def test_another_source_version_or_input_selection_is_rejected_before_import(self) -> None:
        """Another source version or input selection is rejected before import."""
        for alteration in ('source', 'version', 'inputs'):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                project, source, _ = self.fixture(root)
                if alteration == 'inputs':
                    (project / 'build-inputs.json').write_text('changed reviewed inputs')
                with self.assertRaises(ReleaseError):
                    self.restore(
                        root,
                        source,
                        project,
                        commit='c' * 40 if alteration == 'source' else 'b' * 40,
                        version='0.1.1' if alteration == 'version' else '0.1.0',
                    )
                self.assertFalse((root / 'native/packages').exists())
                self.assertFalse(any((root / 'native-output').iterdir()))

    def test_changed_extra_and_missing_payloads_cannot_reach_the_native_workspace(self) -> None:
        """Changed extra and missing payloads cannot reach the native workspace."""
        for alteration in ('changed', 'extra', 'missing', 'backup'):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                project, source, _ = self.fixture(root)
                with tarfile.open(source, 'r:gz') as stream:
                    files = {entry.name: stream.extractfile(entry).read() for entry in stream}
                if alteration == 'changed':
                    files['packages/alloy_1.0_amd64.deb'] = b'changed package'
                elif alteration == 'extra':
                    files['unselected.sh'] = b'unselected data'
                elif alteration == 'backup':
                    files['packages/checkpoint~1'] = b'backup'

                    metadata = json.loads(files['stage.json'])
                    metadata['files']['packages/checkpoint~1'] = {
                        'name': 'checkpoint~1',
                        'size': 6,
                        'sha256': hashlib.sha256(b'backup').hexdigest(),
                    }
                    files['stage.json'] = canonical(metadata)
                else:
                    del files['packages/alloy-beyla.scan']
                    metadata = json.loads(files['stage.json'])
                    del metadata['files']['packages/alloy-beyla.scan']
                    files['stage.json'] = canonical(metadata)
                with tarfile.open(source, 'w:gz', format=tarfile.USTAR_FORMAT) as stream:
                    for name, data in files.items():
                        entry = tarfile.TarInfo(name)
                        entry.size, entry.mode = len(data), 0o600
                        stream.addfile(entry, io.BytesIO(data))

                with self.assertRaises(ReleaseError):
                    self.restore(root, source, project)
                self.assertFalse((root / 'native/packages').exists())
                self.assertFalse(any((root / 'native-output').iterdir()))


if __name__ == '__main__':
    unittest.main()
