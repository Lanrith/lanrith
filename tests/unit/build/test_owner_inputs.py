"""Owner hardware and allocation sources stay bound across admission stages."""

import copy
import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from lanrith import cli
from lanrith.build import assembly as build
from lanrith.build import local, owner_inputs
from lanrith.compiler import render as config
from lanrith.compiler.hardware import hardware_config
from lanrith.contracts.release import release
from tests.support.credentials.certificates import self_signed_rsa

PROJECT = Path(__file__).resolve().parents[3]


def declaration() -> tuple:
    """Prepare normalized owner intent, target facts and retained translations."""
    value = config.load(PROJECT / 'examples/minimal.yaml')
    value['hardware']['interfaces']['core'] = {
        'name': 'port0',
        'owner': 'vpp',
        'state': 'down',
        'match': {'mac': '02:00:00:00:07:01'},
    }
    value['translation'] = {
        'nat64': {
            'enabled': True,
            'internet_pool': '10.244.0.0/20',
            'private_pool': '10.244.16.0/20',
        }
    }
    value['access']['rules'].append(
        {
            'action': 'allow',
            'from': {'network': 'home', 'addresses': 'fd42:1000:1000:10::42/128'},
            'to': 'uplink',
        }
    )
    facts = {
        'interfaces': [
            {
                'name': 'port0',
                'mac': '02:00:00:00:07:01',
                'pci': '0000:07:00.0',
                'driver': 'virtio-pci',
                'iommu_group': 6,
                'iommu_members': ['0000:07:00.0'],
            }
        ],
        'hugepages': {'page_size_mib': 2, 'pages': 1024},
    }
    allocations = {'fd42:1000:1000:10::42': '10.244.31.42'}
    return config.normalize(value), {'target_facts': facts, 'retained_allocations': allocations}


def write_inputs(owner: Path, options: dict[str, Path]) -> None:
    """Write the declared owner input files in canonical form."""
    for argument, name in owner_inputs.FILES.items():
        (owner / name).write_bytes(release.canonical(options[argument]))


class OwnerInputTests(unittest.TestCase):
    """Snapshot the reviewed bytes and modes of owner inputs into a private workspace."""

    def test_inline_owner_bindings_use_the_same_compilers(self) -> None:
        """Inline hardware and reservations preserve the compiled network and ownership files."""
        owner = Path(self.enterContext(tempfile.TemporaryDirectory()))
        value, options = declaration()
        old = config.render(value, **options)
        value['hardware']['facts'] = options['target_facts']
        value['translation']['nat64']['retained_allocations'] = options['retained_allocations']

        selected, files = owner_inputs.load(owner, value)
        compiled = config.render(value)

        self.assertEqual(selected, options)
        self.assertEqual(files, {})
        for name in old:
            if name != 'usr/share/lanrith/configuration.sha256':
                self.assertEqual(compiled[name], old[name], name)
        write_inputs(owner, options)
        with self.assertRaisesRegex(release.ReleaseError, 'duplicates an inline'):
            owner_inputs.load(owner, value)

    def snapshot_fixture(self, root: Path) -> tuple:
        """Create an owner snapshot with a nested file of known mode and digest."""
        owner = root / 'owner'
        (owner / 'nested').mkdir(parents=True)
        path = owner / 'nested/config.json'
        path.write_bytes(b'{"synthetic":true}\n')
        path.chmod(0o640)
        return owner, path, {'nested/config.json': {**release.file_record(path), 'mode': 0o640}}

    def test_snapshot_preserves_reviewed_bytes_and_mode_and_does_not_adopt_destinations(
        self,
    ) -> None:
        """Snapshot preserves reviewed bytes and mode and does not adopt destinations."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            owner, path, records = self.snapshot_fixture(root)
            destination = owner_inputs.snapshot(owner, root / 'snapshot', records)

            self.assertEqual((destination / 'nested/config.json').read_bytes(), path.read_bytes())
            self.assertEqual((destination / 'nested/config.json').stat().st_mode & 0o777, 0o640)
            with self.assertRaises(release.ReleaseError):
                owner_inputs.snapshot(owner, destination, records)
            self.assertEqual((destination / 'nested/config.json').read_bytes(), path.read_bytes())

    def test_snapshot_rejects_changed_bytes_or_mode_and_removes_its_own_partial_copy(self) -> None:
        """Snapshot rejects changed bytes or mode and removes its own partial copy."""
        for alteration in ('bytes', 'mode'):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)

                owner, path, records = self.snapshot_fixture(root)
                if alteration == 'bytes':
                    path.write_bytes(b'{"synthetic":null}\n')
                else:
                    path.chmod(0o600)
                with self.assertRaises(release.ReleaseError):
                    owner_inputs.snapshot(owner, root / 'snapshot', records)
                self.assertFalse((root / 'snapshot').exists())
                self.assertTrue(path.exists())

    def test_snapshot_rejects_linked_files_and_parents_even_when_the_bytes_match(self) -> None:
        """Snapshot rejects linked files and parents even when the bytes match."""
        for alteration in ('file-link', 'parent-link', 'hardlink'):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)

                owner, path, records = self.snapshot_fixture(root)
                original = path.read_bytes()
                if alteration == 'parent-link':
                    (owner / 'nested').rename(root / 'outside')
                    (owner / 'nested').symlink_to(root / 'outside', target_is_directory=True)
                else:
                    path.rename(root / 'outside-file')
                    if alteration == 'file-link':
                        path.symlink_to(root / 'outside-file')
                    else:
                        os.link(root / 'outside-file', path)
                with self.assertRaises((OSError, release.ReleaseError)):
                    owner_inputs.snapshot(owner, root / 'snapshot', records)
                self.assertFalse((root / 'snapshot').exists())
                self.assertEqual(path.read_bytes(), original)

    def test_snapshot_rejects_escaping_paths_and_invalid_record_identity(self) -> None:
        """Snapshot rejects escaping paths and invalid record identity."""
        for name, field, value in (
            ('../escape', None, None),
            ('/absolute', None, None),
            ('nested/config.json', 'name', 'different.json'),
            ('nested/config.json', 'mode', 0o4755),
            ('nested/config.json', 'size', -1),
        ):
            with self.subTest(name=name, field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)

                owner, _, records = self.snapshot_fixture(root)
                record = records['nested/config.json']
                if field:
                    record[field] = value
                with self.assertRaises(release.ReleaseError):
                    owner_inputs.snapshot(owner, root / 'snapshot', {name: record})
                self.assertFalse((root / 'snapshot').exists())

    def test_optional_files_preserve_the_small_router(self) -> None:
        """Optional files preserve the small router."""
        with tempfile.TemporaryDirectory() as temporary:
            value = config.load(PROJECT / 'examples/minimal.yaml')

            self.assertEqual(owner_inputs.load(Path(temporary), value), ({}, {}))

    def test_real_rendering_preserves_owner_selected_facts_and_source_map(self) -> None:
        """Real rendering preserves owner selected facts and source map."""
        value, expected = declaration()
        with tempfile.TemporaryDirectory() as temporary:
            owner = Path(temporary)
            write_inputs(owner, expected)
            options, records = owner_inputs.load(owner, value)

            self.assertEqual(options, expected)
            for name, record in records.items():
                raw = (owner / name).read_bytes()

                self.assertEqual(
                    record, {'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
                )
            files = config.render(value, **options)

            self.assertIn(
                'map 10.244.31.42 fd42:1000:1000:10::42\n', files['etc/tayga-nat64-internal.conf']
            )
            self.assertIn('0000:07:00.0', files['usr/share/lanrith/ownership.json'])
            self.assertTrue(set(records).isdisjoint(Path(name).name for name in files))

    def test_missing_hardware_evidence_and_disabled_translator_fail_admission(self) -> None:
        """Missing hardware evidence and disabled translator fail admission."""
        value, options = declaration()
        with tempfile.TemporaryDirectory() as temporary:
            owner = Path(temporary)

            with self.assertRaisesRegex(release.ReleaseError, 'verified VPP'):
                owner_inputs.load(owner, value)
            write_inputs(owner, options)
            value['translation']['nat64']['enabled'] = False

            with self.assertRaises(release.ReleaseError):
                owner_inputs.load(owner, value)

    def test_duplicate_nonfinite_and_nonobject_json_are_rejected(self) -> None:
        """Duplicate nonfinite and nonobject JSON are rejected."""
        with tempfile.TemporaryDirectory() as temporary:
            owner = Path(temporary)

            value = config.load(PROJECT / 'examples/minimal.yaml')
            path = owner / 'translation-allocations.json'
            for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'[]', b'{'):
                with self.subTest(raw=raw):
                    path.write_bytes(raw)

                    with self.assertRaises(release.ReleaseError):
                        owner_inputs.load(owner, value)

    def test_linked_shared_and_oversized_sources_are_rejected(self) -> None:
        """Linked shared and oversized sources are rejected."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            owner = root / 'owner'
            owner.mkdir()
            value = config.load(PROJECT / 'examples/minimal.yaml')
            source = root / 'source'
            source.write_bytes(b'{}\n')
            path = owner / 'translation-allocations.json'
            path.symlink_to(source)

            with self.assertRaises((OSError, release.ReleaseError)):
                owner_inputs.load(owner, value)
            path.unlink()
            os.link(source, path)

            with self.assertRaises(release.ReleaseError):
                owner_inputs.load(owner, value)
            path.unlink()
            path.write_bytes(b' ' * (1024 * 1024 + 1))

            with self.assertRaises(release.ReleaseError):
                owner_inputs.load(owner, value)

    def test_preflight_binds_sidecar_bytes_and_their_effective_meaning(self) -> None:
        """Preflight binds sidecar bytes and their effective meaning."""
        value, options = declaration()
        selection = {
            'files': {},
            'manifest_sha256': 'b' * 64,
            'source_commit': 'c' * 40,
            'builder': 'example.invalid/builder',
            'builder_digest': 'd' * 64,
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            owner = root / 'owner'
            (owner / 'trust').mkdir(parents=True)
            platform = root / 'platform'
            platform.mkdir()
            (owner / 'config.yaml').write_bytes(release.canonical(value))
            (owner / 'platform.lock').write_text('{}\n')
            key, certificate = root / 'disposable.key', owner / 'trust/boot.crt'
            self_signed_rsa(key, certificate, common_name='Disposable Owner Input Test')
            key.chmod(0o600)
            write_inputs(owner, options)
            with patch.object(local.trust, 'lock', return_value=selection):
                request = local.inputs(owner, platform, 1)

                self.assertEqual(
                    request['effective_configuration_sha256'],
                    config.effective_digest(
                        value,
                        {},
                        binding=config.BuildIdentityInputs(
                            boot_inputs={
                                'pcr_public_key_sha256': request['boot_inputs'][
                                    'pcr_public_key_sha256'
                                ]
                            },
                            **options,
                        ),
                    ),
                )
                for name, record in request['owner_inputs'].items():
                    self.assertEqual({k: request['files'][name][k] for k in record}, record)
                changed = copy.deepcopy(options)
                changed['retained_allocations']['fd42:1000:1000:10::42'] = '10.244.31.43'
                write_inputs(owner, changed)
                second = local.inputs(owner, platform, 1)

                self.assertNotEqual(request['owner_inputs'], second['owner_inputs'])
                self.assertNotEqual(
                    request['effective_configuration_sha256'],
                    second['effective_configuration_sha256'],
                )

    def test_build_cli_loads_both_reviewed_sources_before_real_assembly(self) -> None:
        """Read both reviewed owner sources before handing them to assembly."""
        value, options = declaration()
        value['hardware']['boot']['recovery_console'] = 'ttyS0'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'config.yaml').write_bytes(release.canonical(value))
            write_inputs(root, options)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-base')
            arguments = [
                'build',
                str(root / 'config.yaml'),
                '--qualification',
                '--base',
                str(base),
                '--initrd-base',
                str(base),
                '--workspace',
                str(root / 'assembly'),
                '--output',
                str(root / 'output'),
                '--version',
                '1.0.0',
                '--sequence',
                '9',
            ]
            for flag, name in (
                ('hardware-facts', 'hardware-facts.json'),
                ('translation-allocations', 'translation-allocations.json'),
            ):
                arguments += [
                    '--' + flag,
                    str(root / name),
                    '--' + flag + '-sha256',
                    hashlib.sha256((root / name).read_bytes()).hexdigest(),
                ]
            errors = io.StringIO()
            with (
                patch.object(
                    build,
                    'run',
                    side_effect=release.ReleaseError('Stop before native image creation.'),
                ) as native,
                redirect_stderr(errors),
            ):
                self.assertEqual(cli.main(arguments), 1)

            self.assertEqual(native.call_count, 1, errors.getvalue())
            self.assertIn('Stop before native image creation.', errors.getvalue())
            overlay = root / 'assembly/mkosi.extra'

            self.assertEqual(
                json.loads((overlay / 'usr/share/lanrith/ownership.json').read_bytes()),
                hardware_config.ownership_manifest(value, options['target_facts']),
            )
            self.assertIn(
                'map 10.244.31.42 fd42:1000:1000:10::42\n',
                (overlay / 'etc/tayga-nat64-internal.conf').read_text(),
            )
            self.assertFalse((root / 'assembly/RECOVERY-ASSEMBLY').exists())
