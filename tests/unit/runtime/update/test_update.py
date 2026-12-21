"""Protect active slots while allowing image/version naming to change."""

import copy
import json
import os
import platform
import stat
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

from lanrith.compiler.update import transfers as compiled_transfers
from lanrith.contracts.release import release
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.update import image_operation, staging, state_contract, update


class ContractAdmissionPortTests(unittest.TestCase):
    """Protect the active slot across legacy and explicitly qualified update transitions."""

    def test_missing_state_contracts_prevent_staging(self) -> None:
        """Both sides must declare their retained state formats."""
        with self.assertRaises(ReleaseError):
            state_contract.admit_update({}, {})

        with self.assertRaises(ReleaseError):
            state_contract.admit_update({}, {'image_contract': {}})
        with self.assertRaises(ReleaseError):
            state_contract.admit_update({'image_contract': {}}, {})

    def test_two_contracts_delegate_to_the_compatibility_gate(self) -> None:
        """Delegate the comparison of the two release contracts to the compatibility gate."""
        with patch('lanrith.runtime.update.state_contract.admission') as admission:
            installed = {'image_contract': {'synthetic': 'installed'}}
            candidate = {'synthetic': 'candidate'}
            state_contract.admit_update(installed, {'image_contract': candidate})
            admission.assert_called_once_with(installed, candidate)


class UpdatePlanTests(unittest.TestCase):
    """Require authenticated update planning before enabling any native transfer."""

    def test_no_static_transfer_definition_can_bypass_the_authenticated_planner(self) -> None:
        """No static transfer definition can bypass the authenticated planner."""
        definitions = (
            Path(__file__).resolve().parents[4] / 'mkosi/base/mkosi.extra/usr/lib/sysupdate.d'
        )

        self.assertFalse(definitions.exists() and any(definitions.glob('*.transfer')))

        generated = compiled_transfers.definitions('lanrith', 8)

        self.assertEqual(
            set(generated),
            {'51-verity-sig.transfer', '52-verity.transfer', '53-root.transfer', '59-uki.transfer'},
        )
        self.assertTrue(
            all(
                'MatchPattern=l_@v_' in generated[name]
                for name in generated
                if name != '59-uki.transfer'
            )
        )
        self.assertTrue(
            all(
                f'Path={compiled_transfers.UPDATE_DISK}\n' in text
                and 'ProtectVersion=8\n' in text
                and 'PathRelativeTo=explicit\n' in text
                for name, text in generated.items()
                if name != '59-uki.transfer'
            )
        )

    @unittest.skipUnless(os.geteuid() == 0, 'Requires root-owned metadata in the native builder.')
    def test_admission_directory_flush_failure_prevents_disk_staging(self) -> None:
        """Admission directory flush failure prevents disk staging."""

        def check_directory_flush(fail_at: str | None) -> None:
            with self.subTest(fail_at=fail_at), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                upload = base / 'upload'
                upload.mkdir()
                source = upload / '17'
                source.mkdir()
                files = {
                    role: 'synthetic.' + role for role in ('root', 'verity', 'verity-sig', 'uki')
                }
                for name in files.values():
                    (source / name).write_bytes(b'synthetic payload')
                manifest = release.unsigned_manifest(
                    source,
                    identity=release.ManifestIdentity(
                        purpose='update',
                        version='0.1.0',
                        sequence=17,
                        configuration_sha256='a' * 64,
                    ),
                    files=files,
                )
                (source / 'release.json').write_bytes(release.canonical(manifest))
                (source / 'release.json.sig').write_bytes(
                    b'synthetic signature; verifier tested separately'
                )
                policy = {
                    'upload_directory': str(upload),
                    'state_directory': str(base / 'state'),
                    'certificate': str(base / 'fixture.crt'),
                    'update_image_id': 'lanrith',
                    'deployment_sequence': 10,
                }
                installed = base / 'installed.json'
                installed.write_text(json.dumps(policy))
                esp = base / 'esp'
                esp.mkdir()
                inbox = base / 'state/update-inbox'
                destination = inbox / '17'
                directories = []
                fsync = os.fsync

                def flush(descriptor: int) -> None:
                    info = os.fstat(descriptor)
                    if stat.S_ISDIR(info.st_mode):
                        kind = 'parent' if info.st_ino == inbox.stat().st_ino else 'destination'
                        directories.append(kind)
                        if kind == fail_at:
                            raise OSError(5, 'synthetic directory writeback failure')
                    else:
                        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
                    fsync(descriptor)

                def staged(path: Path, installed_path: Path) -> dict:
                    self.assertEqual(directories, ['destination', 'parent'])
                    self.assertEqual(path, destination)
                    self.assertEqual(installed_path, installed)
                    self.assertEqual({p.name for p in inbox.iterdir()}, {'17'})
                    return {'result': 'staged'}

                with (
                    patch.object(update, 'boot_esp', return_value=esp),
                    patch.object(Path, 'is_mount', return_value=True),
                    patch.object(update, 'root_disk', return_value=('/dev/synthetic', {1, 2})),
                    patch.object(update, 'geometry', return_value=[]),
                    patch.object(update, 'plan', return_value=dict.fromkeys(files, 4096)),
                    patch.object(
                        staging.shutil, 'disk_usage', return_value=SimpleNamespace(free=1024**3)
                    ),
                    patch.object(staging, 'authenticated_manifest', return_value=manifest),
                    patch.object(staging, 'verify', return_value=manifest),
                    patch.object(state_contract, 'admit_update'),
                    patch('lanrith.runtime.update.image_operation.admission_lock'),
                    patch.object(update.os, 'fsync', side_effect=flush),
                    patch.object(image_operation, 'stage_locked', side_effect=staged) as stage,
                ):
                    if fail_at is None:
                        self.assertEqual(
                            image_operation.promote(source, installed), {'result': 'staged'}
                        )
                    else:
                        with self.assertRaises(OSError):
                            image_operation.promote(source, installed)
                        stage.assert_not_called()

        for fail_at in (None, 'destination', 'parent'):
            check_directory_flush(fail_at)

    @unittest.skipUnless(os.geteuid() == 0, 'Staging requires protected root-owned files.')
    def test_staging_rechecks_health_before_writing_a_slot(self) -> None:
        """Recheck health before staging writes to a slot."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'state/update-inbox/17'
            source.mkdir(parents=True, mode=0o700)
            installed = root / 'installed.json'
            name = 'lanrith_10.efi'
            installed.write_text(
                json.dumps({'state_directory': str(root / 'state'), 'uki_name': name})
            )

            def command(args: Sequence[str | Path], timeout: float | None = None) -> str:
                if args == ['bootctl', '--print-stub-path']:
                    return str(root / name)
                self.assertEqual(args, ['systemctl', 'start', 'lanrith-health.service'])
                self.assertGreater(timeout, 0)
                msg = 'fixture required listener unavailable'
                raise ReleaseError(msg)

            with (
                patch.object(update, 'command', command),
                patch.object(update, 'IMAGE_LOCK_DIR', root),
                patch.object(update, 'boot_esp', return_value=root),
                patch.object(update, 'accepted_boot', return_value=root / name),
                patch.object(update, 'require_default') as selector,
            ):
                with self.assertRaisesRegex(ReleaseError, 'required listener'):
                    image_operation.stage_locked(source, installed)
                selector.assert_not_called()

                self.assertTrue((root / 'lanrith-update.lock').is_file())

    def test_failed_boot_image_flush_cannot_select_a_candidate(self) -> None:
        """Failed boot image flush cannot select a candidate."""
        with tempfile.TemporaryDirectory() as temporary:
            entry = Path(temporary) / 'lanrith_10+3-0.efi'
            entry.write_bytes(b'synthetic pending image')

            def check_failed_flush(fail_at: int) -> None:
                count = 0

                def flush(_descriptor: int) -> None:
                    nonlocal count
                    count += 1
                    if count == fail_at:
                        raise OSError(5, 'synthetic writeback failure')

                with (
                    self.subTest(flush=fail_at),
                    patch.object(update.os, 'fsync', side_effect=flush),
                    patch.object(update, 'command') as command,
                ):
                    with self.assertRaises(OSError):
                        update.select_boot_once(entry)
                    command.assert_not_called()

            for fail_at in (1, 2):
                check_failed_flush(fail_at)

    def test_one_shot_resolves_the_admitted_file_and_checks_exact_firmware_readback(self) -> None:
        """One shot resolves the admitted file and checks exact firmware readback."""
        with tempfile.TemporaryDirectory() as temporary:
            entry = Path(temporary) / 'lanrith_10+3-0.efi'
            variable = Path(temporary) / 'variable'
            entry.write_bytes(b'synthetic pending image')
            fsync = os.fsync

            def check_efi_entry(identifier: str) -> None:
                flushed = []

                def flush(descriptor: int) -> None:
                    fsync(descriptor)
                    flushed.append(os.fstat(descriptor).st_ino)

                def select(arguments: Sequence[str | Path]) -> str | None:
                    self.assertEqual(flushed, [entry.stat().st_ino, entry.parent.stat().st_ino])
                    if arguments == ['bootctl', '--json=short', 'list']:
                        return json.dumps(
                            [
                                {
                                    'type': 'type2',
                                    'source': 'esp',
                                    'path': str(entry),
                                    'id': identifier,
                                }
                            ]
                        )
                    self.assertEqual(arguments, ['bootctl', 'set-oneshot', identifier])
                    variable.write_bytes(
                        b'\x07\x00\x00\x00' + (identifier + '\0').encode('utf-16-le')
                    )

                    return None

                with (
                    self.subTest(identifier=identifier),
                    patch.object(update.os, 'fsync', side_effect=flush),
                    patch.object(update, 'command', side_effect=select),
                ):
                    update.select_boot_once(entry, variable=variable)

            for identifier in ('lanrith_10.efi', entry.name):
                check_efi_entry(identifier)
            variable.write_bytes(b'\x07\x00\x00\x00' + ('lanrith_99.efi\0').encode('utf-16-le'))
            inventory = json.dumps(
                [{'type': 'type2', 'source': 'esp', 'path': str(entry), 'id': 'lanrith_10.efi'}]
            )

            with (
                patch.object(update, 'command', return_value=inventory),
                self.assertRaisesRegex(ReleaseError, 'one-shot entry'),
            ):
                update.select_boot_once(entry, variable=variable)

    def test_boot_inventory_cannot_select_a_foreign_or_ambiguous_image(self) -> None:
        """Boot inventory cannot select a foreign or ambiguous image."""
        with tempfile.TemporaryDirectory() as temporary:
            entry = Path(temporary) / 'lanrith_10+3-0.efi'
            entry.write_bytes(b'synthetic pending image')
            valid = {'type': 'type2', 'source': 'esp', 'path': str(entry), 'id': 'lanrith_10.efi'}
            invalid = [
                [],
                [valid, valid],
                [{**valid, 'id': 'lanrith_99.efi'}],
                [{**valid, 'path': str(entry.parent / 'other.efi')}],
                [{**valid, 'source': 'xbootldr'}],
                [{**valid, 'type': 'auto'}],
                {},
            ]
            for inventory in invalid:
                with (
                    self.subTest(inventory=inventory),
                    patch.object(update, 'command', return_value=json.dumps(inventory)) as command,
                ):
                    with self.assertRaises(ReleaseError):
                        update.select_boot_once(entry)
                    command.assert_called_once_with(['bootctl', '--json=short', 'list'])

    @unittest.skipUnless(
        Path('/usr/lib/systemd/systemd-sysupdate').is_file()
        and platform.freedesktop_os_release().get('ID') == 'debian'
        and platform.freedesktop_os_release().get('VERSION_ID') == '13',
        'Requires Debian 13 and its native updater for transfer parsing.',
    )
    def test_native_sysupdate_preserves_the_protected_slot(self) -> None:
        """Write a counted UKI and three inactive partitions on a disposable GPT file."""
        for sequence in (9, 12):
            with self.subTest(sequence=sequence):
                self._check_native_transfer(sequence)

    def _check_native_transfer(self, sequence: int) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            upload, esp, definitions = root / 'upload', root / 'esp', root / 'definitions'
            upload.mkdir()
            entries = esp / 'EFI/Linux'
            entries.mkdir(parents=True)
            definitions.mkdir()
            disk = root / 'disposable.raw'
            with disk.open('xb') as stream:
                stream.truncate(20 * 1024**2)
            roles = compiled_transfers.PARTITION_ROLES
            layout = ['label: gpt', 'unit: sectors', '']
            for index, role in enumerate(roles):
                for slot, label in enumerate(('l_8_' + role.replace('-', '_'), '_empty')):
                    start = (1 + 2 * index + slot) * 2048
                    layout.append(
                        f'start={start}, size=2048, type={update.GUIDS[role]}, name="{label}"'
                    )
            update.command(
                ['sfdisk', disk], input_data=bytearray(('\n'.join(layout) + '\n').encode())
            )
            before = json.loads(update.command(['sfdisk', '--json', disk]))['partitiontable']
            with disk.open('r+b') as stream:
                for part in before['partitions'][::2]:
                    stream.seek(part['start'] * 512)
                    stream.write(part['name'].encode())

            link = root / 'transfer-disk'
            link.symlink_to(disk)
            with patch.object(compiled_transfers, 'UPDATE_DISK', link):
                compiled = compiled_transfers.definitions('lanrith', 8)
            for name, contents in compiled.items():
                (definitions / name).write_text(contents)
                (definitions / name).chmod(0o444)
            for index, role in enumerate(roles, 1):
                (upload / f'lanrith_{sequence}_{UUID(int=index)}.{role}.raw').write_bytes(
                    role.encode() * 128
                )
            (entries / 'lanrith_8.efi').write_bytes(b'accepted')
            (upload / f'lanrith_{sequence}.efi').write_bytes(b'candidate')

            update.command(
                [
                    '/usr/lib/systemd/systemd-sysupdate',
                    '--definitions=' + str(definitions),
                    '--transfer-source=' + str(upload),
                    '--verify=no',
                    'update',
                    str(sequence),
                ],
                esp=esp,
            )

            after = json.loads(update.command(['sfdisk', '--json', disk]))['partitiontable']
            self.assertEqual(after['partitions'][::2], before['partitions'][::2])
            with disk.open('rb') as stream:
                for index, role in enumerate(roles):
                    old, new = after['partitions'][2 * index : 2 * index + 2]
                    stream.seek(old['start'] * 512)
                    self.assertEqual(stream.read(len(old['name'])), old['name'].encode())
                    self.assertEqual(new['name'], f'l_{sequence}_' + role.replace('-', '_'))
                    self.assertEqual(UUID(new['uuid']), UUID(int=index + 1))
                    stream.seek(new['start'] * 512)
                    payload = role.encode() * 128
                    self.assertEqual(stream.read(len(payload)), payload)
            self.assertEqual((entries / 'lanrith_8.efi').read_bytes(), b'accepted')
            self.assertEqual((entries / f'lanrith_{sequence}+3-0.efi').read_bytes(), b'candidate')
            self.assertEqual({p.name: p.read_text() for p in definitions.iterdir()}, compiled)

    def test_missing_command_reports_only_the_tool_name(self) -> None:
        """Report only the tool name when the command is missing."""
        with (
            patch.object(
                update.subprocess,
                'run',
                side_effect=FileNotFoundError(
                    2, 'sensitive exception detail', '/private/example-secret'
                ),
            ),
            self.assertRaisesRegex(
                ReleaseError, '^Update command could not start: systemd-sysupdate$'
            ),
        ):
            update.command(['/usr/lib/systemd/systemd-sysupdate', 'update', '10'])

    def test_timed_out_command_reports_only_the_tool_name(self) -> None:
        """Report only the tool name when command execution times out."""
        with (
            patch.object(
                update.subprocess,
                'run',
                side_effect=subprocess.TimeoutExpired(
                    ['/usr/lib/systemd/systemd-sysupdate', 'update', '/private/example-secret'],
                    30,
                    output='sensitive stdout',
                    stderr='sensitive stderr',
                ),
            ),
            self.assertRaisesRegex(ReleaseError, '^Update command timed out: systemd-sysupdate$'),
        ):
            update.command(
                ['/usr/lib/systemd/systemd-sysupdate', 'update', '/private/example-secret']
            )

    def test_root_resolver_rejects_a_different_block_source_or_filesystem(self) -> None:
        """Root resolver rejects a different block source or filesystem."""
        for mode, mounted in ((stat.S_IFREG, 18), (stat.S_IFBLK, 19)):
            with (
                self.subTest(mode=mode, mounted=mounted),
                patch.object(update, 'command', return_value='/dev/mapper/example'),
                patch.object(
                    os,
                    'stat',
                    side_effect=[
                        SimpleNamespace(st_mode=mode, st_rdev=18),
                        SimpleNamespace(st_dev=mounted),
                    ],
                ),
                self.assertRaisesRegex(ReleaseError, 'differs from the mounted root'),
            ):
                update.mounted_root_device('/sysroot')

    def test_inactive_partition_is_busy_when_a_child_mapping_is_mounted(self) -> None:
        """Inactive partition is busy when a child mapping is mounted."""
        device = {
            'name': '/dev/lanrith-test-disk2',
            'type': 'part',
            'pkname': '/dev/lanrith-test-disk',
            'partn': 2,
            'parttype': update.GUIDS['root'],
            'partlabel': '_empty',
            'partuuid': '12345678-abcd-5678-9abc-123456789abc',
            'size': 4096,
            'mountpoints': [None],
            'children': [
                {'name': '/dev/mapper/foreign', 'type': 'crypt', 'mountpoints': ['/mnt/foreign']}
            ],
        }
        table = {
            'label': 'gpt',
            'id': device['partuuid'],
            'device': '/dev/lanrith-test-disk',
            'unit': 'sectors',
            'sectorsize': 512,
            'partitions': [
                {
                    'node': device['name'],
                    'start': 2048,
                    'size': 8,
                    'type': device['parttype'],
                    'name': device['partlabel'],
                    'uuid': device['partuuid'],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as temporary:
            sysfs = Path(temporary)
            (sysfs / Path(device['name']).name).mkdir()
            (sysfs / Path(device['name']).name / 'partition').write_text('2\n')
            (sysfs / Path(device['name']).name / 'start').write_text('2048\n')
            with patch.object(
                update,
                'command',
                side_effect=[
                    json.dumps({'partitiontable': table}),
                    json.dumps({'blockdevices': [device]}),
                ],
            ):
                rows = update.geometry('/dev/lanrith-test-disk', sysfs=sysfs)

        self.assertTrue(rows[0]['mounted'])

    def test_partition_identity_comes_from_fresh_gpt_when_udev_metadata_is_stale(self) -> None:
        """Partition identity comes from fresh GPT when udev metadata is stale."""
        disk = '/dev/lanrith-test-disk'
        device = {
            'name': disk + '8',
            'type': 'part',
            'pkname': disk,
            'partn': None,
            'parttype': None,
            'partlabel': None,
            'partuuid': None,
            'size': 4096,
            'mountpoints': [None],
        }
        identity = '12345678-abcd-5678-9abc-123456789abc'
        part = {
            'node': device['name'],
            'start': 2048,
            'size': 8,
            'type': '4d21b016-b534-45c2-a9fb-5c16e091fd2d',
            'name': 'var',
            'uuid': identity,
        }
        table = {
            'label': 'gpt',
            'id': identity,
            'device': disk,
            'unit': 'sectors',
            'sectorsize': 512,
            'partitions': [part],
        }

        def observe(
            observed_table: dict, observed_device: dict, number: str = '8\n', start: str = '2048\n'
        ) -> list[dict]:
            with tempfile.TemporaryDirectory() as temporary:
                sysfs = Path(temporary)
                (sysfs / Path(device['name']).name).mkdir()
                (sysfs / Path(device['name']).name / 'partition').write_text(number)
                (sysfs / Path(device['name']).name / 'start').write_text(start)
                (sysfs / Path(device['name']).name / 'holders').mkdir()
                replies = [
                    json.dumps({'partitiontable': observed_table}),
                    json.dumps({'blockdevices': [observed_device]}),
                ]
                with (
                    patch.object(update, 'claimed', return_value=False),
                    patch.object(update.time, 'sleep'),
                    patch.object(update, 'command', side_effect=replies * 3),
                ):
                    return update.geometry(disk, sysfs=sysfs)

        rows = observe(table, device)

        self.assertEqual(
            (rows[0]['type'], rows[0]['label'], rows[0]['uuid']), (part['type'], 'var', identity)
        )
        self.assertEqual((rows[0]['number'], rows[0]['device']), (8, device['name']))
        self.assertEqual(
            observe(
                {
                    **table,
                    'partitions': [
                        {**part, 'type': part['type'].upper(), 'uuid': identity.upper()}
                    ],
                },
                device,
            ),
            rows,
        )
        for changed_table, changed_device in (
            ({**table, 'device': '/dev/foreign'}, device),
            ({**table, 'partitions': [part, part]}, device),
            (table, {**device, 'size': 2048}),
            (table, {**device, 'name': disk + '9'}),
            (table, {**device, 'pkname': '/dev/foreign'}),
        ):
            with (
                self.subTest(table=changed_table, device=changed_device),
                self.assertRaises(ReleaseError),
            ):
                observe(changed_table, changed_device)
        for sector in (512, 4096):
            logical = {
                **table,
                'sectorsize': sector,
                'partitions': [{**part, 'size': 4096 // sector}],
            }

            self.assertEqual(
                observe(logical, device, start=str(2048 * sector // 512))[0]['start_bytes'],
                2048 * sector,
            )
            with self.assertRaises(update.StaleExtentError):
                observe(logical, device, start=str(2048 * sector // 512 + 1))
        with (
            patch.object(
                update, '_geometry', side_effect=[update.StaleExtentError(), rows]
            ) as probe,
            patch.object(update.time, 'sleep') as sleep,
        ):
            self.assertEqual(update.geometry(disk), rows)
            self.assertEqual(probe.call_count, 2)
            sleep.assert_called_once()
        for number in ('', '0', '129', 'not-a-partition'):
            with self.subTest(number=number), self.assertRaises(ReleaseError):
                observe(table, device, number)

    def test_running_slot_must_be_the_explicitly_accepted_default(self) -> None:
        """Running slot must be the explicitly accepted default."""
        with tempfile.TemporaryDirectory() as temporary:
            variable = Path(temporary) / 'LoaderEntryDefault'
            accepted = Path('/efi/EFI/Linux/lanrith_41.efi')
            variable.write_bytes(bytes(4) + (accepted.name + '\0').encode('utf-16-le'))
            update.require_default(accepted, variable)
            for value in ('lanrith_40.efi', 'lanrith_41.efi\0extra', '', 'lanrith_41.efi\n'):
                variable.write_bytes(bytes(4) + (value + '\0').encode('utf-16-le'))

                with self.subTest(value=value), self.assertRaises(ReleaseError):
                    update.require_default(accepted, variable)

    def setUp(self) -> None:
        """Build the installed image, update manifest and partition inventory for slot selection."""
        self.installed = {
            'deployment_sequence': 8,
            'layout': 'ab-verity-v3',
            'payload_limits': dict.fromkeys((*update.PARTITION_ROLES, 'uki'), 4096),
            'active_labels': {role: 'current-' + role for role in update.PARTITION_ROLES},
        }
        self.manifest = {
            'purpose': 'update',
            'architecture': 'x86-64',
            'image_id': 'lanrith',
            'deployment_sequence': 9,
            'artifacts': [{'role': 'uki', 'name': 'lanrith_9.efi', 'size': 1024}],
        }
        self.partitions = []
        for index, role in enumerate(update.PARTITION_ROLES):
            uuid = f'20000000-0000-0000-0000-{index:012d}'
            self.manifest['artifacts'].append(
                {'role': role, 'name': f'lanrith_9_{uuid}.{role}.raw', 'size': 2048}
            )
            for active in (True, False):
                self.partitions.append(
                    {
                        'disk': '/dev/vda',
                        'number': index * 2 + (1 if active else 2),
                        'uuid': f'10000000-0000-0000-0000-{index * 2 + (1 if active else 2):012d}',
                        'type': update.GUIDS[role],
                        'label': 'current-' + role if active else 'previous-' + role,
                        'size': 4096,
                        'mounted': False,
                    }
                )

    def plan(self) -> dict:
        """Plan a fixture update against the selected disk and active partitions."""
        return update.plan(
            self.manifest,
            self.installed,
            self.partitions,
            target=update.DeploymentTarget(
                disk='/dev/vda', active_partitions={3, 5}, esp_available=64 * 1024 * 1024
            ),
        )

    def test_foreign_previous_labels_do_not_force_old_public_image_names(self) -> None:
        """Foreign previous labels do not force old public image names."""
        value = self.plan()

        self.assertEqual({item['number'] for item in value['partitions'].values()}, {2, 4, 6})
        self.assertEqual(value['uki'], 'lanrith_9.efi')

        transfers = compiled_transfers.definitions('lanrith', self.installed['deployment_sequence'])

        self.assertEqual(max(transfers), '59-uki.transfer')
        self.assertIn('TriesLeft=3', transfers['59-uki.transfer'])
        self.assertNotIn('current-', ''.join(transfers.values()))

    def test_upload_capacity_comes_from_real_slots_and_owner_policy(self) -> None:
        """Derive upload capacity from the actual slots and the owner's configured policy."""
        root = next(
            artifact for artifact in self.manifest['artifacts'] if artifact['role'] == 'root'
        )
        root['size'] = 3 * 1024**3
        for part in self.partitions:
            if part['type'] == update.GUIDS['root']:
                part['size'] = 4 * 1024**3
        limits = self.installed['payload_limits']
        limits['root'] = 4 * 1024**3

        self.plan()

        for role, limit in (('root', 2 * 1024**3), ('root', 5 * 1024**3), ('uki', 512)):
            with self.subTest(role=role, limit=limit):
                self.installed['payload_limits'] = {**limits, role: limit}

                with self.assertRaises(ReleaseError):
                    self.plan()

        del self.installed['payload_limits']
        with self.assertRaises(ReleaseError):
            self.plan()

    def test_ambiguous_mounted_small_or_foreign_disk_targets_are_rejected(self) -> None:
        """Ambiguous mounted small or foreign disk targets are rejected."""
        cases = (
            self.partitions.pop,
            lambda: self.partitions[1].update(mounted=True),
            lambda: self.partitions[1].update(size=1),
            lambda: self.partitions[1].update(disk='/dev/vdb'),
            lambda: self.partitions[1].update(label='current-verity-sig'),
            lambda: self.installed['active_labels'].update(root='previous-root'),
            lambda: self.manifest.update(deployment_sequence=8),
            lambda: self.manifest['artifacts'][0].update(name='other.efi'),
            lambda: self.manifest['artifacts'][1].update(
                name=f'lanrith_9_{self.partitions[0]["uuid"]}.verity-sig.raw'
            ),
        )
        for mutate in cases:
            partitions, manifest, installed = (
                copy.deepcopy(self.partitions),
                copy.deepcopy(self.manifest),
                copy.deepcopy(self.installed),
            )
            mutate()

            with self.subTest(mutation=mutate), self.assertRaises(ReleaseError):
                self.plan()
            self.partitions, self.manifest, self.installed = partitions, manifest, installed


if __name__ == '__main__':
    unittest.main()
