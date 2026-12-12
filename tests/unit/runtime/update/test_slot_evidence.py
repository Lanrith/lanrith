"""Exercise portable update admission and both recovery paths with real owner signatures."""

import hashlib
import os
import shutil
import tempfile
import unittest
import uuid
from contextlib import ExitStack, nullcontext
from pathlib import Path
from unittest.mock import patch

from lanrith.build import assembly
from lanrith.build.boot import boot_policy
from lanrith.build.media.media import command
from lanrith.build.release.signing import sign
from lanrith.contracts.release import fallback, image_contract, release
from lanrith.runtime.boot import trial
from lanrith.runtime.update import image_operation, slot_evidence, staging, steady_recovery, update
from tests.support.credentials.certificates import self_signed_rsa
from tests.support.network.intent import minimal

DISK = '/dev/fixture'
ESP = '7475c07b-f500-43bc-80f8-c892bb97e611'
STATE = '96aaad43-302e-4da5-b835-d8c1a993a15b'
DISK_ID = 'b532705f-973a-4d21-9c8e-01f7e05d069d'
COUNTED = 'lanrith_10+0-1.efi'


class PortableUpdateTests(unittest.TestCase):
    """Use files for the ESP and partition contents, substituting only privileged operations."""

    def setUp(self) -> None:
        """Create a single signed candidate and two possible accepted baselines."""
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.state = self.root / 'state'
        self.source = self.state / 'update-inbox/10'
        self.source.parent.mkdir(parents=True)
        self.state.chmod(0o700)
        self.esp = self.root / 'esp'
        self.linux = self.esp / 'EFI/Linux'
        self.linux.mkdir(parents=True)
        self.policy = self.root / 'installed.json'
        self.variables = self.root / 'variables'
        self.variables.mkdir()
        self.key, self.cert = self.root / 'key', self.root / 'cert'
        self_signed_rsa(self.key, self.cert, common_name='fixture')
        base = self.root / 'base'
        base.write_bytes(b'fixture')
        self.contract = boot_policy.contract(minimal(), base, self.cert, None, {})
        self.contract['recovery'] = {'mode': 'local-v1'}
        self.candidate = self.package(self.source, 10)
        self.digest = release.file_record(self.source / 'release.json')['sha256']
        self.rows = []
        self.isolate()

    def isolate(self) -> None:
        """Emulate root ownership and the systemd transfer without relaxing signed admission."""
        stat = Path.stat

        def owned(path: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            info = stat(path, follow_symlinks=follow_symlinks)
            if path in {self.policy, self.state} or self.state in path.parents:
                fields = list(info)
                fields[4] = 0
                return os.stat_result(fields)
            return info

        enter = self.stack.enter_context
        enter(patch.object(Path, 'stat', owned))
        enter(patch.object(Path, 'lstat', lambda path: owned(path, follow_symlinks=False)))
        enter(patch.object(Path, 'is_mount', return_value=True))
        enter(patch.object(os, 'geteuid', return_value=0))
        enter(patch.object(staging, 'UPDATE_DISK', self.root / 'device'))
        enter(patch.object(trial, 'VARIABLES', self.variables))
        enter(patch.object(update, 'geometry', return_value=self.rows))
        enter(patch.object(update, 'image_lock', return_value=nullcontext()))
        enter(patch.object(update, 'boot_esp', return_value=self.esp))
        enter(patch.object(update, 'writable_esp', return_value=nullcontext()))
        self.disk = enter(patch.object(update, 'root_disk', return_value=(DISK, {2, 3})))
        self.boot = enter(patch.object(update, 'select_boot_once'))
        self.commands = enter(patch.object(update, 'command', side_effect=self.command))
        self.default = enter(patch.object(update, 'default_entry', wraps=update.default_entry))
        enter(patch.object(update, 'require_default', side_effect=self.require_default))

    def require_default(self, path: Path) -> None:
        """Read the same persistent selector used during early recovery."""
        self.assertEqual(
            path.name, self.default(self.variables / ('LoaderEntryDefault' + trial.VENDOR))
        )

    def package(self, directory: Path, sequence: int) -> dict:
        """Sign real file contents under distinct owner deployment identities."""
        directory.mkdir(mode=0o700)
        prefix = f'lanrith_{sequence}'
        files = {'uki': prefix + '.efi'}
        for role in update.GUIDS:
            identifier = uuid.uuid5(uuid.UUID(STATE), prefix + role)
            files[role] = f'{prefix}_{identifier}.{role}.raw'
        for name in files.values():
            (directory / name).write_bytes(name.encode())
        manifest = release.unsigned_manifest(
            directory,
            identity=release.ManifestIdentity(
                purpose='update',
                version='0.1.0',
                sequence=sequence,
                configuration_sha256=hashlib.sha256(prefix.encode()).hexdigest(),
            ),
            files=files,
            image_contract=self.contract,
        )
        (directory / 'release.json').write_bytes(release.canonical(manifest))
        sign(directory, self.key)
        return manifest

    def row(self, kind: str, identifier: str, **attrs: object) -> dict:
        """Describe one partition of the same synthetic disk."""
        return {'type': kind, 'uuid': identifier, 'disk': DISK, 'disk_uuid': DISK_ID, **attrs}

    def installed(self, manifest: dict) -> dict:
        """Project a signed deployment into its installed policy."""
        slot = fallback.slot_identity(manifest)
        return {
            **manifest,
            'layout': 'ab-verity-v3',
            'state_partuuid': STATE,
            'state_directory': str(self.state),
            'update_image_id': 'lanrith',
            'uki_name': slot['uki_name'],
            'certificate': str(self.cert),
            'payload_limits': dict.fromkeys(release.ROLES['update'], 4096),
            'active_labels': {role: item['label'] for role, item in slot['partitions'].items()},
        }

    def variable(self, name: str, value: str) -> None:
        """Write a UTF-16 EFI variable including the attribute header."""
        (self.variables / (name + trial.VENDOR)).write_bytes(
            bytes(4) + (value + '\0').encode('utf-16-le')
        )

    def start(self, sequence: int) -> None:
        """Install a baseline and prepare empty inactive partitions."""
        old = self.root / str(sequence)
        self.previous = self.installed(self.package(old, sequence))
        self.policy.write_bytes(release.canonical(self.previous))
        self.accepted = self.linux / self.previous['uki_name']
        shutil.copyfile(old / self.accepted.name, self.accepted)
        slot_evidence.store(self.esp, old, 2)
        self.variable('LoaderEntryDefault', self.accepted.name)
        self.rows[:] = [
            self.row(slot_evidence.ESP_TYPE, ESP, number=1),
            self.row(slot_evidence.STATE_TYPE, STATE, number=8),
        ]
        parts = fallback.slot_identity(self.previous)['partitions']
        for number, role in enumerate(('root', 'verity', 'verity-sig'), 2):
            item = parts[role]
            self.rows.append(
                self.row(
                    update.GUIDS[role],
                    item['uuid'],
                    number=number,
                    size=4096,
                    label=item['label'],
                    mounted=False,
                    device=str(next(old.glob(f'*.{role}.raw'))),
                )
            )
            self.rows.append(
                self.row(
                    update.GUIDS[role],
                    str(uuid.uuid4()),
                    number=number + 3,
                    size=4096,
                    label='_empty',
                    mounted=False,
                    device=str(next(self.source.glob(f'*.{role}.raw'))),
                )
            )
        self.disk.return_value = (DISK, {2, 3})
        self.boot.reset_mock()

    def command(self, args: list, **_options: object) -> str:
        """Expose the selected UKI and mimic sysupdate's labels and counted image."""
        if args[0] == 'bootctl':
            return str(self.accepted)
        if str(args[0]).endswith('systemd-sysupdate'):
            slot = fallback.slot_identity(self.candidate)
            shutil.copyfile(self.source / slot['uki_name'], self.linux / COUNTED)
            for row in self.rows:
                if row.get('label') == '_empty':
                    item = next(
                        v for k, v in slot['partitions'].items() if update.GUIDS[k] == row['type']
                    )
                    row.update(label=item['label'], uuid=item['uuid'])
        return ''

    def stage(self) -> dict:
        """Stage the package, then publish the normal durable operation and boot variables."""
        result = staging.stage_locked(self.source, self.policy)
        self.boot.assert_called_once_with(self.linux / COUNTED)
        self.assertEqual(self.previous['deployment_sequence'], result['protected_sequence'])
        installed = self.installed(self.candidate)
        self.disk.return_value = (DISK, {5, 6})
        image_operation.save(
            installed,
            {
                'schema': 1,
                'phase': 'rebooting',
                'executor_id': 'b' * 32,
                'error': None,
                'digest': self.digest,
                'fallback': image_contract.installed_identity(self.previous),
                'candidate': image_contract.installed_identity(installed),
            },
        )
        self.variable('LoaderEntrySelected', installed['uki_name'])
        self.variable('LoaderBootCountPath', '\\EFI\\Linux\\' + COUNTED)
        self.variable('LoaderDevicePartUUID', ESP.upper())
        return installed

    @unittest.skipUnless(
        all(shutil.which(tool) for tool in ('sfdisk', 'mformat', 'mmd', 'mcopy')),
        'Requires the offline image builder tools.',
    )
    def test_factory_esp_signed_evidence(self) -> None:
        """Round-trip signed slot metadata through a real FAT filesystem in a disposable GPT."""
        metadata = self.root / 'mkosi.extra/usr/share/lanrith'
        metadata.mkdir(parents=True)
        shutil.copyfile(self.cert, metadata / 'owner.crt')
        installed = self.installed(self.candidate)
        (metadata / 'installed.json').write_bytes(release.canonical(installed))
        disk = self.root / 'lanrith_10.raw'
        with disk.open('xb') as raw:
            raw.truncate(64 * 1024**2)
        item = fallback.slot_identity(self.candidate)['partitions']['root']
        layout = (
            'label: gpt\n'
            f'start=2048,size=65536,type={slot_evidence.ESP_TYPE}\n'
            f'size=8192,type={update.GUIDS["root"]},uuid={item["uuid"]},name={item["label"]}\n'
        )
        command('sfdisk', disk, input_text=layout)
        image = str(disk) + '@@1048576'
        command('mformat', '-i', image, '-T', '65536', '::')
        command('mmd', '-i', image, '::/EFI')

        assembly.install_slot_evidence(self.root, disk, self.source, self.candidate)
        for name in fallback.slot_files(2).values():
            command('mcopy', '-i', image, '::/EFI/' + name, self.esp / 'EFI' / name)

        self.assertEqual(self.digest, slot_evidence.read_slot(self.esp, 2, installed).digest)
        (self.source / 'release.json.sig').write_bytes(b'untrusted')
        with self.assertRaises(release.ReleaseError):
            assembly.install_slot_evidence(self.root, disk, self.source, self.candidate)
        self.assertEqual(self.digest, slot_evidence.read_slot(self.esp, 2, installed).digest)

    def test_same_signed_package_from_two_slots(self) -> None:
        """Stage 7 to 10 and 9 to 10 and return each failure to its own verified default."""
        for sequence in (7, 9):
            with self.subTest(sequence=sequence):
                self.start(sequence)
                installed = self.stage()
                selected = trial.selection(installed)
                previous = trial.observe(installed, selected, DISK, self.esp)
                with patch.object(update, 'default_entry', return_value=self.accepted.name):
                    steady_recovery.runtime_fallback(installed)

                self.assertEqual(sequence, previous['sequence'])
                self.assertEqual(
                    self.digest, slot_evidence.read_slot(self.esp, 5, installed).digest
                )
                self.commands.assert_called_with(['systemctl', '--force', 'reboot'])

    def test_unverified_source_does_not_start_a_transfer(self) -> None:
        """Reject an invalid source signature before touching inactive storage."""
        self.start(7)
        (self.esp / 'EFI/lr002.sig').write_bytes(b'bad signature')

        with self.assertRaises(release.ReleaseError):
            staging.stage_locked(self.source, self.policy)

        self.boot.assert_not_called()
        self.assertFalse(any(call.args[0][0] == 'sfdisk' for call in self.commands.call_args_list))

    def test_owner_signature_for_another_machine_is_refused(self) -> None:
        """A real owner signature cannot authorize an update for another machine."""
        self.start(9)
        other = {**self.contract, 'machine_id': uuid.uuid4().hex}
        manifest = {**self.candidate, 'image_contract': other}
        (self.source / 'release.json').write_bytes(release.canonical(manifest))
        (self.source / 'release.json.sig').unlink()
        sign(self.source, self.key)

        with self.assertRaisesRegex(release.ReleaseError, 'another machine'):
            staging.stage_locked(self.source, self.policy)

        self.boot.assert_not_called()
        self.assertFalse((self.state / 'slot-fallback.json').exists())

    def test_mixed_recovery_contract_cannot_select_local_mode(self) -> None:
        """A legacy field cannot be smuggled into the local mode."""
        mixed = {'mode': 'local-v1', 'binding': {}}
        with self.assertRaisesRegex(release.ReleaseError, 'recovery contract'):
            image_contract.validate({**self.contract, 'recovery': mixed})

    def test_reject_different_disk_after_unlock(self) -> None:
        """The local operation binds fallback to the original disk even with matching files."""
        self.start(9)
        installed = self.stage()
        replacement = str(uuid.uuid4())
        for row in self.rows:
            row['disk_uuid'] = replacement
        with (
            patch.object(update, 'default_entry', return_value=self.accepted.name),
            self.assertRaisesRegex(release.ReleaseError, 'admitted operation'),
        ):
            steady_recovery.runtime_fallback(installed)
        self.assertFalse(any(call.args[0][-1] == 'reboot' for call in self.commands.call_args_list))

    def test_unrelated_efi_default_cannot_authorize_fallback(self) -> None:
        """Neither failure path may select a different entry just because its name is plausible."""
        self.start(9)
        installed = self.stage()
        self.variable('LoaderEntryDefault', 'lanrith_7.efi')

        with self.assertRaisesRegex(release.ReleaseError, 'root slot'):
            trial.observe(installed, trial.selection(installed), DISK, self.esp)
        with (
            patch.object(update, 'default_entry', return_value='lanrith_7.efi'),
            self.assertRaisesRegex(release.ReleaseError, 'selector'),
        ):
            steady_recovery.runtime_fallback(installed)

    def test_reject_changed_fallback_and_operation(self) -> None:
        """Reject a swapped state device, a corrupt previous slot and a pending override."""
        self.start(7)
        installed = self.stage()
        selected = trial.selection(installed)
        self.rows[1]['uuid'] = str(uuid.uuid4())
        with self.assertRaises(release.ReleaseError):
            trial.observe(installed, selected, DISK, self.esp)
        self.rows[1]['uuid'] = STATE
        (self.state / 'slot-fallback.json').write_bytes(b'{}')
        with (
            patch.object(update, 'default_entry', return_value=self.accepted.name),
            self.assertRaisesRegex(release.ReleaseError, 'admitted operation'),
        ):
            steady_recovery.runtime_fallback(installed)
        Path(self.rows[2]['device']).write_bytes(b'x' * 100)
        with self.assertRaisesRegex(release.ReleaseError, 'checksum'):
            trial.observe(installed, selected, DISK, self.esp)
        self.variable('LoaderEntryOneShot', 'other.efi')
        with self.assertRaisesRegex(release.ReleaseError, 'one-shot'):
            trial.selection(installed)
