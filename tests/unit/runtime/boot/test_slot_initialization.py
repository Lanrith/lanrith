"""Slot availability, observation freshness and durable initialization boundaries."""

import copy
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from collections.abc import Sequence
from contextlib import ExitStack, redirect_stderr
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from lanrith.contracts.release import image_contract, release
from lanrith.runtime.update import image_operation, slot_state, staging, state_contract, update
from lanrith.runtime.update import operations as runtime
from tests.support.legacy import factory, legacy_slots


class Slots(unittest.TestCase):
    """Exercise A/B slot initialization, capacity checks and revalidation before staging."""

    def setUp(self) -> None:
        """Create synthetic slot devices, partition observations and an installed state contract."""
        resource = tempfile.TemporaryDirectory()
        self.addCleanup(resource.cleanup)
        self.directory = Path(resource.name)
        self.disk = '/dev/synthetic'
        self.active = {2, 3}
        self.policy = {
            'platform_version': '0.1.0',
            'image_id': 'router',
            'update_image_id': 'router',
            'deployment_sequence': 10,
            'configuration_sha256': 'f' * 64,
            'uki_name': 'router_10.efi',
            'operator': 'operator',
            'layout': 'ab-verity-v3',
            'certificate': '/fixture.crt',
            'boot': {'tpm': 'required'},
            'state_directory': str(self.directory / 'state'),
            'active_labels': {
                role: 'l_10_' + role.replace('-', '_') for role in update.PARTITION_ROLES
            },
            'payload_limits': dict.fromkeys((*update.PARTITION_ROLES, 'uki'), 8192),
        }
        self.rows = []
        self.manifest = {
            'purpose': 'update',
            'architecture': 'x86-64',
            'deployment_sequence': 11,
            'image_id': 'router',
            'artifacts': [{'role': 'uki', 'name': 'router_11.efi', 'size': 512}],
        }
        for n, role in enumerate(update.PARTITION_ROLES, 1):
            self.manifest['artifacts'].append(
                {'role': role, 'name': f'router_11_{self.uuid(30 + n)}.{role}.raw', 'size': 512}
            )
            for previous in (False, True):
                number = n + 3 * previous
                self.rows.append(
                    {
                        'number': number,
                        'size': 8192,
                        'mounted': False,
                        'type': update.GUIDS[role],
                        'disk': self.disk,
                        'disk_uuid': self.uuid(0),
                        'device': self.disk + str(number),
                        'start_bytes': number * 1024**2,
                        'uuid': self.uuid(number),
                        'label': '_empty' if previous else self.policy['active_labels'][role],
                    }
                )
        self.state = {
            'type': factory.VAR_GUID,
            'label': 'var',
            'device': self.disk + '7',
            'uuid': self.uuid(7),
            'disk_uuid': self.uuid(0),
        }
        self.rows.append(self.state)
        self.contract = {
            'schema': 1,
            'machine_id': '1' * 32,
            'state': {'dns': {'reads': ['v1'], 'writes': 'v1'}},
            'trust': {
                'generation': 1,
                'transition': 'steady',
                'authorities': dict.fromkeys(image_contract.AUTHORITIES, None),
            },
        }

    @staticmethod
    def uuid(number: int) -> str:
        """Derive a deterministic partition UUID from the fixture number."""
        return f'aa000000-0000-0000-0000-{number:012d}'

    def test_both_layouts_and_staging_budgets(self) -> None:
        """Check staging capacity for both supported slot layouts."""
        for label in ('_empty', 'previous'):
            for standby_role in update.PARTITION_ROLES:
                for problem in (None, 'short', 'busy', 'ambiguous'):
                    with self.subTest(label=label, role=standby_role, problem=problem):
                        rows = copy.deepcopy(self.rows)
                        for row in rows:
                            if row['label'] == '_empty':
                                row['label'] = label
                        target = next(
                            row
                            for row in rows
                            if row['type'] == update.GUIDS[standby_role] and row['label'] == label
                        )
                        if problem == 'short':
                            # Even a fitting payload cannot restore the signed layout.
                            target['size'] = 4096
                        elif problem == 'busy':
                            target['mounted'] = True
                        elif problem == 'ambiguous':
                            rows.remove(target)
                        report = factory.slot_report(self.policy, rows, self.active)

                        self.assertTrue(report['active_verified'])
                        self.assertEqual(report['standby']['available'], problem is None)
                        arguments = (self.manifest, self.policy, rows)
                        options = {
                            'disk': self.disk,
                            'active_partitions': self.active,
                            'esp_available': 1 << 30,
                        }
                        if problem:
                            self.assertEqual(report['standby'][problem], [standby_role])
                            with self.assertRaises(release.ReleaseError):
                                update.plan(*arguments, target=update.DeploymentTarget(**options))
                        else:
                            self.assertEqual(
                                len(
                                    update.plan(
                                        *arguments, target=update.DeploymentTarget(**options)
                                    )['partitions']
                                ),
                                3,
                            )
        self.rows[0]['size'] = 4096

        report = factory.slot_report(self.policy, self.rows, self.active)

        self.assertEqual(report['active_short'], ['verity-sig'])
        self.assertTrue(report['standby']['available'])
        with self.assertRaises(release.ReleaseError):
            factory.slot_report(self.policy, self.rows, {2, 4})

    @unittest.skipUnless(os.geteuid() == 0, 'protected native metadata')
    def test_locked_stage_rechecks_targets_before_write(self) -> None:
        """Recheck the locked target identities before writing the staged data."""
        root = self.directory
        source = root / 'state/update-inbox/11'
        source.mkdir(mode=0o700, parents=True)
        (root / 'state').chmod(0o700)
        self.policy['image_contract'] = self.contract
        self.manifest['image_contract'] = copy.deepcopy(self.contract)
        path = root / 'installed.json'
        path.write_bytes(release.canonical(self.policy))
        esp = root / 'esp'
        esp.mkdir()
        stable = esp / 'EFI/Linux' / self.policy['uki_name']
        stable.parent.mkdir(parents=True)
        stable.touch()
        with patch.object(runtime, 'BOOT_OBSERVATION', root / 'boot.json'):
            image_operation.save_accepted(self.policy)
            runtime.publish_boot(self.policy, stable, accepted=True)

            def check_changed_target(change: str) -> None:
                observed = copy.deepcopy(self.rows)
                observed[1][change] = True if change == 'mounted' else 1024

                def geometry(_disk: object) -> dict:
                    for name in (update.OPERATION_LOCK_NAME, 'lanrith-update.lock'):
                        with self.assertRaises(release.ReleaseError), update.image_lock(name):
                            pass
                    return next(views)

                views = iter([self.rows, observed])

                def command(args: Sequence[str | Path], **_kwargs: object) -> str:
                    if args == ['bootctl', '--print-stub-path']:
                        return str(stable)
                    self.assertEqual(args, ['systemctl', 'start', 'lanrith-health.service'])
                    return ''

                with (
                    self.subTest(change=change),
                    patch.object(update, 'IMAGE_LOCK_DIR', root),
                    patch.object(update, 'boot_esp', return_value=esp),
                    patch.object(update, 'command', command),
                    patch.object(update, 'require_default'),
                    patch.object(staging, 'verify', return_value=self.manifest),
                    patch.object(staging, 'recovery_admission'),
                    patch.object(update, 'root_disk', return_value=(self.disk, self.active)),
                    patch.object(update, 'geometry', geometry),
                    patch.object(Path, 'is_mount', return_value=True),
                    patch.object(update, 'writable_esp') as writable,
                    self.assertRaisesRegex(release.ReleaseError, 'changed before staging'),
                ):
                    try:
                        image_operation.stage(source, path)
                    finally:
                        writable.assert_not_called()

            for change in ('mounted', 'size', 'start_bytes'):
                check_changed_target(change)

    def _check_retained_state_rejections(self, path: Path, installed: dict) -> None:
        saved = path.read_bytes()
        installed['image_contract']['state']['dns'] = {'reads': ['v3'], 'writes': 'v3'}

        with self.assertRaisesRegex(release.ReleaseError, 'cannot read retained'):
            state_contract.remember(installed)
        self.assertEqual(path.read_bytes(), saved)
        installed['image_contract']['state'].pop('dns')
        self.directory.chmod(0o755)
        try:
            with self.assertRaisesRegex(release.ReleaseError, 'directory is unsafe'):
                state_contract.remember(installed)
        finally:
            self.directory.chmod(0o700)
        installed['image_contract']['machine_id'] = '2' * 32

        with self.assertRaisesRegex(release.ReleaseError, 'target differs'):
            state_contract.remember(installed)
        self.assertEqual(path.read_bytes(), saved)
        path.chmod(0o644)

        with self.assertRaisesRegex(release.ReleaseError, 'not protected'):
            state_contract.remember(installed)
        path.chmod(0o600)
        path.write_bytes(b'{}')

        with self.assertRaises(release.ReleaseError):
            state_contract.remember(installed)
        self.assertEqual(path.read_bytes(), b'{}')

    @unittest.skipUnless(os.geteuid() == 0, 'protected native metadata')
    def test_retained_commit_and_retries(self) -> None:
        """Retained commit and retries."""
        installed = {'image_contract': self.contract, 'state_directory': str(self.directory)}
        path = self.directory / 'state-contract.json'
        state_contract.remember(installed)
        original = path.stat()
        with (
            patch.object(slot_state, 'sync_directory') as flush,
            patch.object(slot_state, 'save') as save,
        ):
            state_contract.remember(installed)
            flush.assert_not_called()
            save.assert_not_called()

        self.assertEqual(path.stat().st_ino, original.st_ino)
        installed['image_contract'] = {
            **self.contract,
            'state': {'dhcp': {'writes': 'v2', 'reads': ['v2']}},
        }

        previous = path.read_bytes()

        with (
            patch.object(os, 'replace', side_effect=OSError('before rename')),
            self.assertRaises(OSError),
        ):
            state_contract.remember(installed)
        self.assertEqual(path.read_bytes(), previous)
        self.assertTrue((self.directory / '.state-contract.json.pending').exists())
        # The intent is synced first, then the published contract.
        with (
            patch.object(slot_state, 'sync_directory', side_effect=OSError('before rename')),
            self.assertRaises(OSError),
        ):
            state_contract.remember(installed)
        self.assertEqual(path.read_bytes(), previous)
        with (
            patch.object(slot_state, 'sync_directory', side_effect=[None, OSError('after rename')]),
            self.assertRaises(OSError),
        ):
            state_contract.remember(installed)
        self.assertEqual(set(json.loads(path.read_bytes())['state']), {'dhcp', 'dns'})
        inode = path.stat().st_ino
        with (
            patch.object(slot_state, 'save') as save,
            patch.object(slot_state, 'sync_directory', wraps=slot_state.sync_directory) as sync,
        ):
            state_contract.remember(installed)

            self.assertEqual(sync.call_count, 2)
            save.assert_not_called()

        self.assertEqual(path.stat().st_ino, inode)
        self.assertFalse((self.directory / '.state-contract.json.pending').exists())

        self._check_retained_state_rejections(path, installed)

    @unittest.skipUnless(os.geteuid() == 0, 'protected native metadata')
    def test_inert_rollback_preserves_policy_history_on_disk(self) -> None:
        """An inert rollback cannot remove the requirement for a history-aware reader."""
        enforcing = copy.deepcopy(self.contract)
        enforcing['state']['router_policy'] = {
            'reads': [image_contract.POLICY_INERT, image_contract.POLICY_HISTORY],
            'writes': image_contract.POLICY_HISTORY,
            'previous_image': 'd' * 64,
        }
        inert = copy.deepcopy(enforcing)
        policy = inert['state']['router_policy']
        policy['writes'] = image_contract.POLICY_INERT
        del policy['previous_image']
        installed = {'state_directory': str(self.directory), 'image_contract': enforcing}

        state_contract.remember(installed)
        installed['image_contract'] = inert
        state_contract.remember(installed)

        self.assertEqual(state_contract.retained(installed), enforcing)
        with self.assertRaisesRegex(release.ReleaseError, 'emergency disable'):
            state_contract.admission(installed, self.contract)
        self.assertEqual(state_contract.retained(installed), enforcing)

    def _check_health_freshness(self, health: Path) -> None:
        for changed in (
            {'boot_id': self.uuid(99)},
            {'configuration_sha256': 'a' * 64},
            {'checked_monotonic_ns': 0},
            {'checked_monotonic_ns': time.monotonic_ns() + 10**12},
        ):
            old = health.read_bytes()
            health.write_bytes(release.canonical({**json.loads(old), **changed}))

            with self.assertRaises(release.ReleaseError):
                legacy_slots.read_health(self.policy, max_age_seconds=1)
            health.write_bytes(old)
        latest = legacy_slots.read_health(self.policy, max_age_seconds=5)
        earlier = factory.slot_report(self.policy, self.rows, self.active)
        earlier['standby'] = {'available': True, 'short': [], 'busy': [], 'ambiguous': []}
        legacy_slots.write_health(self.policy, earlier, latest['checked_monotonic_ns'] - 1)

        self.assertEqual(legacy_slots.read_health(self.policy, max_age_seconds=5), latest)

    def _check_legacy_markers(self, path: Path) -> dict:
        for old in (
            b'{"schema":',
            b'',
            release.canonical({'schema': 1, 'disk': '/dev/oldname'}),
        ):
            path.write_bytes(old)
            if old.startswith(b'{"disk"'):
                self.assertEqual(legacy_slots.marker(path)['schema'], 1)
            factory.initialize(self.policy)
            valid = {'schema': 2, 'disk_uuid': self.uuid(0), 'state_partuuid': self.uuid(7)}

            self.assertEqual(legacy_slots.marker(path), valid)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        return valid

    def _check_health_write_failure(self, health: Path) -> None:
        health.unlink()
        warning = io.StringIO()
        with (
            patch.object(legacy_slots, 'write_health', side_effect=OSError('fixture')),
            redirect_stderr(warning),
        ):
            self.assertEqual(factory.initialize(self.policy), (self.state['device'], []))

        self.assertIn('Could not publish verified slot health', warning.getvalue())
        self.assertFalse(health.exists())

    def _check_marker_identity(self, path: Path, valid: dict, health: Path) -> None:
        path.write_bytes(release.canonical({**valid, 'disk_uuid': self.uuid(23)}))

        with self.assertRaisesRegex(release.ReleaseError, 'another disk'):
            factory.initialize(self.policy)
        path.unlink()
        path.symlink_to(health)

        with self.assertRaisesRegex(release.ReleaseError, 'Unsafe slot'):
            factory.initialize(self.policy)

    @unittest.skipUnless(os.geteuid() == 0, 'protected native metadata')
    def test_live_gates_and_legacy_marker_repair(self) -> None:
        """Enforce the live gates and repair the legacy initialization marker."""
        directory = Path(self.policy['state_directory'])
        directory.mkdir(mode=0o700)
        path = directory / 'slots-initialized'
        health = self.directory / 'run/slot-health.json'
        self.policy['tpm_policy'] = {}
        self.policy['image_contract'] = self.contract
        header = {'tokens': {}}
        calls = []

        def command(args: Sequence[str | Path]) -> str:
            calls.append(args[:2])
            if args[0] == 'findmnt':
                return '/dev/mapper/state'
            if args[:2] == ['cryptsetup', 'status']:
                return '  device: ' + self.state['device']
            return json.dumps(header) if 'luksDump' in args else ''

        with ExitStack() as checks:
            checks.enter_context(
                patch.object(factory, 'verified_root', return_value=(self.disk, self.active))
            )
            checks.enter_context(patch.object(factory, 'geometry', return_value=self.rows))
            checks.enter_context(patch.object(factory, 'command', command))
            checks.enter_context(patch.object(legacy_slots, 'HEALTH', health))
            tokens = checks.enter_context(patch.object(factory, 'state_tokens', return_value=[]))
            observation = checks.enter_context(
                patch('tests.support.legacy.early_unlock.observation')
            )
            path.write_bytes(b'{"schema":')
            path.chmod(0o600)

            self.assertIsNone(legacy_slots.marker(path))
            observation.side_effect = release.ReleaseError('missing PCR observation')

            with self.assertRaises(release.ReleaseError):
                factory.initialize(self.policy)
            self.assertEqual(path.read_bytes(), b'{"schema":')
            self.assertFalse(health.exists())
            observation.side_effect = None
            valid = self._check_legacy_markers(path)
            inode = path.stat().st_ino
            self.rows[1]['mounted'] = True
            factory.initialize(self.policy)

            self.assertEqual(path.stat().st_ino, inode)
            self.assertEqual(
                legacy_slots.read_health(self.policy, max_age_seconds=5)['standby']['busy'],
                ['verity-sig'],
            )
            self.assertEqual(tokens.call_count, 5)
            self.assertEqual(observation.call_count, 5)
            self.assertEqual(calls.count(['cryptsetup', 'luksDump']), 5)
            self._check_health_freshness(health)
            self._check_health_write_failure(health)
            self._check_marker_identity(path, valid, health)


if __name__ == '__main__':
    unittest.main()
