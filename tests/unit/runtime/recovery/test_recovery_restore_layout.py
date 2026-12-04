"""Conservative LUKS2 restore-boundary observation, with no write authority."""

import fcntl
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from copy import deepcopy
from pathlib import Path
from subprocess import CompletedProcess
from typing import Unpack
from unittest.mock import patch

from lanrith.contracts.process import RunOptions
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.recovery import (
    recovery_backup_verity as verity,
)
from lanrith.runtime.recovery import (
    recovery_restore_layout as layout,
)
from tests.support.recovery import luks


class RestoreLayoutTests(unittest.TestCase):
    """Inspect the attached LUKS2 layout before considering it a restore candidate."""

    def setUp(self) -> None:
        """Build a synthetic restore layout and its expected volume bindings."""
        self.value = {
            'keyslots': {'0': {}},
            'tokens': {},
            'digests': {'0': {}},
            'config': {'json_size': '12288', 'keyslots_size': '16744448'},
            'segments': {
                '0': {
                    'type': 'crypt',
                    'offset': '16777216',
                    'size': 'dynamic',
                    'iv_tweak': '0',
                    'encryption': 'aes-xts-plain64',
                    'sector_size': 4096,
                }
            },
        }

    def test_common_attached_layout_only_reports_observation(self) -> None:
        """Report the observed attached layout without changing it."""
        result = layout.observe(self.value, 64 * 1024 * 1024)

        self.assertEqual(result['data_offset'], 16 * 1024 * 1024)
        self.assertFalse(result['header_authenticated'])
        self.assertFalse(result['authorized_to_restore'])

    def test_reencryption_integrity_multiple_segments_and_detached_headers_are_denied(self) -> None:
        """Reencryption integrity multiple segments and detached headers are denied."""
        cases = []
        value = deepcopy(self.value)
        value['config']['requirements'] = ['offline-reencrypt']
        cases.append(value)
        value = deepcopy(self.value)
        value['segments']['1'] = deepcopy(value['segments']['0'])
        cases.append(value)
        value = deepcopy(self.value)
        value['segments']['0']['integrity'] = {'type': 'journal'}
        cases.append(value)
        value = deepcopy(self.value)
        value['segments']['0']['offset'] = '0'
        cases.append(value)
        value = deepcopy(self.value)
        value['segments']['0']['size'] = '1048576'
        cases.append(value)
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ReleaseError):
                layout.observe(value, 64 * 1024 * 1024)

    def test_noncanonical_and_unsafe_geometry_is_denied(self) -> None:
        """Noncanonical and unsafe geometry is denied."""
        cases = [
            ('offset', '016777216'),
            ('offset', '16777217'),
            ('offset', '268435968'),
            ('iv_tweak', '-1'),
            ('sector_size', True),
            ('encryption', 'bad/command'),
        ]
        for key, value in cases:
            altered = deepcopy(self.value)
            altered['segments']['0'][key] = value

            with self.subTest(key=key, value=value), self.assertRaises(ReleaseError):
                layout.observe(altered, 512 * 1024 * 1024)
        for config in ({'json_size': '1'}, {'keyslots_size': '0'}, {'keyslots_size': '16744449'}):
            altered = deepcopy(self.value)
            altered['config'].update(config)

            with self.subTest(config=config), self.assertRaises(ReleaseError):
                layout.observe(altered, 64 * 1024 * 1024)
        with self.assertRaises(ReleaseError):
            layout.observe(self.value, 16 * 1024 * 1024)

    @unittest.skipUnless(
        luks.CRYPTSETUP,
        'cryptsetup is unavailable',
    )
    def test_cryptsetup_synthetic_regular_file_metadata(self) -> None:
        """Read LUKS metadata from a synthetic regular file with cryptsetup."""
        with tempfile.TemporaryDirectory(prefix='lanrith-layout-test-') as temporary:
            target = Path(temporary) / 'synthetic-luks'
            with target.open('xb') as stream:
                stream.truncate(64 * 1024 * 1024)
            luks.cryptsetup(
                'luksFormat',
                '--batch-mode',
                '--type=luks2',
                '--pbkdf=pbkdf2',
                '--pbkdf-force-iterations=1000',
                '--key-file=-',
                str(target),
                data=b'synthetic-fixture-key',
                timeout=120,
            )
            result = luks.cryptsetup('luksDump', '--dump-json-metadata', str(target))
            observed = layout.observe(json.loads(result.stdout), target.stat().st_size)

            self.assertGreater(observed['data_offset'], 0)
            self.assertFalse(observed['authorized_to_restore'])
            target.chmod(0o600)
            volume_uuid = luks.cryptsetup('luksUUID', str(target)).stdout.decode().strip()
            digest = hashlib.sha256(target.read_bytes()).digest()
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
            real_run = subprocess.run

            def checked_run(
                *args: Sequence[str | Path], **kwargs: Unpack[RunOptions]
            ) -> CompletedProcess:
                sealed = kwargs['pass_fds'][0]
                required = (
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
                )
                self.assertEqual(fcntl.fcntl(sealed, fcntl.F_GET_SEALS) & required, required)
                return real_run(*args, **kwargs)

            try:
                with (
                    patch.object(verity, 'measure', return_value=bytes.fromhex('ab' * 32)),
                    patch.object(subprocess, 'run', side_effect=checked_run),
                ):
                    snapshot = layout.inspect_pinned(
                        fd, expected_uuid=volume_uuid, expected_measurement=bytes.fromhex('ab' * 32)
                    )

                    self.assertEqual(snapshot['data_offset'], observed['data_offset'])
                    self.assertFalse(snapshot['authorized_to_restore'])
                    with self.assertRaises(ReleaseError):
                        layout.inspect_pinned(
                            fd,
                            expected_uuid='12345678-1234-1234-1234-123456789abc',
                            expected_measurement=bytes.fromhex('ab' * 32),
                        )

                with (
                    patch.object(
                        verity,
                        'measure',
                        side_effect=[bytes.fromhex('ab' * 32), bytes.fromhex('ac' * 32)],
                    ),
                    self.assertRaisesRegex(ReleaseError, 'changed during LUKS2 inspection'),
                ):
                    layout.inspect_pinned(
                        fd,
                        expected_uuid=volume_uuid,
                        expected_measurement=bytes.fromhex('ab' * 32),
                    )
                with (
                    patch.object(verity, 'measure', return_value=bytes.fromhex('ac' * 32)),
                    patch.object(subprocess, 'run') as command,
                    self.assertRaises(ReleaseError),
                ):
                    layout.inspect_pinned(
                        fd, expected_uuid=volume_uuid, expected_measurement=bytes.fromhex('ab' * 32)
                    )
                command.assert_not_called()
            finally:
                os.close(fd)

            self.assertEqual(hashlib.sha256(target.read_bytes()).digest(), digest)

    @unittest.skipUnless(
        luks.CRYPTSETUP,
        'cryptsetup is unavailable',
    )
    def test_recovery_key_is_checked_only_against_sealed_enrolled_slot(self) -> None:
        """Recovery key is checked only against sealed enrolled slot."""
        secret = bytearray(
            b'aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-hhhhhhhh'
        )
        wrong = bytearray(
            b'aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee-ffffffff-gggggggg-iiiiiiii'
        )
        with tempfile.TemporaryDirectory(prefix='lanrith-key-test-') as temporary:
            target = Path(temporary) / 'synthetic-luks'
            with target.open('xb') as stream:
                stream.truncate(64 * 1024 * 1024)
            luks.cryptsetup(
                'luksFormat',
                '--batch-mode',
                '--type=luks2',
                '--pbkdf=pbkdf2',
                '--pbkdf-force-iterations=1000',
                '--key-file=-',
                str(target),
                data=secret,
                timeout=120,
            )
            uuid = luks.cryptsetup('luksUUID', str(target)).stdout.decode().strip()
            token = json.dumps({'type': 'systemd-recovery', 'keyslots': ['0']}).encode()
            luks.cryptsetup(
                'token', 'import', '--token-id', '0', '--json-file=-', str(target), data=token
            )
            target.chmod(0o600)
            digest = hashlib.sha256(target.read_bytes()).digest()
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
            real_run = subprocess.run

            def checked_run(
                *args: Sequence[str | Path], **kwargs: Unpack[RunOptions]
            ) -> CompletedProcess:
                sealed = kwargs['pass_fds'][0]
                required = (
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
                )
                self.assertEqual(fcntl.fcntl(sealed, fcntl.F_GET_SEALS) & required, required)
                return real_run(*args, **kwargs)

            try:
                with (
                    patch.object(verity, 'measure', return_value=bytes.fromhex('ab' * 32)),
                    patch.object(subprocess, 'run', side_effect=checked_run),
                ):
                    result = layout.verify_recovery_key_pinned(
                        fd,
                        secret,
                        expected_uuid=uuid,
                        expected_measurement=bytes.fromhex('ab' * 32),
                    )

                    self.assertTrue(result['key_verified'])
                    self.assertFalse(result['authorized_to_restore'])
                    with self.assertRaises(ReleaseError):
                        layout.verify_recovery_key_pinned(
                            fd,
                            wrong,
                            expected_uuid=uuid,
                            expected_measurement=bytes.fromhex('ab' * 32),
                        )
                    with self.assertRaises(ReleaseError):
                        layout.verify_recovery_key_pinned(
                            fd,
                            bytearray(b'invalid'),
                            expected_uuid=uuid,
                            expected_measurement=bytes.fromhex('ab' * 32),
                        )
            finally:
                os.close(fd)

            self.assertEqual(hashlib.sha256(target.read_bytes()).digest(), digest)
            luks.cryptsetup('token', 'remove', '--token-id', '0', str(target))
            digest = hashlib.sha256(target.read_bytes()).digest()
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                with (
                    patch.object(verity, 'measure', return_value=bytes.fromhex('ab' * 32)),
                    self.assertRaisesRegex(ReleaseError, 'systemd recovery keyslot'),
                ):
                    layout.verify_recovery_key_pinned(
                        fd,
                        secret,
                        expected_uuid=uuid,
                        expected_measurement=bytes.fromhex('ab' * 32),
                    )
            finally:
                os.close(fd)

            self.assertEqual(hashlib.sha256(target.read_bytes()).digest(), digest)


if __name__ == '__main__':
    unittest.main()
