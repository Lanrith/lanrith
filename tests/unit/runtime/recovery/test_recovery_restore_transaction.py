"""Fault tests for the unqualified header-last copy primitive."""

import json
import os
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Never
from unittest.mock import patch

from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.recovery import (
    recovery_backup_verity as verity,
)
from lanrith.runtime.recovery import (
    recovery_restore_transaction as transaction,
)
from tests.support.recovery import luks

DIGEST_BYTES = 32
LAST_PREWRITE_STEP = 2
LAST_PARTIAL_WRITE_STEP = 4


class RestoreTransactionTests(unittest.TestCase):
    """Interrupt a synthetic restore and check the header-last write ordering."""

    def setUp(self) -> None:
        """Open disposable source and target files and record their initial contents."""
        self.tmp = tempfile.TemporaryDirectory(prefix='lanrith-restore-transaction-')
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.source = root / 'source'
        self.target = root / 'target'
        self.size = 2 * 1024 * 1024
        self.metadata = 16 * 1024
        contents = bytearray(os.urandom(self.size))
        contents[:16] = b'LUKS\xba\xbe\x00\x02' + self.metadata.to_bytes(8, 'big')
        contents[self.metadata : self.metadata + 16] = (
            b'SKUL\xba\xbe\x00\x02' + self.metadata.to_bytes(8, 'big')
        )
        self.contents = bytes(contents)
        self.source.write_bytes(self.contents)
        self.source.chmod(0o600)
        self.target.write_bytes(b'Z' * self.size)
        self.src = os.open(self.source, os.O_RDONLY)
        self.dst = os.open(self.target, os.O_RDWR)
        self.addCleanup(os.close, self.src)
        self.addCleanup(os.close, self.dst)
        self.measure = bytes.fromhex('aa' * 32)
        self.patches = [
            patch.object(transaction, 'target_size', return_value=self.size),
            patch.object(verity, 'measure', return_value=self.measure),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def run_copy(self, check: Callable[[], None] = lambda: None) -> dict:
        """Restore the fixture bytes using the supplied revalidation callback."""
        return transaction.restore_pinned(
            self.src,
            self.dst,
            expected_measurement=self.measure,
            layout=transaction.LuksLayout(metadata_size=self.metadata, data_offset=1024 * 1024),
            revalidate=check,
        )

    def test_gate_is_closed_without_any_write(self) -> None:
        """Gate is closed without any write."""
        with self.assertRaises(ReleaseError):
            self.run_copy()
        self.assertEqual(self.target.read_bytes(), b'Z' * self.size)

    def test_success_copies_all_bytes_and_preserves_source(self) -> None:
        """Success copies all bytes and preserves source."""
        calls = []
        with patch.object(transaction, 'RESTORE_WRITE_QUALIFIED', new=True):
            result = self.run_copy(lambda: calls.append('checked'))

        self.assertFalse(result['authorized_to_boot'])
        self.assertGreaterEqual(len(calls), 4)
        self.assertEqual(self.target.read_bytes(), self.contents)
        self.assertEqual(self.source.read_bytes(), self.contents)

    def test_interrupted_body_copy_keeps_both_headers_invalid_and_backup_unchanged(self) -> None:
        """Interrupted body copy keeps both headers invalid and backup unchanged."""
        original = transaction.copy_verified_range

        def fail_body(source: int, target: int, start: int, end: int) -> None:
            if start == 2 * self.metadata:
                os.pwrite(target, b'partial', start)
                os.fsync(target)
                msg = 'synthetic interruption'
                raise OSError(msg)
            return original(source, target, start, end)

        with (
            patch.object(transaction, 'RESTORE_WRITE_QUALIFIED', new=True),
            patch.object(transaction, 'copy_verified_range', side_effect=fail_body),
            self.assertRaises(OSError),
        ):
            self.run_copy()
        data = self.target.read_bytes()

        self.assertEqual(data[:4096], bytes(4096))
        self.assertEqual(data[self.metadata : self.metadata + 4096], bytes(4096))
        self.assertEqual(self.source.read_bytes(), self.contents)

    def test_readback_corruption_does_not_publish_either_header(self) -> None:
        """Readback corruption does not publish either header."""
        original = os.pread

        def corrupt(fd: int, length: int, offset: int) -> bytes:
            data = original(fd, length, offset)
            if fd == self.dst and offset >= 2 * self.metadata and len(data) > DIGEST_BYTES:
                return bytes([data[0] ^ 1]) + data[1:]
            return data

        with (
            patch.object(transaction, 'RESTORE_WRITE_QUALIFIED', new=True),
            patch.object(transaction.os, 'pread', side_effect=corrupt),
            self.assertRaises(ReleaseError),
        ):
            self.run_copy()

        data = self.target.read_bytes()

        self.assertEqual(data[:4096], bytes(4096))
        self.assertEqual(data[self.metadata : self.metadata + 4096], bytes(4096))
        self.assertEqual(self.source.read_bytes(), self.contents)

    def test_zero_length_write_does_not_publish_either_header(self) -> None:
        """Zero length write does not publish either header."""
        original = os.pwrite

        def short_write(fd: int, data: bytes, offset: int) -> int:
            if fd == self.dst and offset >= 2 * self.metadata:
                return 0
            return original(fd, data, offset)

        with (
            patch.object(transaction, 'RESTORE_WRITE_QUALIFIED', new=True),
            patch.object(transaction.os, 'pwrite', side_effect=short_write),
            self.assertRaises(ReleaseError),
        ):
            self.run_copy()

        data = self.target.read_bytes()

        self.assertEqual(data[:4096], bytes(4096))
        self.assertEqual(data[self.metadata : self.metadata + 4096], bytes(4096))
        self.assertEqual(self.source.read_bytes(), self.contents)

    def test_revalidation_failure_before_writes_leaves_target_unchanged(self) -> None:
        """Revalidation failure before writes leaves target unchanged."""

        def deny() -> Never:
            msg = 'synthetic binding change'
            raise ReleaseError(msg)

        with (
            patch.object(transaction, 'RESTORE_WRITE_QUALIFIED', new=True),
            self.assertRaises(ReleaseError),
        ):
            self.run_copy(deny)
        self.assertEqual(self.target.read_bytes(), b'Z' * self.size)

    def test_binding_change_at_each_revalidation_boundary(self) -> None:
        """Detect binding changes at each restore revalidation boundary."""
        # These checkpoints model detected binding changes, not power loss or
        # a block device that lies about durability. The independent source
        # must stay intact in every case.

        def check_target_change(stop: int) -> None:
            with self.subTest(checkpoint=stop):
                os.pwrite(self.dst, b'Z' * self.size, 0)
                os.fsync(self.dst)
                calls = 0

                def revalidate() -> None:
                    nonlocal calls
                    calls += 1
                    if calls == stop:
                        msg = 'synthetic binding change'
                        raise ReleaseError(msg)

                with (
                    patch.object(transaction, 'RESTORE_WRITE_QUALIFIED', new=True),
                    self.assertRaises(ReleaseError),
                ):
                    self.run_copy(revalidate)
                self.assertEqual(calls, stop)

                data = self.target.read_bytes()
                if stop <= LAST_PREWRITE_STEP:
                    self.assertEqual(data, b'Z' * self.size)
                elif stop <= LAST_PARTIAL_WRITE_STEP:
                    self.assertEqual(data[:4096], bytes(4096))
                    self.assertEqual(data[self.metadata : self.metadata + 4096], bytes(4096))
                else:
                    self.assertEqual(data, self.contents)
                self.assertEqual(self.source.read_bytes(), self.contents)

        for stop in range(1, 6):
            check_target_change(stop)

    def test_conflicting_target_header_rejected_before_any_write(self) -> None:
        """Reject a conflicting target header before writing to the target."""
        os.pwrite(self.dst, b'SKUL\xba\xbe', 32768)
        before = self.target.read_bytes()

        with (
            patch.object(transaction, 'RESTORE_WRITE_QUALIFIED', new=True),
            self.assertRaises(ReleaseError),
        ):
            self.run_copy()
        self.assertEqual(self.target.read_bytes(), before)

    def test_conflicting_backup_header_rejected_before_any_write(self) -> None:
        """Reject a conflicting backup header before writing to the target."""
        self.source.chmod(0o600)
        with self.source.open('r+b') as stream:
            stream.seek(32768)
            stream.write(b'SKUL\xba\xbe')
        before = self.target.read_bytes()

        with (
            patch.object(transaction, 'RESTORE_WRITE_QUALIFIED', new=True),
            self.assertRaises(ReleaseError),
        ):
            self.run_copy()
        self.assertEqual(self.target.read_bytes(), before)

    @unittest.skipUnless(
        luks.CRYPTSETUP,
        'cryptsetup is unavailable',
    )
    def test_real_luks_after_interruption_before_primary_publish(self) -> None:
        """Recover a real LUKS fixture after interruption before primary header publication."""
        root = Path(self.tmp.name)
        source, target = root / 'luks-source', root / 'luks-target'
        size = 64 * 1024 * 1024
        with source.open('xb') as stream:
            stream.truncate(size)
        luks.cryptsetup(
            'luksFormat',
            '--batch-mode',
            '--type=luks2',
            '--pbkdf=pbkdf2',
            '--pbkdf-force-iterations=1000',
            '--key-file=-',
            str(source),
            data=b'synthetic-only-key',
            timeout=120,
        )
        metadata = json.loads(
            luks.cryptsetup('luksDump', '--dump-json-metadata', str(source)).stdout
        )
        observed = transaction.recovery_restore_layout.observe(metadata, size)
        source.chmod(0o600)
        with target.open('xb') as stream:
            stream.truncate(size)
        src, dst = os.open(source, os.O_RDONLY), os.open(target, os.O_RDWR)
        original = transaction.copy_verified_range

        def stop_before_primary(a: int, b: int, start: int, end: int) -> None:
            if start == 0:
                msg = 'synthetic interruption'
                raise OSError(msg)
            return original(a, b, start, end)

        try:
            with (
                patch.object(transaction, 'RESTORE_WRITE_QUALIFIED', new=True),
                patch.object(transaction, 'target_size', return_value=size),
                patch.object(transaction, 'copy_verified_range', side_effect=stop_before_primary),
                self.assertRaises(OSError),
            ):
                transaction.restore_pinned(
                    src,
                    dst,
                    expected_measurement=self.measure,
                    layout=transaction.LuksLayout(
                        metadata_size=observed['metadata_size'], data_offset=observed['data_offset']
                    ),
                    revalidate=lambda: None,
                )

            self.assertEqual(os.pread(dst, 4096, 0), bytes(4096))

            result = luks.cryptsetup(
                'open',
                '--test-passphrase',
                '--type',
                'luks2',
                '--key-file=-',
                str(target),
                check=False,
                data=b'synthetic-only-key',
                timeout=120,
            )

            self.assertEqual(result.returncode, 0)
        finally:
            os.close(src)
            os.close(dst)


if __name__ == '__main__':
    unittest.main()
