"""Check the independence of scoped RADIUS, its optional cache and its receipts."""

import fcntl
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.runtime.radius import journal, links, outage
from lanrith.runtime.radius.decision import Decision, Response


class ReceiptTests(unittest.TestCase):
    """Use real locked files underneath the admission and journal code."""

    def setUp(self) -> None:
        """Prepare a private, synthetic service invocation."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(journal, 'ROOT', self.root))
        self.now = self.enterContext(patch.object(outage, '_clock', return_value=1_000))
        self.scope = {
            'nas': 'lab',
            'port': 3,
            'kind': 'wired_mab',
            'networks': {'devices': 22},
            'placement': 'dynamic',
            'on_upstream_reject': 'reject',
            'outage_cache': True,
        }
        self.link = self.enterContext(patch.object(links, '_version', return_value='2/3'))
        self.scope['links'] = {'devices': {'interface': 'lan.22', 'parent': 'lan'}}
        for name in ['ready', 'cache-ready']:
            (self.root / name).write_bytes(journal.READY)
        (self.root / 'cache').write_bytes(b'{}')
        (self.root / 'progress').write_bytes(b'0 0\n')

    def resolve(self, reply: Response) -> tuple[Decision, outage.Hit | None]:
        """Resolve an answer to the same request under the selected owner scope."""
        return outage.resolve(self.scope, 'port', '021122334455', reply)

    def test_cursor_bound_token(self) -> None:
        """Bind the complete Class value to the serialized admission, even across segments."""
        sample = {'admission': {'id': 'b' * 32}}
        with patch.object(journal, 'SEGMENT_EVENTS', 1):
            first = journal.append('lab', sample, 1_000)
            second = journal.append('lab', sample, 1_001)
        self.assertEqual(first, f'{1:016x}' + 'b' * 32)
        self.assertEqual(second, f'{2:016x}' + 'b' * 32)
        self.assertEqual(len(second), journal.TOKEN_SIZE)
        for name, token in [('events', first), ('alternate', second)]:
            frame = json.loads((self.root / name).read_bytes())
            self.assertEqual(frame['event']['admission']['id'], token)
            self.assertEqual(frame['cursor'], int(token[:16], 16))

    def test_stalled_journal(self) -> None:
        """Keep the admission cache independent and never heal a gap implicitly."""
        with (self.root / 'progress').open('rb') as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(TimeoutError):
                journal.append('lab', 'nas_off', 1_000)

        journal.append('lab', 'nas_on', 1_001)
        self.assertEqual((self.root / 'ready').read_bytes(), b'')
        self.assertEqual((self.root / 'cache-ready').read_bytes(), journal.READY)
        self.assertEqual(json.loads((self.root / 'events').read_bytes())['cursor'], 1)

    def test_dropped_or_oversized_receipt(self) -> None:
        """Invalidate an invocation even for a fault before taking the journal lock."""
        (self.root / 'progress').unlink()
        with self.assertRaises(OSError):
            journal.append('lab', 'nas_on', 1_000)
        self.assertEqual((self.root / 'ready').read_bytes(), b'')

        (self.root / 'ready').write_bytes(journal.READY)
        (self.root / 'progress').write_bytes(b'0 0\n')
        with self.assertRaises(ValueError):
            journal.append('lab', 'a' * journal.MAX_LINE, 1_000)
        self.assertEqual((self.root / 'ready').read_bytes(), b'')
        self.assertEqual((self.root / 'progress').read_bytes(), b'')

    def test_stalled_cache(self) -> None:
        """Prohibit a cached answer after a rejection could not be recorded."""
        self.resolve(Response('accept', 22))
        with (self.root / 'cache').open('rb') as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.resolve(Response('reject')), (Decision(), None))

        self.assertEqual(self.resolve(Response('timeout')), (Decision(), None))
        self.assertEqual(self.resolve(Response('accept', 22)), (Decision('upstream', 22), None))
        self.assertEqual((self.root / 'cache-ready').read_bytes(), b'')
        self.assertEqual((self.root / 'ready').read_bytes(), journal.READY)

    def test_check_session_limit_after_receipt(self) -> None:
        """Refuse a proposal that crosses the earlier limit before its NAS response."""
        self.resolve(Response('accept', 22, 1))
        self.now.return_value = 1_999
        decision, hit = self.resolve(Response('timeout'))
        self.assertEqual(decision, Decision('outage_cache', 22))
        self.assertTrue(hit.valid())

        self.now.return_value = 2_000
        self.assertFalse(hit.valid())
        self.assertEqual(self.resolve(Response('timeout')), (Decision(), None))

    def test_loss_and_replacement_of_a_declared_network(self) -> None:
        """Evict under the original cache key and validate again at reply time."""
        for version in ['', '2/4']:
            with self.subTest(version=version):
                self.link.return_value = '2/3'
                self.resolve(Response('accept', 22))
                _, hit = self.resolve(Response('timeout'))
                self.assertTrue(hit.valid())

                self.link.return_value = version
                self.assertFalse(hit.valid())
                self.assertEqual(self.resolve(Response('timeout')), (Decision(), None))

                self.link.return_value = '2/3'
                self.assertEqual(self.resolve(Response('timeout')), (Decision(), None))

    def test_ambiguous_result_evicts(self) -> None:
        """Invalidate the original entry and any pending reuse before replying."""
        for reply in [
            Response('reject'),
            Response('challenge'),
            Response('invalid'),
            Response('accept', 23),
            Response('accept'),
        ]:
            with self.subTest(reply=reply):
                self.resolve(Response('accept', 22))
                _, hit = self.resolve(Response('timeout'))
                self.assertTrue(hit.valid())

                self.resolve(reply)
                self.assertFalse(hit.valid())
                self.assertEqual(self.resolve(Response('timeout')), (Decision(), None))
