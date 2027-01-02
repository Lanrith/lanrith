"""Exercise cross-namespace link evidence and proof of upstream silence."""

import struct
import unittest
from unittest.mock import patch

from lanrith.runtime.radius import admission, links


class LinkObservationTests(unittest.TestCase):
    """FreeRADIUS must rely only on current observations for its configured scope."""

    def test_host_versions(self) -> None:
        """Filter the host reply and discard absent, malformed or untrusted input."""
        scope = {'networks': {'devices': 22, 'retired': 45}}
        with patch.object(links.socket, 'socket') as factory:
            channel = factory.return_value.__enter__.return_value
            channel.getsockopt.return_value = struct.pack('3i', 1, 0, 0)
            read = channel.makefile.return_value.__enter__.return_value.read
            read.return_value = b'{"devices":"2/4","other":"2/7"}'
            result = links.current(scope)

            channel.connect.assert_called_once_with(links.SOCKET)
            self.assertEqual(result['networks'], {'devices': 22})
            self.assertEqual(result['versions'], {'devices': '2/4'})
            self.assertEqual(scope['networks']['retired'], 45)

            for body in (
                b'',
                b'[]',
                b'{"devices":"0/3"}',
                b'{"devices":false}',
                b'{"devices":"2/4"}' + b' ' * links.MAX_REPLY,
            ):
                read.return_value = body
                with self.subTest(body=body[:25]):
                    self.assertFalse(links.current(scope)['networks'])

            read.return_value = b'{"devices":"2/4"}'
            channel.getsockopt.return_value = struct.pack('3i', 1400, 888, 888)
            self.assertFalse(links.current(scope)['networks'])
            channel.connect.side_effect = FileNotFoundError
            self.assertFalse(links.current(scope)['networks'])


class ResponseWindowTests(unittest.TestCase):
    """A discarded response or unavailable observer makes the timeout ambiguous."""

    def test_silence_requires_full_window_and_same_observer(self) -> None:
        """Refuse early returns, changed counts, missing reads and table replacements."""
        proxy = {'response_window': 4}
        window = '5000_41_12_128'

        with (
            patch.object(admission, '_clock', return_value=8000) as clock,
            patch.object(admission, '_counter', return_value='41_12_128') as counter,
        ):
            self.assertTrue(admission.upstream_silent(window, proxy))
            self.assertFalse(admission.upstream_silent('unverified', proxy))
            self.assertFalse(admission.upstream_silent('5000_', proxy))
            clock.return_value = 7999
            self.assertFalse(admission.upstream_silent(window, proxy))

            clock.return_value = 8000
            for reading in ['', '42_12_128', '41_13_196', '41_12_256']:
                counter.return_value = reading
                self.assertFalse(admission.upstream_silent(window, proxy))
