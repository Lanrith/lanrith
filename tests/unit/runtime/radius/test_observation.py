"""Exercise the independent proof required before reuse of an outage admission."""

import unittest
from unittest.mock import patch

from lanrith.runtime.radius import admission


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
