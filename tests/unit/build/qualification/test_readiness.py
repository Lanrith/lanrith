"""Check the distinction between guest login, native health and boot acceptance."""

import unittest

from tests.vm.platform.readiness import accepted


class ReadinessTests(unittest.TestCase):
    """Treat stale or mismatched observations as a failed boot rehearsal."""

    def test_only_a_fresh_committed_boot_passes(self) -> None:
        """The selector and operator status must agree with the running boot."""
        entry = 'lanrith_10.efi'
        image = {'image_id': 'lanrith', 'configuration_sha256': 'b' * 64, 'deployment_sequence': 10}
        operator = {'accepted': {**image, 'uki_name': entry}}
        boot = {
            'image_id': 'lanrith',
            'deployment_sequence': 10,
            'boot_id': 'current',
            'selected_entry': entry,
            'boot_complete': True,
            'accepted': True,
        }
        health = {'state': 'complete', 'result': 'passed', 'age_seconds': 60}
        status = {**image, 'boot': boot, 'health': health}

        self.assertTrue(accepted(status, operator, entry, 'current', 10))
        self.assertFalse(accepted(status, operator, entry, 'previous', 10))
        self.assertFalse(accepted(status, operator, 'lanrith_7.efi', 'current', 10))
        self.assertFalse(accepted(status, {'accepted': None}, entry, 'current', 10))
        for invalid in (
            {'boot': None},
            {'boot': {**boot, 'accepted': False}},
            {'health': {**health, 'age_seconds': 61}},
            {'health': {**health, 'result': 'failed'}},
        ):
            with self.subTest(invalid=invalid):
                self.assertFalse(accepted({**status, **invalid}, operator, entry, 'current', 10))
