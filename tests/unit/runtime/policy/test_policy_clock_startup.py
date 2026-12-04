"""Initial clock readiness waits without opening policy or resetting history."""

import unittest

from lanrith.compiler import render as config
from tests.support.radius.declarations import declaration


class ClockStartupTests(unittest.TestCase):
    """Wait for an admissible clock before publishing the initial policy state."""

    def test_helper_waits_inside_its_existing_privilege_boundary(self) -> None:
        """Helper waits inside its existing privilege boundary."""
        unit = config.render(declaration())['usr/lib/systemd/system/lanrith-policy-helper.service']

        self.assertIn('Wants=time-sync.target\nAfter=time-sync.target\n', unit)
        self.assertIn('Type=notify\nNotifyAccess=main\n', unit)
        self.assertIn('Restart=on-failure\nRestartMode=direct\n', unit)
        self.assertNotIn('systemd-time-wait-sync.service', unit)
        self.assertIn('CapabilityBoundingSet=CAP_NET_ADMIN\n', unit)
        self.assertNotIn('CAP_SYS_TIME', unit)
        self.assertIn('TimeoutStartSec=200s\n', unit)
