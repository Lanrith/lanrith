"""Exercise generation of firmware and qualified native fancontrol profiles."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.build.finalize_image import finalize_fancontrol
from lanrith.compiler import render as config
from lanrith.compiler import runtime_plan
from lanrith.compiler.fancontrol import fancontrol_config
from lanrith.contracts.release.release import ReleaseError
from tests.support.network.intent import minimal


class FancontrolConfigTests(unittest.TestCase):
    """Check that only an explicitly qualified board installs native cooling."""

    def test_unsupported_boards_and_custom_curves_are_rejected(self) -> None:
        """Never select unqualified hardware or the retired arbitrary fan controller."""
        for settings in ({'board': 'unknown'}, {'sensors': {}, 'fans': {}}):
            value = minimal()
            value['hardware']['fancontrol'] = {'enabled': True, **settings}
            with self.subTest(settings=settings), self.assertRaisesRegex(ReleaseError, 'qualified'):
                config.normalize(value)

    def test_selected_board_installs_its_exact_native_file(self) -> None:
        """A fixture board exercises rendering and activation without qualifying hardware."""
        value = minimal()
        value['hardware']['fancontrol'] = {'enabled': True, 'board': 'fixture'}
        with patch.dict(fancontrol_config.BOARD_CONFIGS, {'fixture': 'INTERVAL=5\n'}):
            normalized = config.normalize(value)
            files = config.render(normalized)
            self.assertEqual(files['etc/fancontrol'], 'INTERVAL=5\n')
            self.assertIn('fancontrol.service', runtime_plan.required_units(normalized))
            self.assertNotIn('usr/share/lanrith/fancontrol.json', files)

    def test_firmware_profile_omits_controller_and_prunes_inherited_program(self) -> None:
        """Firmware-managed routers have no software cooling worker."""
        value = minimal()
        value['hardware']['fancontrol'] = {'enabled': False}
        normalized = config.normalize(value)
        self.assertNotIn('etc/fancontrol', config.render(normalized))
        self.assertNotIn('fancontrol.service', runtime_plan.required_units(normalized))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            worker = root / 'usr/sbin/fancontrol'
            worker.parent.mkdir(parents=True)
            worker.touch()
            finalize_fancontrol(root)
            self.assertFalse(worker.exists())
