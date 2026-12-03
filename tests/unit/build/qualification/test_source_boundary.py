"""Public runtime recipes cannot reintroduce a household hardware profile."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class SourceBoundaryTests(unittest.TestCase):
    """Keep machine-specific hardware defaults out of the public source tree."""

    def test_private_hardware_defaults_fail_but_generic_owner_selection_passes(self) -> None:
        """Private hardware defaults fail but generic owner selection passes."""
        checker = Path(__file__).resolve().parents[4] / 'scripts/checks/check_source.py'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'scripts/checks').mkdir(parents=True)
            script = root / 'scripts/checks/check_source.py'
            shutil.copyfile(checker, script)
            profile = root / 'mkosi/base/mkosi.extra/usr/lib/lanrith/driver-profile'
            profile.parent.mkdir(parents=True)
            for content in (
                'driver=' + ('i' + '40e'),
                '# bind ' + ('X' + '710'),
                'vm.nr_hugepages = 2',
                'profile=' + ('standalone' + '_lab'),
            ):
                profile.write_text(content + '\n')
                result = subprocess.run(
                    [sys.executable, str(script)], check=False, capture_output=True
                )

                self.assertNotEqual(result.returncode, 0)
            profile.write_text('driver=$lanrith_vpp_linux_driver\n')
            result = subprocess.run([sys.executable, str(script)], check=False, capture_output=True)

            self.assertEqual(result.returncode, 0, result.stderr.decode())
