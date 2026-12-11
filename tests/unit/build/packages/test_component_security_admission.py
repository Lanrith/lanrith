"""Package qualification applies the same fix-availability policy to component binaries."""

import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Unpack
from unittest.mock import patch

from lanrith.contracts.process import RunOptions
from lanrith.contracts.release.release import ReleaseError
from tests.support.go_scanner import output

ROOT = Path(__file__).resolve().parents[4]
SPEC = importlib.util.spec_from_file_location(
    'custom_security', ROOT / 'scripts/build/custom_packages.py'
)
CUSTOM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CUSTOM)


class ComponentSecurityAdmissionTests(unittest.TestCase):
    """Do not leave a text-only scanner gate after changing source and retained admission."""

    def test_unfixed_passes_and_available_fix_blocks_with_durable_diagnostics(self) -> None:
        """The scanner exits zero for both JSON outcomes; the shared assessment decides."""
        for fixed in (None, '1.27.5'):
            advisory = {
                'id': 'GO-2026-9999',
                'affected': [
                    {
                        'package': {'ecosystem': 'Go', 'name': 'stdlib'},
                        'ranges': [
                            {
                                'type': 'SEMVER',
                                'events': [{'introduced': '0'}]
                                + ([{'fixed': fixed}] if fixed else []),
                            }
                        ],
                    }
                ],
            }
            raw = output(
                mode='binary',
                advisories=(advisory,),
                findings=(
                    {
                        'osv': advisory['id'],
                        'trace': [
                            {'module': 'stdlib', 'package': 'encoding/json', 'function': 'Decode'}
                        ],
                    },
                ),
            )
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)

                def command(
                    args: tuple, raw: bytes = raw, **kwargs: Unpack[RunOptions]
                ) -> subprocess.CompletedProcess:
                    self.assertEqual(
                        args, ('/fixture/scanner', '-json', '-mode=binary', '/fixture/binary')
                    )
                    kwargs['stdout'].write(raw)
                    return subprocess.CompletedProcess(args, 0)

                with patch.object(CUSTOM.subprocess, 'run', side_effect=command):
                    if fixed:
                        with self.assertRaisesRegex(ReleaseError, 'fixable'):
                            CUSTOM.component_binary_scan(
                                Path('/fixture/binary'), root, '/fixture/scanner'
                            )
                    else:
                        result = CUSTOM.component_binary_scan(
                            Path('/fixture/binary'), root, '/fixture/scanner'
                        )
                        self.assertEqual(result['admission_result'], 'pass')
                        self.assertEqual(result['awaiting_upstream_fixes'][0]['id'], advisory['id'])
                self.assertEqual((root / 'binary.scan').read_bytes(), raw)
                self.assertTrue((root / 'binary.admission.json').is_file())

    def test_failed_scanner_preserves_output_and_cannot_allow(self) -> None:
        """An outage never becomes an upstream-unfixed decision."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def command(args: tuple, **kwargs: Unpack[RunOptions]) -> subprocess.CompletedProcess:
                kwargs['stderr'].write(b'Advisory database unavailable')
                raise subprocess.CalledProcessError(2, args)

            with (
                patch.object(CUSTOM.subprocess, 'run', side_effect=command),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                CUSTOM.component_binary_scan(Path('/fixture/binary'), root, '/fixture/scanner')
            self.assertIn(b'unavailable', (root / 'binary.stderr.txt').read_bytes())
            self.assertFalse((root / 'binary.admission.json').exists())
