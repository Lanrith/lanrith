"""The synthetic serial drill distinguishes automatic and manual selection."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from textwrap import dedent

from tests.vm.recovery import qualify_failure_serial_vm as fixture


def run_guest_script(program: str) -> list[str]:
    """Run the generated guest entry point in a fresh isolated interpreter."""
    with tempfile.TemporaryDirectory() as temporary:
        entry = Path(temporary) / 'guest.py'
        entry.write_text(program)
        result = subprocess.run(
            [sys.executable, '-I', '-S', entry],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
    return result.stdout.splitlines()


class FailureSerialModesTests(unittest.TestCase):
    """Distinguish manual failure recovery from automatic fallback in the serial fixture."""

    def test_generated_console_dispatch(self) -> None:
        """Only automatic mode reaches the original fallback callback and emits its marker."""
        console = dedent("""\
            from types import SimpleNamespace

            def fallback():
                print('entered fallback')
                return True

            console = SimpleNamespace(automatic_fallback=fallback)
        """)
        cases = (
            (False, ['False']),
            (True, ['VM automatic console fallback entered', 'entered fallback', 'True']),
        )
        for automatic, expected in cases:
            with self.subTest(automatic=automatic):
                entry = console + fixture.console_hook(automatic=automatic)
                output = run_guest_script(entry + 'print(console.automatic_fallback())\n')

                self.assertEqual(output, expected)

    def test_modes_require_boolean(self) -> None:
        """Reject a string before generating a console entry point."""
        with self.assertRaises(ValueError):
            fixture.console_hook(automatic='yes')

    def test_synthetic_state_override_is_observation_only(self) -> None:
        """The injected compatibility probe reports its scope and keeps boot authorization false."""
        program = fixture.synthetic_state_override()
        result = run_guest_script(
            program + '\nimport json\nprint(json.dumps(observe_rollback_compatibility({})))\n'
        )

        self.assertEqual(
            json.loads(result[0]),
            {'scope': 'rollback-compatibility-observation', 'authorized_to_boot': False},
        )


if __name__ == '__main__':
    unittest.main()
