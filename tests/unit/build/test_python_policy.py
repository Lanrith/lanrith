"""Exercise the repository checks on source files outside Ruff's default scope."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.checks import imports
from scripts.checks import python as policy

PROJECT = Path(__file__).resolve().parents[3]


class PythonPolicyTests(unittest.TestCase):
    """Exercise import, formatting, and lint failures with a synthetic checkout."""

    def test_runtime_dependency_on_the_compiler_fails(self) -> None:
        """Reject a dormant relative import of the configuration loader."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = root / 'lanrith/runtime/dns/zones.py'
            module.parent.mkdir(parents=True)
            module.write_text('def dormant():\n    from ...compiler import loader\n')

            self.assertEqual(
                imports.violations(root),
                ['lanrith/runtime/dns/zones.py:2 imports lanrith.compiler.loader'],
            )

    def test_suppression_comments_are_rejected(self) -> None:
        """Distinguish a comment directive from a quoted example."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'a.py').write_text("example = '# fmt: off'\n# fmt: off\n")
            with patch.object(policy, 'ROOT', root):
                self.assertEqual(
                    policy.suppression_directives(['a.py']),
                    ['a.py:2 contains a suppression directive'],
                )

    def test_mkosi_hook_format_and_build_module_lint(self) -> None:
        """Exercise the pinned formatter and linter on two commonly missed paths."""
        ruff = shutil.which(os.environ.get('RUFF', 'ruff'))
        if ruff is None:
            self.skipTest('Install requirements-dev.txt to exercise Ruff.')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(['/usr/bin/git', 'init', '--quiet', str(root)], check=True)
            hook = root / 'mkosi/base/mkosi.finalize'
            source = root / 'lanrith/build/example.py'
            for path in (hook, source):
                path.parent.mkdir(parents=True)
            hook.write_text('#!/usr/bin/python3\nresult=1\n')
            source.write_text('unknown_function()\n')

            with patch.object(policy, 'ROOT', root):
                self.assertCountEqual(
                    policy.python_sources(),
                    ['mkosi/base/mkosi.finalize', 'lanrith/build/example.py'],
                )
            config = ['--config', str(PROJECT / 'pyproject.toml')]

            formatted = subprocess.run(
                [ruff, 'format', '--check', *config, str(hook)],
                check=False,
                cwd=root,
                capture_output=True,
            )
            linted = subprocess.run(
                [ruff, 'check', *config, str(source)], check=False, cwd=root, capture_output=True
            )

            self.assertEqual(formatted.returncode, 1, formatted.stderr)
            self.assertIn(b'mkosi.finalize', formatted.stdout)
            self.assertEqual(linted.returncode, 1, linted.stderr)
            self.assertIn(b'F821', linted.stdout)
