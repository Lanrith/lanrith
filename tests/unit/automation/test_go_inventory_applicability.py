"""Inventory-only advisory changes must still pass mandatory source scanning."""

import subprocess
import tempfile
import unittest
from collections.abc import Callable, Sequence
from pathlib import Path
from subprocess import CompletedProcess
from typing import Never, Unpack
from unittest.mock import patch

from automation.common import MaintenanceError, canonical
from automation.dependencies import go_dependencies as go
from automation.dependencies import inputs
from automation.review import proposal
from lanrith.contracts.process import RunOptions
from tests.support.go_scanner import output as scanner_output

MODULE = 'golang.org/x/crypto'
ADVISORY = {
    'id': 'GO-2026-5932',
    'affected': [
        {
            'package': {'name': MODULE, 'ecosystem': 'Go'},
            'ranges': [
                {'events': [{'introduced': '0'}, {'fixed': '0.58.1-0.20261009181718-2f1f834330b2'}]}
            ],
            'ecosystem_specific': {'imports': [{'path': MODULE + '/openpgp'}]},
        }
    ],
}


class InventoryApplicabilityTests(unittest.TestCase):
    """Require source scanning when an advisory changes only the binary inventory."""

    def resolve(
        self,
        root: Path,
        scan: Callable[..., CompletedProcess],
        *,
        imported: bytes = b'example.test/router\ngolang.org/x/crypto/md4\n',
        advisory: dict = ADVISORY,
    ) -> dict | None:
        """Resolve the Go vulnerability against the selected imports and binary scan."""
        files = {
            'go.mod': b'module example.test/router\n\ngo 1.27.3\n',
            'go.sum': b'',
            '.go-version': b'1.27.3\n',
            'security/update-policy.json': canonical(
                {
                    'repository': 'Lanrith/router-policy-agent',
                    'paid_ai': False,
                    'automatic_minor_security_updates': True,
                    'go_branches': ['1.26', '1.27'],
                    'maximum_changes': 30,
                }
            ),
        }
        for name, data in files.items():
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        for args in (
            ['init', '-q'],
            ['add', '.'],
            [
                '-c',
                'user.name=Fixture',
                '-c',
                'user.email=fixture@example.test',
                '-c',
                'core.hooksPath=/dev/null',
                'commit',
                '-qm',
                'Fixture',
            ],
        ):
            subprocess.run(['/usr/bin/git', *args], cwd=root, capture_output=True, check=True)
        actual = subprocess.run

        def command(args: Sequence[str | Path], **kwargs: Unpack[RunOptions]) -> CompletedProcess:
            if args == ['/tool/go', 'env', 'GOVERSION']:
                return subprocess.CompletedProcess(
                    args, 0, (kwargs['env']['GOTOOLCHAIN'] + '\n').encode(), b''
                )
            if args == ['/tool/govulncheck', '-json', './...']:
                return scan(args, **kwargs)
            self.assertEqual(args[0], 'git')
            return actual(['/usr/bin/git', *args[1:]], **kwargs)

        with (
            patch.object(
                go, 'module', return_value={'Require': [{'Path': MODULE, 'Version': 'v0.56.0'}]}
            ),
            patch.object(go, 'osv_queries', return_value=[{'vulns': [{'id': ADVISORY['id']}]}]),
            patch.object(go, 'fetch_json', return_value=advisory),
            patch.object(
                go, 'run', side_effect=lambda *args, **_kwargs: self.import_graph(args, imported)
            ),
            patch.object(
                inputs, 'go_security_update', side_effect=lambda version, _branches: (version, [])
            ),
            patch.object(proposal, 'build_tool', side_effect=lambda name: f'/tool/{name}'),
            patch.object(proposal.subprocess, 'run', side_effect=command),
        ):
            result = proposal.propose(root, root, 'Lanrith/router-policy-agent', 'a' * 40)
        self.assertEqual({n: (root / n).read_bytes() for n in files}, files)
        return result

    def import_graph(self, args: Sequence[str], imported: bytes) -> CompletedProcess:
        """Check the Go dependency query and supply its fixture import graph."""
        self.assertEqual(args, ('go', 'list', '-deps', '-test', '-f', '{{.ImportPath}}', './...'))
        return subprocess.CompletedProcess(args, 0, imported, b'')

    def test_inventory_only_pseudoversion_fix_leaves_inputs_unchanged_after_clean_source_scan(
        self,
    ) -> None:
        """Inventory only pseudoversion fix leaves inputs unchanged after clean source scan."""
        calls = []

        def clean(args: Sequence[str], **_kwargs: object) -> CompletedProcess:
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, scanner_output(compiler='1.27.3'), b'')

        with tempfile.TemporaryDirectory() as temporary:
            self.assertIsNone(self.resolve(Path(temporary), clean))

        self.assertEqual(calls, [['/tool/govulncheck', '-json', './...']])

    def test_reachable_advisory_or_failed_scanner_still_blocks_the_proposal(self) -> None:
        """Reachable advisory or failed scanner still blocks the proposal."""

        def check_scan_failure(code: int, stdout: bytes, stderr: bytes) -> None:
            calls = []

            def failed(args: Sequence[str], **_kwargs: object) -> CompletedProcess:
                calls.append(args)
                return subprocess.CompletedProcess(args, code, stdout, stderr)

            with (
                self.subTest(code=code),
                tempfile.TemporaryDirectory() as temporary,
                self.assertRaisesRegex(
                    MaintenanceError, 'Reachable Go vulnerability or incomplete source scan'
                ),
            ):
                self.resolve(Path(temporary), failed)

            self.assertEqual(calls, [['/tool/govulncheck', '-json', './...']])

        for code, stdout, stderr in (
            (3, b'GO-2026-5932 affects imported OpenPGP code.', b''),
            (1, b'', b'Scanner could not load source.'),
        ):
            check_scan_failure(code, stdout, stderr)

    def test_imported_affected_packages_or_missing_advisory_paths_require_review(self) -> None:
        """Imported affected packages or missing advisory paths require review."""
        for imported, advisory in (
            (b'example.test/router\ngolang.org/x/crypto/openpgp\n', ADVISORY),
            (
                b'example.test/router\n',
                {
                    'affected': [
                        {
                            'package': {'name': MODULE},
                            'ranges': [
                                {'events': [{'fixed': '0.58.1-0.20261009181718-2f1f834330b2'}]}
                            ],
                        }
                    ]
                },
            ),
        ):

            def unexpected(_args: object, **_kwargs: object) -> Never:
                msg = 'Unknown or imported advisory cannot reach a clean-result claim.'
                raise AssertionError(msg)

            with (
                self.subTest(imported=imported),
                tempfile.TemporaryDirectory() as temporary,
                self.assertRaisesRegex(MaintenanceError, 'reviewed module migration'),
            ):
                self.resolve(Path(temporary), unexpected, imported=imported, advisory=advisory)

    def test_empty_or_malformed_import_inventory_cannot_clear_an_advisory(self) -> None:
        """Empty or malformed import inventory cannot clear an advisory."""
        for imported in (b'', b'not a package path\n'):
            with (
                self.subTest(imported=imported),
                tempfile.TemporaryDirectory() as temporary,
                self.assertRaisesRegex(MaintenanceError, 'import inventory'),
            ):
                self.resolve(
                    Path(temporary),
                    lambda *_args, **_kwargs: self.fail('Scanner must not mask an invalid graph'),
                    imported=imported,
                )
