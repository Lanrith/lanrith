"""Proposed compiler fixes must be authenticated and used by the real source scan."""

import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import ClassVar, NamedTuple
from unittest.mock import patch

from automation.common import MaintenanceError, metadata_bundle
from automation.dependencies import inputs
from automation.review import proposal
from tests.support.go_scanner import output as scanner_output


class _ToolResult(NamedTuple):
    """Version and exit statuses returned by the simulated Go toolchain."""

    reported: bytes = b'go1.27.4\n'
    compiler_code: int = 0
    scanner_code: int = 0


_TOOL_RESULT_DEFAULTS = _ToolResult()


class ProposalGoScanTests(unittest.TestCase):
    """Run the source scan with the authenticated Go compiler selected by the proposal."""

    policy: ClassVar[dict[str, list[str]]] = {'go_branches': ['1.26', '1.27']}
    reason: ClassVar[dict[str, str]] = {
        'type': 'security-fix',
        'ecosystem': 'Go',
        'package': 'stdlib',
        'installed': '1.27.3',
        'fixed': '1.27.4',
        'id': 'GO-2026-6859',
    }

    def scan(
        self,
        selected: str = '1.27.4',
        *,
        tools: _ToolResult = _TOOL_RESULT_DEFAULTS,
        reasons: list[dict] | None = None,
        authenticate: Callable[..., object] | None = None,
    ) -> None:
        """Scan the selected Go compiler with the fixture proposal and scanner output."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / '.go-version').write_text(selected + '\n')
            with (
                patch.object(inputs, 'validate_reason', side_effect=authenticate) as validate,
                patch.object(proposal, 'build_tool', side_effect=lambda name: f'/tool/{name}'),
                patch.object(proposal.subprocess, 'run') as command,
            ):
                command.side_effect = [
                    subprocess.CompletedProcess(
                        [], tools.compiler_code, tools.reported, b'SDK diagnostic'
                    ),
                    subprocess.CompletedProcess(
                        [],
                        tools.scanner_code,
                        scanner_output(compiler=selected),
                        b'Scanner diagnostic',
                    ),
                ]
                try:
                    proposal.scan_go(
                        root, '1.27.3', [self.reason] if reasons is None else reasons, self.policy
                    )
                finally:
                    self.calls = command.call_args_list
                    self.validations = validate.call_args_list

    def test_successful_and_failed_scans_fit_the_immutable_metadata_archive(self) -> None:
        """Exercise the actual archiver after scanning, including retained failure evidence."""
        for exit_status in (0, 2):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / 'public-inputs'
                with patch.dict('os.environ', {'LANRITH_EVIDENCE_DIR': str(source)}):
                    if exit_status:
                        with self.assertRaises(MaintenanceError):
                            self.scan(tools=_ToolResult(scanner_code=exit_status))
                    else:
                        self.scan()
                    metadata_bundle(root / 'archived')
                self.assertTrue((root / 'archived/input-evidence.tar.gz').is_file())
                self.assertEqual(len(list(source.iterdir())), 2)

    def test_exact_security_patch_is_verified_before_execution_and_used_for_both_commands(
        self,
    ) -> None:
        """Exact security patch is verified before execution and used for both commands."""
        self.scan()

        self.assertEqual(
            [c.args[0] for c in self.calls],
            [['/tool/go', 'env', 'GOVERSION'], ['/tool/govulncheck', '-json', './...']],
        )
        self.assertEqual(self.validations[0].args[0], self.reason)
        for call in self.calls:
            env = call.kwargs['env']

            self.assertEqual(env['GOTOOLCHAIN'], 'go1.27.4')
            self.assertEqual(env['GOPROXY'], 'https://proxy.golang.org')
            self.assertEqual(env['GOSUMDB'], 'sum.golang.org')
            self.assertEqual(env['GOWORK'], 'off')

    def test_unchanged_reviewed_compiler_still_scans_without_inventing_an_update_reason(
        self,
    ) -> None:
        """Scan an unchanged reviewed compiler and preserve its existing update reasons."""
        self.scan('1.27.3', reasons=[], tools=_ToolResult(reported=b'go1.27.3\n'))

        self.assertEqual(len(self.calls), 2)
        self.assertFalse(self.validations)

    def test_arbitrary_toolchains_or_unjustified_changes_never_execute(self) -> None:
        """Arbitrary toolchains or unjustified changes never execute."""
        for selected in ('1.27.4+auto', '1.27rc1', '1.28.1', '1.26.11', '1.27.2'):
            with self.subTest(selected=selected), self.assertRaises(MaintenanceError):
                self.scan(selected)
            self.assertFalse(self.calls)
        with self.assertRaisesRegex(MaintenanceError, 'matching security-fix'):
            self.scan(reasons=[])
        self.assertFalse(self.calls)

    def test_changed_advisory_evidence_never_executes_the_proposed_sdk(self) -> None:
        """Changed advisory evidence never executes the proposed sdk."""
        with self.assertRaisesRegex(MaintenanceError, 'changed advisory'):
            self.scan(authenticate=MaintenanceError('changed advisory'))
        self.assertFalse(self.calls)

    def test_failed_download_or_wrong_actual_compiler_never_reaches_scanner(self) -> None:
        """Failed download or wrong actual compiler never reaches scanner."""
        for reported, code in ((b'go1.27.3\n', 0), (b'go1.27.4\n', 1)):
            with (
                self.subTest(reported=reported, code=code),
                self.assertRaisesRegex(MaintenanceError, 'exact verified'),
            ):
                self.scan(tools=_ToolResult(reported=reported, compiler_code=code))
            self.assertEqual(len(self.calls), 1)

    def test_reachable_vulnerability_and_incomplete_scan_both_block(self) -> None:
        """Reachable vulnerability and incomplete scan both block."""
        for code in (1, 3):
            with (
                self.subTest(code=code),
                self.assertRaisesRegex(MaintenanceError, 'Reachable Go vulnerability'),
            ):
                self.scan(tools=_ToolResult(scanner_code=code))
