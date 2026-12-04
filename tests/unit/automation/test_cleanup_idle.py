"""Idle cleanup must not create an endless audit handoff cycle."""

import datetime as dt
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Unpack
from unittest.mock import patch

from automation import common
from automation.maintenance import cleanup
from tests.support.automation import GitHubRequestOptions

ROOT = Path(__file__).resolve().parents[3]


class IdleCleanupTests(unittest.TestCase):
    """Exclude cleanup's own temporary handoffs from subsequent cleanup runs."""

    def test_cleanup_ignores_its_own_small_one_day_handoffs(self) -> None:
        """Exclude the cleanup job's own short-lived handoff artifacts."""
        clock = dt.datetime(2026, 10, 23, 12, tzinfo=dt.UTC)
        artifacts = [
            {
                'id': n,
                'name': name,
                'size_in_bytes': 100,
                'expired': False,
                'workflow_run': {'id': n},
            }
            for n, name in enumerate(
                (
                    'cleanup-plan',
                    'cleanup-result',
                    'attested-maintenance-cleanup-1',
                    'qualified-release',
                ),
                1,
            )
        ]

        def get(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list:
            if '/actions/caches?' in endpoint:
                return [{'total_count': 0, 'actions_caches': []}]
            if kwargs.get('paginate'):
                return [{'artifacts': artifacts}]
            return {
                'name': 'Release'
                if endpoint.endswith('/4')
                else 'Clean completed Actions handoffs',
                'status': 'completed',
                'updated_at': (clock - dt.timedelta(hours=3)).isoformat(),
            }

        value = cleanup.plan('Lanrith/lanrith', get=get, clock=clock)

        self.assertEqual([a['id'] for a in value['artifacts']], [4])

    def test_cli_marks_an_empty_plan_as_no_work_for_the_workflow_gate(self) -> None:
        """Mark an empty CLI plan as idle so the workflow can skip cleanup."""
        spec = importlib.util.spec_from_file_location(
            'security_updates_cli', ROOT / 'scripts/maintenance/security_updates.py'
        )
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / 'plan.json'
            flags = root / 'outputs'
            with (
                patch.object(
                    sys,
                    'argv',
                    [
                        'security_updates.py',
                        'cleanup',
                        '--repository',
                        'Lanrith/lanrith',
                        '--output',
                        str(output),
                    ],
                ),
                patch.dict(os.environ, {'GITHUB_OUTPUT': str(flags)}),
                patch.object(
                    cli.cleanup, 'plan', return_value={'schema': 1, 'artifacts': [], 'bytes': 0}
                ),
            ):
                cli.main()

            self.assertEqual(flags.read_text(), 'has-artifacts=false\n')

    def test_paginated_api_limit_does_not_shrink_to_the_source_input_limit(self) -> None:
        """Paginated API limit does not shrink to the source input limit."""
        raw = b'{"padding":"' + b'x' * (9 * 1024 * 1024) + b'"}'

        with self.assertRaises(common.MaintenanceError):
            common.document(raw)

        result = subprocess.CompletedProcess([], 0, raw, b'')
        with patch('subprocess.run', return_value=result):
            self.assertEqual(
                len(common.api('repos/Lanrith/lanrith/releases')['padding']), 9 * 1024 * 1024
            )
