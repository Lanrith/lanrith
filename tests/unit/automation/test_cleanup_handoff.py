"""The actual cache handoff is eligible only after its consuming run finishes."""

import datetime as dt
import unittest
from pathlib import Path
from typing import Unpack

import yaml

from automation.maintenance import cleanup
from tests.support.automation import GitHubRequestOptions

ROOT = Path(__file__).resolve().parents[3]


class CacheHandoffCleanupTests(unittest.TestCase):
    """Retain cache handoffs until their consuming workflow finishes."""

    def test_maintenance_completion_recovers_handoffs_after_missed_cleanup_schedule(self) -> None:
        """Recover missed cleanup handoffs when the maintenance run completes."""
        workflow = yaml.safe_load((ROOT / '.github/workflows/cleanup-artifacts.yml').read_text())
        trigger = workflow[True]['workflow_run']
        completed = dt.datetime(2026, 11, 27, 1, 50, 15, tzinfo=dt.UTC)
        artifact = {
            'id': 1,
            'name': 'untrusted-build-cache-1',
            'size_in_bytes': 2 * 1024**3,
            'expired': False,
            'workflow_run': {'id': 45914589328},
        }

        def get(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list:
            if '/actions/caches?' in endpoint:
                return [{'total_count': 0, 'actions_caches': []}]
            if kwargs.get('paginate'):
                return [{'artifacts': [artifact]}]
            return {'name': 'Release', 'status': 'completed', 'updated_at': completed.isoformat()}

        # The 02:50 cleanup correctly retained the 01:50 release handoff.
        early = cleanup.plan('Lanrith/lanrith', get=get, clock=completed + dt.timedelta(hours=1))

        self.assertEqual(early['artifacts'], [])
        # Any surviving maintenance schedule can wake cleanup after the grace
        # period, even when no more builds or hourly cleanup runs arrive.
        for source in ('security-audit.yml', 'update-inputs.yml', 'maintenance-reconcile.yml'):
            with self.subTest(source=source):
                maintenance = yaml.safe_load((ROOT / '.github/workflows' / source).read_text())

                self.assertTrue(maintenance[True]['schedule'])
                self.assertIn(maintenance['name'], trigger['workflows'])
                self.assertEqual(trigger['types'], ['completed'])

                recovered = cleanup.plan(
                    'Lanrith/lanrith', get=get, clock=completed + dt.timedelta(hours=7)
                )

                self.assertEqual([a['id'] for a in recovered['artifacts']], [artifact['id']])
                self.assertEqual(recovered['bytes'], artifact['size_in_bytes'])

    def test_workflow_cache_handoff_keeps_active_and_recent_consumers(self) -> None:
        """Workflow cache handoff keeps active and recent consumers."""
        workflow = yaml.safe_load((ROOT / '.github/workflows/restore-cache.yml').read_text())
        upload = next(
            step for step in workflow['jobs']['restore']['steps'] if step.get('id') == 'upload'
        )
        name = upload['with']['name'].replace('${{ github.run_attempt }}', '1')

        self.assertEqual(upload['with']['retention-days'], 1)

        clock = dt.datetime(2026, 10, 24, 6, tzinfo=dt.UTC)
        artifacts = [
            {
                'id': number,
                'name': name,
                'size_in_bytes': 2 * 1024**3,
                'expired': False,
                'workflow_run': {'id': number},
            }
            for number in range(1, 5)
        ]
        runs = {
            number: {
                'name': 'Package qualification' if number == 1 else 'Release',
                'status': 'completed',
                'updated_at': (clock - dt.timedelta(hours=3)).isoformat(),
            }
            for number in range(1, 5)
        }
        runs[2]['status'] = 'in_progress'
        runs[3]['updated_at'] = (clock - dt.timedelta(hours=1)).isoformat()

        def get(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list:
            if '/actions/caches?' in endpoint:
                return [{'total_count': 0, 'actions_caches': []}]
            if kwargs.get('paginate'):
                return [{'artifacts': artifacts}]
            return runs[int(endpoint.rsplit('/', 1)[-1])]

        result = cleanup.plan('Lanrith/lanrith', get=get, clock=clock)

        self.assertEqual([artifact['id'] for artifact in result['artifacts']], [1, 4])
        self.assertEqual(result['bytes'], 4 * 1024**3)
