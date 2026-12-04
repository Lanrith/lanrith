"""Cache retention must protect useful generations and refuse unsafe deletion races."""

import copy
import datetime as dt
import importlib.util
import os
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Unpack
from unittest.mock import patch

from automation.common import MaintenanceError
from automation.maintenance import cache_cleanup, cleanup
from tests.support.automation import GitHubRequestOptions

ACTIVE_AFTER_OBSERVATIONS = 2
EVICTED_CACHE_ID = 7


REPO = 'Lanrith/lanrith'
CLOCK = dt.datetime(2026, 11, 4, 9, tzinfo=dt.UTC)
ROOT = Path(__file__).resolve().parents[3]


class GitHub:
    """Simulate the GitHub endpoints for workflow runs and build caches."""

    def __init__(self) -> None:
        """Seed the cache inventory and record subsequent deletion requests."""
        self.caches = [self.cache(n) for n in range(1, 8)]
        self.runs = {100 + n: self.run(n) for n in range(1, 8)}
        self.active = []
        self.deleted = []
        self.after_delete = None

    def cache(self, n: int, *, age: int | None = None) -> dict:
        """Construct one cache with a predictable identity and creation time."""
        created = CLOCK - dt.timedelta(hours=age if age is not None else (8 - n) * 3)
        return {
            'id': n,
            'key': 'lanrith-build-v1-Linux-X64-' + 'a' * 64 + '-' + str(100 + n) + '-1',
            'ref': 'refs/heads/main',
            'version': 'b' * 64,
            'size_in_bytes': 100,
            'created_at': created.isoformat(),
            'last_accessed_at': created.isoformat(),
        }

    def run(self, n: int) -> dict:
        """Return the release run that owns the selected cache."""
        return {
            'id': 100 + n,
            'run_attempt': 1,
            'name': 'Release',
            'path': '.github/workflows/release.yml',
            'event': 'push',
            'head_branch': 'main',
            'head_sha': f'{n:040x}',
            'status': 'completed',
            'conclusion': 'success',
            'updated_at': (CLOCK - dt.timedelta(hours=2)).isoformat(),
            'head_repository': {'full_name': REPO},
        }

    def __call__(self, endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> list | dict | None:
        """Serve cache and run queries and record accepted deletion requests."""
        if kwargs.get('method') == 'DELETE':
            self.assert_cache_endpoint(endpoint)
            identity = int(endpoint.rsplit('/', 1)[-1])
            self.deleted.append(identity)
            self.caches = [c for c in self.caches if c['id'] != identity]
            if self.after_delete:
                self.after_delete(identity)
            return None
        if '/actions/caches?' in endpoint:
            if not kwargs.get('paginate'):
                message = 'Cache listings require pagination.'
                raise AssertionError(message)
            return [{'total_count': len(self.caches), 'actions_caches': copy.deepcopy(self.caches)}]
        if '/actions/runs?status=' in endpoint:
            if not kwargs.get('paginate'):
                message = 'Run listings require pagination.'
                raise AssertionError(message)
            state = endpoint.split('status=', 1)[1].split('&', 1)[0]
            values = [r for r in self.active if r['status'] == state]
            return [{'total_count': len(values), 'workflow_runs': copy.deepcopy(values)}]
        if '/actions/runs/' in endpoint:
            return copy.deepcopy(self.runs[int(endpoint.rsplit('/', 1)[-1])])
        raise AssertionError(endpoint)

    def assert_cache_endpoint(self, endpoint: str) -> None:
        """Check that the delete request names a cache in the fixture repository."""
        if not endpoint.startswith('repos/' + REPO + '/actions/caches/'):
            message = 'Unexpected cache endpoint: ' + endpoint
            raise AssertionError(message)


class BuildCacheCleanupTests(unittest.TestCase):
    """Protect the newest usable build caches while retiring obsolete generations."""

    def setUp(self) -> None:
        """Create a fresh GitHub cache and workflow inventory for each cleanup case."""
        self.github = GitHub()

    def plan(self) -> dict:
        """Plan cache cleanup against the fixture inventory and clock."""
        return cache_cleanup.plan(REPO, get=self.github, clock=CLOCK)

    def execute(self, record: dict) -> dict:
        """Execute the cache plan and keep a copy of each reported progress update."""
        self.progress = []
        return cache_cleanup.execute(
            record,
            request=self.github,
            clock=CLOCK,
            progress=lambda value: self.progress.append(copy.deepcopy(value)),
        )

    def test_keep_two_successful_sources_and_select_only_oldest_obsolete_caches(self) -> None:
        """Keep two successful sources and select only oldest obsolete caches."""
        record = self.plan()

        self.assertEqual([c['id'] for c in record['caches']], [1, 2, 3, 4, 5])
        self.assertEqual([c['id'] for c in record['protected_successful']], [7, 6])
        self.assertEqual(record['bytes'], 500)

    def test_multiple_attempts_of_one_source_do_not_crowd_out_the_previous_source(self) -> None:
        """Multiple attempts of one source do not crowd out the previous source."""
        self.github.runs[106]['head_sha'] = self.github.runs[107]['head_sha']

        record = self.plan()

        self.assertEqual([c['id'] for c in record['protected_successful']], [7, 5])
        self.assertIn(6, [c['id'] for c in record['caches']])

    def test_other_repositories_keys_and_refs_are_never_addressed(self) -> None:
        """Other repositories keys and refs are never addressed."""
        for slug in ('router-policy-agent', 'discovery-bridge'):
            self.assertEqual(
                cache_cleanup.plan(
                    'Lanrith/' + slug, get=lambda *_args, **_kwargs: self.fail('unexpected API')
                )['caches'],
                [],
            )
        for change in (
            {'key': 'owner-private-data'},
            {'ref': 'refs/pull/9/merge'},
            {'key': 'lanrith-build-v1-../../authority'},
        ):
            with self.subTest(change=change):
                self.github = GitHub()
                self.github.caches[0].update(change)

                self.assertNotIn(1, [c['id'] for c in self.plan()['caches']])

    def test_minimum_generation_floor_never_prunes_two_remaining_caches(self) -> None:
        """Minimum generation floor never prunes two remaining caches."""
        self.github.caches = self.github.caches[-2:]

        self.assertEqual(self.plan()['caches'], [])

    def test_recent_access_and_future_clock_skew_are_protected(self) -> None:
        """Recent access and future clock skew are protected."""
        for accessed in (
            CLOCK - dt.timedelta(minutes=30),
            CLOCK + dt.timedelta(minutes=1),
        ):
            self.github.caches[0]['last_accessed_at'] = accessed.isoformat()

            self.assertNotIn(1, [c['id'] for c in self.plan()['caches']])

    def test_unknown_and_running_producers_are_protected(self) -> None:
        """Unknown and running producers are protected."""
        for change in (
            {'path': '.github/workflows/untrusted.yml'},
            {'head_branch': 'feature'},
            {'head_repository': {'full_name': 'attacker/repo'}},
            {'head_repository': None},
            {'conclusion': None},
            {'status': 'in_progress'},
        ):
            with self.subTest(change=change):
                self.github = GitHub()
                self.github.runs[101].update(change)

                self.assertNotIn(1, [c['id'] for c in self.plan()['caches']])

    def test_only_one_recent_failed_release_cache_gets_the_extra_retry_window(self) -> None:
        """Reserve the extended retry window for a single recently failed release cache."""
        for n, age in ((8, 4), (9, 3)):
            self.github.caches.append(self.github.cache(n, age=age))
            self.github.runs[100 + n] = self.github.run(n)
            self.github.runs[100 + n]['conclusion'] = 'failure'
        record = self.plan()

        self.assertNotIn(9, [c['id'] for c in record['caches']])
        self.assertIn(8, [c['id'] for c in record['caches']])
        self.github.caches[-1].update(self.github.cache(9, age=25))
        self.github.caches[-2].update(self.github.cache(8, age=26))

        self.assertTrue({8, 9} <= {c['id'] for c in self.plan()['caches']})

    def test_pending_or_active_workflows_defer_pruning_but_cleanup_does_not_block_itself(
        self,
    ) -> None:
        """Pending or active workflows defer pruning but cleanup does not block itself."""
        for state in ('queued', 'in_progress', 'waiting', 'pending', 'requested'):
            self.github.active = [
                {
                    'id': 900,
                    'path': '.github/workflows/new-consumer.yml',
                    'status': state,
                    'head_branch': 'main',
                }
            ]

            self.assertEqual(self.plan()['caches'], [])
        self.github.active = [
            {
                'id': 900,
                'path': '.github/workflows/cleanup-artifacts.yml',
                'status': 'in_progress',
                'head_branch': 'main',
            }
        ]

        self.assertEqual(len(self.plan()['caches']), 5)

    def test_api_enumeration_and_deletion_budgets_are_bounded(self) -> None:
        """API enumeration and deletion budgets are bounded."""

        def incomplete(_endpoint: str, **_kwargs: object) -> list:
            return [{'total_count': 1000, 'actions_caches': []}]

        with self.assertRaises(MaintenanceError):
            cache_cleanup.plan(REPO, get=incomplete, clock=CLOCK)
        self.github.caches.append(copy.deepcopy(self.github.caches[0]))

        with self.assertRaises(MaintenanceError):
            self.plan()
        self.github = GitHub()
        self.github.caches = [self.github.cache(n, age=100 - n) for n in range(1, 41)]
        self.github.runs = {100 + n: self.github.run(n) for n in range(1, 41)}

        self.assertEqual(len(self.plan()['caches']), 20)

    def test_count_race_restarts_the_whole_read_and_keeps_active_consumers(self) -> None:
        """Count race restarts the whole read and keeps active consumers."""
        changed = [{'total_count': 2, 'workflow_runs': [{'id': 900}]}]
        stable = [{'total_count': 1, 'workflow_runs': [{'id': 901, 'status': 'in_progress'}]}]
        with (
            patch.object(cache_cleanup.time, 'sleep') as sleep,
            patch.object(self, 'github', side_effect=[changed, stable]) as get,
        ):
            rows = cache_cleanup.rows(
                get,
                'repos/' + REPO + '/actions/runs?status=in_progress&per_page=100',
                'workflow_runs',
            )

        self.assertEqual(rows, stable[0]['workflow_runs'])
        self.assertEqual(get.call_count, 2)
        self.assertEqual(sleep.call_args.args, (0.5,))
        self.assertTrue(all(c.kwargs == {'paginate': True} for c in get.call_args_list))

    def test_unstable_inventory_exhausts_three_reads_without_deleting(self) -> None:
        """Defer deletion when three successive reads cannot establish a stable inventory."""
        original = self.github
        count = 0

        def unstable(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> list:
            nonlocal count
            if '/actions/runs?status=' in endpoint:
                count += 1
                return [{'total_count': 1, 'workflow_runs': []}]
            return original(endpoint, **kwargs)

        with patch.object(cache_cleanup.time, 'sleep'):
            result = cache_cleanup.plan(REPO, get=unstable, clock=CLOCK)

        self.assertEqual(count, 3)
        self.assertEqual(result['caches'], [])
        self.assertIn('three bounded reads', result['inventory_deferred'])
        self.assertEqual(len(result['retained']), len(original.caches))
        self.assertEqual(original.deleted, [])

    def test_unstable_cache_consumers_do_not_block_independent_completed_artifact_cleanup(
        self,
    ) -> None:
        """Unstable cache consumers do not block independent completed artifact cleanup."""

        def get(endpoint: str, **kwargs: Unpack[GitHubRequestOptions]) -> dict | list:
            if '/actions/artifacts?' in endpoint:
                return [
                    {
                        'artifacts': [
                            {
                                'id': 1,
                                'name': 'untrusted-build-cache-1',
                                'size_in_bytes': 1000,
                                'expired': False,
                                'workflow_run': {'id': 101},
                            }
                        ]
                    }
                ]
            if '/actions/runs?status=' in endpoint:
                return [{'total_count': 1, 'workflow_runs': []}]
            return self.github(endpoint, **kwargs)

        with patch.object(cache_cleanup.time, 'sleep'):
            record = cleanup.plan(REPO, get=get, clock=CLOCK)

        self.assertEqual([a['id'] for a in record['artifacts']], [1])
        self.assertEqual(record['build_caches']['caches'], [])
        self.assertIn('inventory_deferred', record['build_caches'])

    def test_inventory_becoming_unstable_during_execution_defers_remaining_cache_deletes(
        self,
    ) -> None:
        """Defer the remaining deletions if the inventory changes during execution."""
        record = self.plan()
        original = cache_cleanup.active
        observations = 0

        def active(repo: str, get: Callable[..., dict | list]) -> list:
            nonlocal observations
            observations += 1
            if observations > ACTIVE_AFTER_OBSERVATIONS:
                msg = 'changing'
                raise cache_cleanup.InventoryChangedError(msg)
            return original(repo, get)

        with patch.object(cache_cleanup, 'active', side_effect=active):
            result = self.execute(record)

        self.assertEqual(result['deleted'], [1])
        self.assertEqual([c['id'] for c in result['deferred']], [2, 3, 4, 5])
        self.assertTrue(
            all(c['reason'] == 'active-workflow-inventory-unstable' for c in result['deferred'])
        )

    def test_malformed_inventory_is_not_retried(self) -> None:
        """Malformed inventory is not retried."""
        with (
            patch.object(cache_cleanup.time, 'sleep') as sleep,
            patch.object(
                self, 'github', return_value=[{'total_count': 1, 'workflow_runs': [{'id': '900'}]}]
            ) as get,
            self.assertRaisesRegex(MaintenanceError, 'identities are malformed'),
        ):
            cache_cleanup.rows(
                get, 'repos/' + REPO + '/actions/runs?status=queued', 'workflow_runs'
            )
        self.assertEqual(get.call_count, 1)
        sleep.assert_not_called()

    def test_exact_revalidated_plan_deletes_only_obsolete_caches_and_records_bytes(self) -> None:
        """Exact revalidated plan deletes only obsolete caches and records bytes."""
        result = self.execute(self.plan())

        self.assertEqual(self.github.deleted, [1, 2, 3, 4, 5])
        self.assertEqual(result['deleted_bytes'], 500)
        self.assertEqual(result['result'], 'pass')
        self.assertEqual(self.progress[-1], result)
        self.assertEqual({c['id'] for c in self.github.caches}, {6, 7})

    def test_forged_plan_cannot_delete_a_current_protected_generation_or_change_policy(
        self,
    ) -> None:
        """Forged plan cannot delete a current protected generation or change policy."""
        record = self.plan()
        record['caches'] = [record['protected_successful'][0]]

        result = self.execute(record)

        self.assertEqual(self.github.deleted, [])
        self.assertEqual(result['deferred'][0]['id'], 7)
        record['policy']['successful_sources'] = 0

        with self.assertRaises(MaintenanceError):
            self.execute(record)

    def test_expired_plan_is_rejected_before_any_delete(self) -> None:
        """Expired plan is rejected before any delete."""
        record = self.plan()
        record['created_at'] = (CLOCK - dt.timedelta(hours=3)).isoformat()

        with self.assertRaises(MaintenanceError):
            self.execute(record)
        self.assertEqual(self.github.deleted, [])

    def test_recently_accessed_or_externally_evicted_cache_is_not_claimed_deleted(self) -> None:
        """Recently accessed or externally evicted cache is not claimed deleted."""
        record = self.plan()
        self.github.caches[0]['last_accessed_at'] = CLOCK.isoformat()

        result = self.execute(record)

        self.assertNotIn(1, result['deleted'])
        self.assertEqual(result['deferred'][0]['id'], 1)
        self.github = GitHub()

        record = self.plan()
        self.github.caches = self.github.caches[1:]

        result = self.execute(record)

        self.assertEqual(result['already_absent'], [1])
        self.assertNotIn(1, self.github.deleted)

    def test_consumer_starting_during_cleanup_defers_every_remaining_candidate(self) -> None:
        """Preserve the remaining candidates when a consumer starts using the cache."""

        def start(_: int) -> None:
            self.github.active = [
                {
                    'id': 900,
                    'path': '.github/workflows/release.yml',
                    'status': 'queued',
                    'head_branch': 'main',
                }
            ]

        record = self.plan()
        self.github.after_delete = start

        result = self.execute(record)

        self.assertEqual(result['deleted'], [1])
        self.assertEqual([c['id'] for c in result['deferred']], [2, 3, 4, 5])

    def test_retained_floor_disappearing_stops_further_deletions(self) -> None:
        """Retained floor disappearing stops further deletions."""

        def evict(_: int) -> None:
            self.github.caches = [c for c in self.github.caches if c['id'] != EVICTED_CACHE_ID]

        record = self.plan()
        self.github.after_delete = evict

        result = self.execute(record)

        self.assertEqual(result['deleted'], [1])
        self.assertEqual(result['deferred'][0]['reason'], 'retained-floor-changed')

    def test_producer_rerun_after_partial_cleanup_preserves_actual_progress_and_blocks(
        self,
    ) -> None:
        """Producer rerun after partial cleanup preserves actual progress and blocks."""

        def rerun(_: int) -> None:
            self.github.runs[102]['run_attempt'] = 2

        record = self.plan()
        self.github.after_delete = rerun

        with self.assertRaises(MaintenanceError):
            self.execute(record)
        self.assertEqual(self.github.deleted, [1])
        self.assertEqual(self.progress[-1]['result'], 'blocked')

    def test_cache_only_work_uses_the_existing_workflow_gate_and_signed_cleanup_result(
        self,
    ) -> None:
        """Cache only work uses the existing workflow gate and signed cleanup result."""
        spec = importlib.util.spec_from_file_location(
            'cache_cleanup_cli', ROOT / 'scripts/maintenance/security_updates.py'
        )
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        nested = self.plan()
        record = {
            'schema': 1,
            'kind': 'temporary-artifact-cleanup',
            'repository': REPO,
            'artifacts': [],
            'bytes': 0,
            'build_caches': nested,
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            flags = root / 'outputs'
            with (
                patch.object(
                    sys,
                    'argv',
                    [
                        'security_updates.py',
                        'cleanup',
                        '--repository',
                        REPO,
                        '--output',
                        str(root / 'plan.json'),
                    ],
                ),
                patch.dict(os.environ, {'GITHUB_OUTPUT': str(flags)}),
                patch.object(cli.cleanup, 'plan', return_value=record),
            ):
                cli.main()

            self.assertEqual(flags.read_text(), 'has-artifacts=true\n')
        with (
            patch.object(cleanup, 'api', side_effect=self.github),
            patch.object(cache_cleanup.dt, 'datetime', wraps=dt.datetime) as clock,
        ):
            clock.now.return_value = CLOCK

            result = cleanup.execute(record)

        self.assertEqual(result['deleted'], [])
        self.assertEqual(result['build_caches']['deleted'], [1, 2, 3, 4, 5])
        self.assertEqual(result['result'], 'pass')
