"""Authenticated recent snapshots preserve PR checks without authorizing releases."""

import datetime as dt
import gzip
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.build.packages import debian_feed
from lanrith.build.release import trust
from lanrith.contracts.release.release import ReleaseError, canonical
from tests.unit.build.packages.test_security import gate

NOW = dt.datetime(2026, 12, 5, 12, tzinfo=dt.UTC)
TAG = 'v0.1.46'


def tracker() -> bytes:
    """Represent the required source coverage with a known Linux fix."""
    return canonical(
        {
            source: {
                'CVE-2026-12345': {
                    'releases': {
                        'trixie': {
                            'status': 'resolved',
                            'fixed_version': '2.0',
                            'urgency': 'high',
                        }
                    }
                }
            }
            for source in ('linux', 'openssl', 'glibc', 'systemd')
        }
    )


def fixture(root: Path, *, stamp: dt.datetime = NOW, mode: str = 'current') -> dict:
    """Write a synthetic selection that binds every downloaded evidence byte."""
    security = canonical(
        {
            'assessed_at': stamp.isoformat(),
            'production_qualified': True,
            'debian_feed': {'mode': mode},
        }
    )
    assets = {'security.json': security, 'tracker.json.gz': gzip.compress(tracker(), mtime=0)}
    selection = {
        'schema': 1,
        'repository': trust.REPOSITORY,
        'version': TAG,
        'source_commit': 'a' * 40,
        'signer_commit': 'b' * 40,
        'security_workflow_commit': 'a' * 40,
        'manifest_sha256': 'c' * 64,
        'builder_digest': 'd' * 64,
        'builder': 'ghcr.io/lanrith/lanrith-builder',
        'files': {name: hashlib.sha256(raw).hexdigest() for name, raw in assets.items()},
    }
    assets.update(
        {'selection.json': canonical(selection), 'selection.json.intoto.jsonl': b'fixture'}
    )
    for name, raw in assets.items():
        (root / name).write_bytes(raw)
    return selection


class DebianFeedTests(unittest.TestCase):
    """Exercise both resilience and the provenance, freshness and promotion boundaries."""

    def test_current_feed_never_uses_a_snapshot(self) -> None:
        """A healthy response remains the sole assessed input."""
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(debian_feed.HTTPSRequest, 'open', return_value=io.BytesIO(tracker())),
            patch.object(debian_feed, 'release_snapshot') as snapshot,
        ):
            result = debian_feed.prepare(Path(temporary), pr_snapshot=True)

        self.assertEqual(result['mode'], 'current')
        snapshot.assert_not_called()

    def test_snapshot_preserves_known_findings_for_the_existing_debian_gate(self) -> None:
        """Fallback replaces unavailable metadata, never the package vulnerability gate."""
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(debian_feed.HTTPSRequest, 'open', return_value=io.BytesIO(b'{}')),
            patch.object(debian_feed, 'release_snapshot', return_value=(tracker(), {})),
        ):
            root = Path(temporary)
            debian_feed.prepare(root, pr_snapshot=True)
            data = json.loads(gzip.decompress((root / 'tracker.json.gz').read_bytes()))
            findings = gate.evaluate(
                [{'source': 'openssl', 'source_version': '1.0'}], data, 'trixie'
            )[0]

        self.assertEqual(findings, [('CVE-2026-12345', 'openssl', '1.0', '2.0', 'available-fix')])

    def test_mutable_releases_and_missing_or_oversized_assets_never_download(self) -> None:
        """Bound the public release transport before any artifact is received."""
        release = {
            'tag_name': TAG,
            'immutable': True,
            'draft': False,
            'prerelease': False,
            'assets': [{'name': name, 'size': 100} for name in debian_feed.ASSETS],
        }
        for changes in (
            {'immutable': False},
            {'draft': True},
            {'prerelease': True},
            {'tag_name': '../untrusted'},
            {'assets': []},
            {
                'assets': [
                    {'name': name, 'size': maximum + 1}
                    for name, maximum in debian_feed.ASSETS.items()
                ]
            },
        ):
            with (
                self.subTest(changes=changes),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(trust, 'build_tool', return_value='/usr/bin/gh'),
                patch.object(
                    trust.subprocess,
                    'run',
                    return_value=subprocess.CompletedProcess(
                        [], 0, canonical(dict(release, **changes))
                    ),
                ) as command,
            ):
                with self.assertRaises(ReleaseError):
                    trust.snapshot_files(Path(temporary), debian_feed.ASSETS)
                command.assert_called_once()

    def test_incomplete_feed_uses_verified_snapshot_only_when_explicitly_enabled(self) -> None:
        """A failed service is visible while the unsigned build retains usable coverage."""
        for enabled in (False, True):
            with (
                self.subTest(enabled=enabled),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(debian_feed.HTTPSRequest, 'open', return_value=io.BytesIO(b'{}')),
                patch.object(
                    debian_feed, 'release_snapshot', return_value=(tracker(), {'age_seconds': 60})
                ) as snapshot,
            ):
                root = Path(temporary)
                if enabled:
                    result = debian_feed.prepare(root, pr_snapshot=True)
                    self.assertEqual(result['mode'], 'snapshot')
                    self.assertEqual(
                        gzip.decompress((root / 'tracker.json.gz').read_bytes()), tracker()
                    )
                    self.assertEqual(
                        result['failed_response_sha256'], hashlib.sha256(b'{}').hexdigest()
                    )
                    snapshot.assert_called_once()
                else:
                    with self.assertRaisesRegex(ReleaseError, 'coverage'):
                        debian_feed.prepare(root)
                    snapshot.assert_not_called()
                    self.assertFalse((root / 'tracker.json.gz').exists())
                self.assertIn('error', json.loads((root / 'debian-feed.json').read_bytes()))

    def test_network_outage_can_use_a_snapshot_without_becoming_current(self) -> None:
        """Transport errors retain their classification and cannot claim current coverage."""
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(debian_feed.HTTPSRequest, 'open', side_effect=TimeoutError('fixture')),
            patch.object(debian_feed, 'release_snapshot', return_value=(tracker(), {})),
        ):
            result = debian_feed.prepare(Path(temporary), pr_snapshot=True)

        self.assertEqual(result['mode'], 'snapshot')
        self.assertEqual(result['error'], 'TimeoutError')

    def test_verified_snapshot_binds_workflow_commits_bytes_and_original_age(self) -> None:
        """Run the actual provenance command builder and verify its trust constraints."""
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(trust, 'build_tool', return_value='/usr/bin/gh'),
            patch.object(
                trust.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'')
            ) as command,
        ):
            root = Path(temporary)
            fixture(root, stamp=NOW - dt.timedelta(hours=20))
            raw, result = debian_feed.verified_snapshot(root, TAG, NOW)

        self.assertEqual(raw, tracker())
        self.assertEqual(result['age_seconds'], 20 * 3600)
        arguments = command.call_args.args[0]
        for option, expected in (
            ('--repo', trust.REPOSITORY),
            ('--signer-workflow', trust.WORKFLOW),
            ('--source-ref', 'refs/heads/main'),
            ('--source-digest', 'a' * 40),
            ('--signer-digest', 'b' * 40),
        ):
            self.assertEqual(arguments[arguments.index(option) + 1], expected)
        self.assertIn('--deny-self-hosted-runners', arguments)

    def test_failed_attestation_or_changed_asset_cannot_supply_a_snapshot(self) -> None:
        """An immutable release label alone is insufficient evidence."""
        for change in ('attestation', 'security.json', 'tracker.json.gz'):
            with (
                self.subTest(change=change),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(trust, 'build_tool', return_value='/usr/bin/gh'),
                patch.object(
                    trust.subprocess,
                    'run',
                    return_value=subprocess.CompletedProcess([], int(change == 'attestation'), b''),
                ),
            ):
                root = Path(temporary)
                fixture(root)
                if change != 'attestation':
                    (root / change).write_bytes(b'altered')
                with self.assertRaises(ReleaseError):
                    debian_feed.verified_snapshot(root, TAG, NOW)

    def test_stale_future_and_previous_fallback_snapshots_are_rejected(self) -> None:
        """Do not extend an outage indefinitely or relabel previous fallback evidence."""
        for stamp, mode in (
            (NOW - dt.timedelta(days=8), 'current'),
            (NOW + dt.timedelta(seconds=1), 'current'),
            (NOW, 'snapshot'),
        ):
            with (
                self.subTest(stamp=stamp, mode=mode),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(trust, 'verify_selection'),
            ):
                root = Path(temporary)
                fixture(root, stamp=stamp, mode=mode)
                with self.assertRaises(ReleaseError):
                    debian_feed.verified_snapshot(root, TAG, NOW)

    def test_context_requires_unsigned_pr_workflow_and_cannot_be_used_by_release(self) -> None:
        """Neither a flag nor a main or fork repository workflow grants fallback authority."""
        environment = {
            'GITHUB_ACTIONS': 'true',
            'GITHUB_EVENT_NAME': 'pull_request',
            'GITHUB_REPOSITORY': trust.REPOSITORY,
            'GITHUB_REF': 'refs/pull/142/merge',
            'GITHUB_WORKFLOW_REF': trust.REPOSITORY
            + '/.github/workflows/package-check.yml@refs/pull/142/merge',
        }
        self.assertTrue(debian_feed.allow_pr_snapshot(environment))
        for field, value in (
            ('GITHUB_EVENT_NAME', 'workflow_dispatch'),
            ('GITHUB_REF', 'refs/heads/main'),
            ('GITHUB_REPOSITORY', 'untrusted/fork'),
            ('GITHUB_WORKFLOW_REF', trust.WORKFLOW + '@refs/heads/main'),
        ):
            with self.subTest(field=field):
                self.assertFalse(debian_feed.allow_pr_snapshot(dict(environment, **{field: value})))


if __name__ == '__main__':
    unittest.main()
