"""Security proposals can include today's fixes without selecting future snapshots."""

import datetime as dt
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

from lanrith.contracts.release.release import ReleaseError

source = Path(__file__).resolve().parents[4] / 'scripts/maintenance/refresh_inputs.py'
spec = importlib.util.spec_from_file_location('refresh_inputs', source)
refresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(refresh)


class SnapshotSelectionTests(unittest.TestCase):
    """Choose the Debian snapshot used to resolve the image's package inputs."""

    def test_default_uses_the_current_utc_hour_including_same_day_fixes(self) -> None:
        """Default uses the current utc hour including same day fixes."""
        now = dt.datetime(2026, 10, 16, 11, 17, 55, tzinfo=dt.timezone(dt.timedelta(hours=1)))

        self.assertEqual(refresh.snapshot(now=now), '20261016T100000Z')
        self.assertEqual(
            refresh.snapshot(now=now.replace(hour=1, minute=0, second=0)), '20261016T000000Z'
        )

    def test_explicit_snapshot_rejects_invalid_or_future_dates(self) -> None:
        """Explicit snapshot rejects invalid or future dates."""
        now = dt.datetime(2026, 10, 16, 10, 17, tzinfo=dt.UTC)

        self.assertEqual(refresh.snapshot('20261016T061025Z', now=now), '20261016T061025Z')
        for value in (
            '20261016T110000Z',
            '20260230T100000Z',
            '20261016T100000',
            '20261016T100000Z\n',
            'latest',
            None,
        ):
            with self.subTest(value=value):
                if value is None:
                    with self.assertRaises(ReleaseError):
                        refresh.snapshot(now=now.replace(tzinfo=None))
                else:
                    with self.assertRaises((ReleaseError, ValueError)):
                        refresh.snapshot(value, now=now)

    def test_only_the_published_tayga_is_selected(self) -> None:
        """Keep the image and security policy on one published translator."""
        root = source.parents[2]
        packages = json.loads((root / 'mkosi/packages.json').read_bytes())['packages']
        policy = json.loads((root / 'security/policy.json').read_bytes())
        pin = json.loads((root / 'builders/published-packages.json').read_bytes())['tayga']

        self.assertEqual([item for item in packages if 'tayga' in item], ['lanrith-tayga-internal'])
        self.assertIn('tayga', policy['forbidden_packages'])
        self.assertEqual(
            policy['required_exact_packages']['lanrith-tayga-internal'], pin['package_version']
        )
        self.assertEqual(
            pin['binary']['url'],
            f'https://github.com/apalrd/tayga/releases/download/{pin["tag"]}/'
            f'tayga-{pin["tag"]}-linux-amd64',
        )

    def test_selected_security_repair_inputs_are_fixed_and_digest_bound(self) -> None:
        """Selected security repair inputs are fixed and digest bound."""
        root = source.parents[2]
        toolchain = json.loads((root / 'builders/mkosi/go-toolchain.json').read_text())
        exporter = json.loads((root / 'builders/node-exporter/source.json').read_text())
        selection = json.loads((root / 'build-inputs.json').read_text())
        policy = json.loads((root / 'security/policy.json').read_text())

        self.assertGreaterEqual(tuple(map(int, toolchain['go_version'].split('.'))), (1, 27, 3))
        self.assertGreaterEqual(
            tuple(map(int, exporter['go_version'].removeprefix('go').split('.'))), (1, 26, 10)
        )
        published = json.loads((root / 'builders/published-packages.json').read_bytes())
        self.assertEqual(
            policy['required_exact_packages']['alloy'], published['alloy']['package_version']
        )
        self.assertNotIn('unbound', policy['local_package_sources'])
        for name in published['vpp']:
            self.assertEqual(policy['required_exact_packages'][name], published['vpp_version'])
        self.assertEqual(
            policy['required_exact_packages']['prometheus-node-exporter'],
            exporter['package_version'],
        )
        for name in ('libunbound8', 'unbound-anchor'):
            self.assertEqual(
                policy['required_exact_packages'][name],
                policy['required_exact_packages']['unbound'],
            )
        for component, minimum in (
            ('discovery-bridge', (0, 1, 1)),
            ('router-policy-agent', (0, 1, 4)),
        ):
            pin = selection['component_releases'][component]

            self.assertGreaterEqual(
                tuple(map(int, pin['tag'].removeprefix('v').split('.'))), minimum
            )
            names = (
                ['discovery-bridge']
                if component == 'discovery-bridge'
                else ['router-policy-reader', 'router-policy-helper', 'router-policy-collector']
            )
            for name in names:
                self.assertEqual(policy['required_exact_packages'][name], pin['tag'][1:])
                self.assertEqual(policy['local_package_sources'][name]['version'], pin['tag'][1:])
        for name, expected in selection['custom_package_inputs'].items():
            self.assertEqual(hashlib.sha256((root / name).read_bytes()).hexdigest(), expected, name)
