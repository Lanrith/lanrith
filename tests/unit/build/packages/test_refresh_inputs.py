"""Security proposals can include today's fixes without selecting future snapshots."""

import datetime as dt
import hashlib
import importlib.util
import json
import re
import unittest
from pathlib import Path

from automation.dependencies.inputs import lock_values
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

    def test_selected_security_repair_inputs_are_fixed_and_digest_bound(self) -> None:
        """Selected security repair inputs are fixed and digest bound."""
        root = source.parents[2]
        alloy = json.loads((root / 'builders/alloy/source.json').read_text())
        exporter = json.loads((root / 'builders/node-exporter/source.json').read_text())
        selection = json.loads((root / 'build-inputs.json').read_text())
        policy = json.loads((root / 'security/policy.json').read_text())

        self.assertGreaterEqual(tuple(map(int, alloy['go_version'].split('.'))), (1, 27, 3))
        self.assertGreaterEqual(
            tuple(map(int, exporter['go_version'].removeprefix('go').split('.'))), (1, 26, 10)
        )
        self.assertEqual(policy['required_exact_packages']['alloy'], alloy['package_version'])
        self.assertEqual(
            policy['required_exact_packages']['prometheus-node-exporter'],
            exporter['package_version'],
        )
        unbound = lock_values((root / 'builders/unbound-source.lock').read_bytes())[
            'UNBOUND_VERSION'
        ]
        self.assertEqual(policy['required_exact_packages']['unbound'], unbound)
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
        ui_patch = (root / 'builders/alloy/ui-dependencies.patch').read_text()
        for dependency, minimum in (
            ('@vitest/mocker', (4, 1, 12)),
            ('undici', (7, 30, 1)),
            ('minimatch', (11, 0, 10)),
            ('vite', (7, 3, 7)),
            ('cross-spawn', (7, 1, 1)),
            ('react-router', (7, 18, 5)),
        ):
            with self.subTest(dependency=dependency):
                # A minimum security floor must accept later verified patches.
                # Exact historical versions would break every future update.
                prefix = (
                    'https://registry.npmjs.org/'
                    + dependency
                    + '/-/'
                    + dependency.rsplit('/', 1)[-1]
                    + '-'
                )
                selected = re.findall(
                    r'^\+\s+"resolved": "' + re.escape(prefix) + r'([0-9]+\.[0-9]+\.[0-9]+)\.tgz"',
                    ui_patch,
                    re.MULTILINE,
                )
                self.assertTrue(selected, dependency)
                self.assertTrue(
                    all(tuple(map(int, value.split('.'))) >= minimum for value in selected),
                    dependency,
                )
        recipes = {
            path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (root / 'builders').rglob('*')
            if path.is_file() and '__pycache__' not in path.parts
        }
        self.assertEqual(selection['custom_package_inputs'], recipes)
