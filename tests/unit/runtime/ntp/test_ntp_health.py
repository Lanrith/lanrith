"""NTP health retains its service identity, original age and unavailable state."""

import json
import runpy
import unittest
from pathlib import Path
from unittest import mock

from lanrith.compiler import render as config
from tests.support.metrics.declarations import fixture


class NtpHealthTests(unittest.TestCase):
    """Preserve the Chrony observer's identity, original sample age and failure state."""

    def test_exporter_selection_and_namespace(self) -> None:
        """The service account exposes only tracking to the fixed proxy path."""
        value = fixture()
        self.assertFalse(any('chrony-exporter' in name for name in config.render(value)))
        value['services']['ntp']['enabled'] = True
        files = config.render(value)
        self.assertTrue(json.loads(files['usr/share/lanrith/metrics.json'])['chrony'])
        unit = files['usr/lib/systemd/system/lanrith-chrony-exporter.service']
        self.assertIn('User=_chrony\nGroup=_chrony', unit)
        firewall = files['etc/lanrith/services.nft']
        self.assertIn('tcp dport 9123 accept', firewall)
        self.assertIn('ct direction reply ct state established tcp sport 9123 accept', firewall)
        self.assertIn('--web.listen-address=127.0.0.1:9123', unit)
        self.assertIn('NetworkNamespacePath=/run/netns/lanrith-services', unit)
        self.assertNotIn(
            'SupplementaryGroups=_chrony',
            files['usr/lib/systemd/system/lanrith-router-metrics.service'],
        )

    def test_client_qualification_uses_selected_families_and_omissions(self) -> None:
        """Client qualification uses selected families and omissions."""
        qualify = runpy.run_path(
            str(Path(__file__).resolve().parents[4] / 'scripts/qualify/ntp/qualify_ntp_client.py')
        )['qualify']
        measure = mock.Mock(
            side_effect=lambda target, _scopes: {'family': target.version, 'accepted': True}
        )
        with mock.patch.dict(qualify.__globals__, measure=measure):
            value = config.normalize(fixture())

            self.assertEqual(qualify(value, 'home')['result'], 'not-selected')
            measure.assert_not_called()
            raw = fixture()
            raw['services']['ntp']['enabled'] = True
            raw['networks']['home']['ipv6'] = {'subnet_id': 1}
            raw['addressing']['services'] = {
                'ipv4': '172.30.40.0/24',
                'ipv6': 'fd42:1234:5678:700::/64',
            }

            self.assertEqual(
                [r['family'] for r in qualify(config.normalize(raw), 'home')['measurements']],
                [4, 6],
            )
            self.assertEqual(str(measure.call_args.args[0]), 'fd42:1234:5678:700::40')
            raw['networks']['home'].pop('ipv6')
            raw['networks']['home']['ra'] = False

            self.assertEqual(
                [r['family'] for r in qualify(config.normalize(raw), 'home')['measurements']], [4]
            )
            del (
                raw['networks']['home']['ipv4'],
                raw['networks']['home']['dhcp4'],
                raw['networks']['home']['ra'],
            )
            raw['networks']['home']['ipv6'] = {'subnet_id': 1}

            self.assertEqual(
                [r['family'] for r in qualify(config.normalize(raw), 'home')['measurements']], [6]
            )
            raw['networks']['home']['ntp'] = False

            self.assertEqual(qualify(config.normalize(raw), 'home')['result'], 'not-selected')
            with self.assertRaises(ValueError):
                qualify(value, 'misspelling')
