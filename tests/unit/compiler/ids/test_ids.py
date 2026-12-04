"""IDS captures only the selected WAN and grants no forwarding permission."""

import tempfile
import unittest
from pathlib import Path

import yaml

from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.compiler.firewall import firewall
from lanrith.compiler.ids import ids
from tests.support.network.intent import minimal


class IDSTests(unittest.TestCase):
    """Check the generated IDS capture policy and its service boundaries."""

    def test_capture_configuration_has_no_inline_or_download_path(self) -> None:
        """Capture configuration has no inline or download path."""
        value = minimal()
        value['observability'] = {'ids': {'enabled': True}}

        normalized = config.normalize(value)
        files = ids.render(normalized)
        settings = yaml.safe_load(files['etc/suricata/lanrith.yaml'])

        self.assertEqual(settings['rule-files'], ['suricata.rules'])
        self.assertEqual(settings['default-rule-path'], '/usr/share/lanrith')
        self.assertEqual([entry['interface'] for entry in settings['af-packet']], ['wan'])
        self.assertNotIn('copy-mode', settings['af-packet'][0])
        self.assertNotIn('nfq', settings)
        self.assertEqual(settings['capture'], {'disable-offloading': False})
        unit = files['usr/lib/systemd/system/lanrith-ids.service']

        self.assertIn('User=lanrith-ids', unit)
        self.assertIn('CapabilityBoundingSet=CAP_NET_RAW\n', unit)
        self.assertIn('MemoryMax=512M', unit)
        self.assertIn('TasksMax=32', unit)

        before = firewall.render(normalized)
        value['observability']['ids']['enabled'] = False

        disabled = config.normalize(value)

        self.assertEqual(ids.render(disabled), {})
        self.assertEqual(firewall.render(disabled), before)

    def test_enabled_detector_is_an_explicit_boot_health_requirement(self) -> None:
        """Enabled detector is an explicit boot health requirement."""
        value = minimal()
        value['observability'] = {'ids': {'enabled': True}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic assembly input')
            build.assembly(value, base, root / 'enabled', version='0.1.0', sequence=9)
            overlay = root / 'enabled/mkosi.extra'

            self.assertIn(
                'lanrith-ids.service',
                (overlay / 'usr/lib/systemd/system/lanrith-health.service').read_text(),
            )
            self.assertTrue(
                (
                    overlay / 'usr/lib/systemd/system/multi-user.target.wants/lanrith-ids.service'
                ).is_symlink()
            )
            value['observability']['ids']['enabled'] = False

            files = config.render(value)

            self.assertFalse(any('suricata' in name or 'lanrith-ids' in name for name in files))


if __name__ == '__main__':
    unittest.main()
