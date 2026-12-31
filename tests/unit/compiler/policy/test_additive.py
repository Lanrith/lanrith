"""Exercise independent installation modes and the owner firewall boundary."""

import hashlib
import json
import unittest

from lanrith.compiler import render, runtime_plan
from lanrith.compiler.credentials import credential_config
from lanrith.compiler.policy import additive_units
from lanrith.contracts.release.release import ReleaseError
from tests.support.policy.additive import enforce, preview, site
from tests.support.radius.declarations import scoped

CONFIG = 'etc/router-policy-agent/agent-v1.json'
READER = 'etc/router-policy-agent/reader-v1.json'
EXTENSION = 'usr/share/lanrith/policy-v3.nft'
EVIDENCE = 'usr/share/lanrith/policy-evidence-v1.json'
PREVIEW = 'usr/lib/lanrith-build/additive-preview.json'
UNITS = additive_units.UNITS


class AdditiveTests(unittest.TestCase):
    """Ensure a missing or stale owner approval never enables permission writes."""

    def test_default_and_explicit_disabled(self) -> None:
        """Keep the scoped proxy available when no firewall enrollment is selected."""
        for explicit in (False, True):
            declaration = scoped()
            if explicit:
                declaration['identity']['additive'] = {'mode': 'disabled'}
            files = render.render(declaration)

            self.assertNotIn(CONFIG, files)
            self.assertNotIn(EXTENSION, files)
            self.assertNotIn('r3_fallback', files['etc/nftables.conf'])
            self.assertIn('usr/share/lanrith/radius.json', files)

    def test_shadow(self) -> None:
        """Bind the reader independently and keep privileged workers out of shadow."""
        declaration = site()
        files = render.render(declaration)
        owner = json.loads(files[CONFIG])
        site_data = json.loads(files[EVIDENCE])
        reader = json.loads(files[READER])
        digest = hashlib.sha256(
            json.dumps(reader, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()
        ).hexdigest()

        self.assertEqual(owner['mode'], 'shadow')
        self.assertEqual(owner['installation']['directory_authority'], digest)
        self.assertEqual(owner['installation']['topology'], site_data['topology'])
        self.assertNotIn('bind_dn', files[CONFIG])
        self.assertNotIn(PREVIEW, files)
        self.assertNotIn(UNITS + 'router-policy-helper.service', files)
        self.assertNotIn('lanrith-policy-start.timer', runtime_plan.advisory_timers(declaration))
        self.assertIn('router-policy-start.timer', runtime_plan.advisory_timers(declaration))
        self.assertIn(
            'InaccessiblePaths=-/var/lib/router-policy-v3',
            files[UNITS + 'router-policy-reconcile.service'],
        )
        self.assertIn(
            'LoadCredential=bind-password:', files[UNITS + 'router-policy-reader.service']
        )
        self.assertIn(
            'etc/systemd/system/router-policy-reader.service.d/50-lanrith-credentials.conf', files
        )
        self.assertFalse(
            any(name.startswith('etc/systemd/system/lanrith-policy-') for name in files)
        )

    def test_enforce(self) -> None:
        """Keep signed credentials stable while qualifying an exact migration."""
        value = site()
        credentials = credential_config.encoded(render.normalize(value))
        plan = preview(json.loads(render.render(value)[CONFIG]))
        enforce(value, plan, 'c' * 64)
        files = render.render(value)

        self.assertEqual(credential_config.encoded(render.normalize(value)), credentials)
        self.assertEqual(json.loads(files[PREVIEW]), plan)
        self.assertNotIn('implicit_restrictions', files[CONFIG])
        helper = files[UNITS + 'router-policy-helper.service']
        self.assertIn('CAP_NET_ADMIN', helper)
        self.assertNotIn('lanrith-records', helper)
        self.assertIn('lanrith-records', files[UNITS + 'router-policy-collector.service'])
        self.assertIn('Before=sleep.target', files[UNITS + 'router-policy-before-sleep.service'])
        self.assertIn(
            'router-policy-recover disable', files[UNITS + 'router-policy-before-sleep.service']
        )
        self.assertIn('jump r3_fallback\n  drop', files['etc/nftables.conf'])
        self.assertIn(
            f'ct state established,related ct direction reply ct mark {0x4C520001} accept',
            files['etc/nftables.conf'],
        )
        self.assertNotIn('flush ruleset', files[EXTENSION])
        self.assertIn('flags interval, timeout', files[EXTENSION])

        value['identity']['additive']['generation'] += 1
        with self.assertRaises(ReleaseError):
            render.render(value)

    def test_invalid_declarations(self) -> None:
        """Require supported providers, scopes and stable directory identities."""
        for change in (
            {'mode': 'enforce'},
            {'mode': 'live'},
            {'mode': 'disabled'},
            {'provider': 'other'},
            {'provider': 'samba_ad'},
            {'page_size': -1},
            {'generation': 0},
            {'timing': {'unknown': 1}},
            {'capacity': True},
            {'migration': {}},
        ):
            value = site()
            value['identity']['additive'].update(change)
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                render.render(value)

        for change in ({'id': 'dn'}, {'active': 'invalid(filter)'}, {'policy': 'member'}):
            value = site()
            value['identity']['additive']['mapping'].update(change)
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                render.render(value)
