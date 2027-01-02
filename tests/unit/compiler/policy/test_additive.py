"""Exercise independent installation modes and the owner firewall boundary."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from lanrith.compiler import render, runtime_plan
from lanrith.compiler.credentials import credential_config
from lanrith.compiler.firewall.additive import extension
from lanrith.compiler.policy import additive, additive_units, admission_review
from lanrith.contracts.release.release import ReleaseError
from scripts.qualify.policy_preview import write
from tests.support.policy.additive import enforce, preview, site, translated_site
from tests.support.radius.declarations import scoped
from tests.support.routing import declarations as routing

CONFIG = 'etc/router-policy-agent/agent-v1.json'
READER = 'etc/router-policy-agent/reader-v1.json'
EXTENSION = 'usr/share/lanrith/policy-v3.nft'
EVIDENCE = 'usr/share/lanrith/policy-evidence-v1.json'
PREVIEW = 'usr/lib/lanrith-build/additive-preview.json'
UNITS = additive_units.UNITS


def _transit_site() -> dict:
    """Keep admission on the device network and route replies through a separate LAN."""
    value = site()
    for scope in value['identity']['radius']['admission']['scopes'].values():
        scope['networks'] = ['devices']
    topology = routing.declaration()
    value['groups'] = topology['groups']
    value['routing'] = {
        'bgp': topology['routing']['bgp'],
        'asymmetric_replies': [
            {
                'authorization': 'owner',
                'mode': mode,
                'from': {'network': 'home', 'addresses': 'fd42:1234:5678:10::/64'},
                'to': {'network': 'home', 'group': 'work'},
            }
            for mode in ('tcp_dsr', 'icmp_echo_reply')
        ],
    }
    return value


class AdditiveTests(unittest.TestCase):
    """Ensure a missing or stale owner approval never enables permission writes."""

    def test_independent_ipv6_returns_survive_migration(self) -> None:
        """Admit only reviewed return traffic on a separate transit attachment."""
        value = _transit_site()
        files = render.render(value)
        plan = preview(json.loads(files[CONFIG]))
        plan['admission'] = admission_review.projection(render.normalize(value))
        enforce(value, plan, 'c' * 64)
        active = render.render(value)

        for rules in (
            files['etc/nftables.conf'],
            files[additive.SHADOW_RULES],
            active['etc/nftables.conf'],
        ):
            self.assertIn('tcp flags & (syn | ack | rst) == ack goto tp_asymmetric_allow', rules)
            self.assertIn('icmpv6 type echo-reply goto tp_asymmetric_allow', rules)
            self.assertLess(
                rules.index('jump tp_asymmetric'), rules.index('ct state invalid,untracked drop')
            )

    def test_transit_return_requires_disjoint_authorized_endpoints(self) -> None:
        """A declaration cannot replace the previous guard on a device network."""
        for fault in (
            'implicit',
            'unknown',
            'admitted',
            'unattached',
            'overlap',
            'unrouted',
            'inactive',
        ):
            value = _transit_site()
            reply = value['routing']['asymmetric_replies'][0]
            if fault == 'implicit':
                del reply['authorization']
            elif fault == 'unknown':
                reply['authorization'] = 'automatic'
            elif fault == 'admitted':
                value['identity']['radius']['admission']['scopes']['camera']['networks'].append(
                    'home'
                )
            elif fault == 'unattached':
                reply['from']['addresses'] = 'fd42:1234:5678:50::1'
            elif fault == 'overlap':
                reply['to'] = reply['from'].copy()
            elif fault == 'unrouted':
                del value['routing']['bgp']
            elif fault == 'inactive':
                value['identity']['additive'] = {'mode': 'disabled'}

            with self.subTest(fault=fault), self.assertRaisesRegex(ReleaseError, 'asymmetric repl'):
                render.render(value)

    def test_routed_prefix_cannot_cover_a_protected_route(self) -> None:
        """Check more specific admission and service routes inside a transit prefix."""
        for fault in ('service', 'admission'):
            value = _transit_site()
            value['networks']['home']['routed_prefixes'] = value['groups']['work']
            if fault == 'service':
                nodes = value['routing']['bgp']['peer_groups']['nodes']
                value['groups']['service'] = ['fd42:1234:5678:400::1']
                nodes['import'] = [{'purpose': 'service', 'group': 'service', 'exact': True}]
            else:
                del value['routing']['bgp']
                value['routing']['static_routes'] = [
                    {'network': 'devices', 'to': 'fd42:1234:5678:400::1', 'on_link': True}
                ]

            with (
                self.subTest(fault=fault),
                self.assertRaisesRegex(ReleaseError, 'Owner asymmetric'),
            ):
                render.render(value)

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

    def test_translated_callback_boundary(self) -> None:
        """Keep dynamic and retired NAT64 addresses outside the callback exception."""
        declaration = translated_site()

        files = render.render(declaration)
        rules = files['usr/lib/lanrith-build/additive-shadow.nft']
        ordinary = files['etc/nftables.conf']
        boundary = rules.split(' chain tp_boundary {', 1)[1].split('\n }', 1)[0]

        self.assertEqual(boundary, ordinary.split(' chain tp_boundary {', 1)[1].split('\n }', 1)[0])
        self.assertIn('ip6 daddr != { fd42:1234:5678:16::2 } drop', boundary)
        self.assertNotIn('0xa0000000', boundary)

        site_data = json.loads(files[EVIDENCE])
        translators = {item['interface']: item for item in site_data['translators']}
        self.assertEqual(translators['nat64']['mappings'], [])
        self.assertEqual(len(translators['nat64-internal']['mappings']), 1)
        self.assertEqual(len(translators['nat46']['mappings']), 1)

    def test_reserved_policy_peers(self) -> None:
        """Select only named mappings without opening callbacks or changing shadow traffic."""
        value = translated_site()
        host = 'fd42:1234:5678:33::2'
        retired = 'fd42:1234:5678:33::3'
        value['networks']['devices']['additional_subnets'] = ['fd42:1234:5678:33::/124']
        value['translation']['nat64']['retained_allocations'] = {
            host: '10.250.0.200',
            retired: '10.250.0.201',
        }
        value['groups'] = {'controllers': [host, 'fd42:1234:5678:16::2']}
        before = render.render(value)

        value['identity']['additive']['nat64_sources'] = [{'group': 'controllers'}]
        files = render.render(value)
        facts = json.loads(files[EVIDENCE])
        internal = next(t for t in facts['translators'] if t['interface'] == 'nat64-internal')

        for name in ('etc/nftables.conf', 'etc/tayga-nat64-internal.conf'):
            self.assertEqual(before[name], files[name])
        self.assertNotEqual(json.loads(before[EVIDENCE])['owner_revision'], facts['owner_revision'])
        self.assertEqual(len(internal['mappings']), 2)
        self.assertEqual(
            {row['ipv6'] for row in internal['mappings']}, {host, 'fd42:1234:5678:16::2'}
        )
        self.assertEqual(
            facts['additional_peers'],
            [{'network': 'devices', 'gateway': 'fd42:1234:5678:33::1/124', 'host': host}],
        )
        projected = files[additive.SHADOW_RULES]
        boundary = projected.split(' chain tp_boundary {', 1)[1].split('\n }', 1)[0]
        self.assertIn(
            f'ip6 daddr {{ {host} }} ct direction reply ct state established '
            'ct mark & 0xe0000000 == 0xa0000000 return',
            boundary,
        )
        self.assertNotIn(retired, boundary)
        self.assertEqual(
            projected.split(' chain tp_transit {', 1)[1].split('\n }', 1)[0],
            before[additive.SHADOW_RULES].split(' chain tp_transit {', 1)[1].split('\n }', 1)[0],
        )

    def test_invalid_policy_peers(self) -> None:
        """Reject unresolved, unreserved, ambiguous and non-host source selectors."""
        host = 'fd42:1234:5678:16::3'
        for sources in (
            [],
            [host],
            [host, host],
            ['192.168.22.50'],
            ['fd42:1234:5678:16::/64'],
            [{'network': 'devices'}],
            [{'group': 'missing'}],
            ['any'],
        ):
            value = translated_site()
            value['identity']['additive']['nat64_sources'] = sources
            with self.subTest(sources=sources), self.assertRaises(ReleaseError):
                render.render(value)

        for invalid in ('fd42:1234:5678:16::1', 'fd42:1234:5678:40::3'):
            value = translated_site()
            value['identity']['additive']['nat64_sources'] = [invalid]
            value['translation']['nat64']['retained_allocations'] = {invalid: '10.250.0.200'}
            with self.subTest(invalid=invalid), self.assertRaises(ReleaseError):
                render.render(value)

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
        self.assertNotIn('r3_', files['etc/nftables.conf'])
        self.assertIn('jump r3_fallback', files[additive.SHADOW_RULES])
        baseline = render.render(scoped())['etc/nftables.conf']
        # Only the explicitly configured local directory reader may need
        # extra host output. Forwarded policy and owner state stay identical.
        ordinary = ''.join(
            line
            for line in files['etc/nftables.conf'].splitlines(keepends=True)
            if 'router-policy-reader' not in line
        )
        self.assertEqual(ordinary, baseline)
        self.assertNotIn(UNITS + 'router-policy-helper.service', files)
        self.assertNotIn('lanrith-policy-start.timer', runtime_plan.advisory_timers(declaration))
        self.assertIn('router-policy-start.timer', runtime_plan.advisory_timers(declaration))
        self.assertIn(
            'InaccessiblePaths=-/var/lib/router-policy-v3',
            files[UNITS + 'router-policy-reconcile.service'],
        )
        self.assertNotIn('RuntimeDirectory=', files[UNITS + 'router-policy-reader.service'])
        self.assertIn(
            'LoadCredential=bind-password:', files[UNITS + 'router-policy-reader.service']
        )
        self.assertIn(
            'etc/systemd/system/router-policy-reader.service.d/50-lanrith-credentials.conf', files
        )
        self.assertFalse(
            any(name.startswith('etc/systemd/system/lanrith-policy-') for name in files)
        )

    def test_directory_source_is_an_explicit_transport_choice(self) -> None:
        """Retain a pinned source without changing the proxy or directory identity."""
        for family, address, gateway, source in (
            ('ip', '192.168.10.30', '192.168.10.1', '10.255.254.30'),
            ('ip6', 'fd42:1234:5678:10::30', 'fd42:1234:5678:10::1', 'fd42:1234:5678:fe02::30'),
        ):
            value = site()
            directory = value['identity']['directories']['directory']
            directory.update(url='ldap+starttls://ldap.example.test', addresses=[address])
            original = render.render(value)
            directory['source_service'] = 'radius'
            dedicated = render.render(value)

            self.assertNotIn('chain directory_source', original['etc/nftables.conf'])
            self.assertEqual(original[READER], dedicated[READER])
            proxy = 'usr/share/lanrith/radius.json'
            self.assertEqual(original[proxy], dedicated[proxy])
            self.assertEqual(
                [
                    s.strip()
                    for s in dedicated['etc/nftables.conf'].splitlines()
                    if 'meta iif 0' in s
                ],
                [
                    (
                        'meta iif 0 meta skuid "router-policy-reader" '
                        f'oifname "lan.1" {family} saddr {{ {gateway} }} '
                        f'{family} daddr {address} tcp dport 389 snat {family} to {source}'
                    )
                ],
            )

            value['identity']['additive'] = {'mode': 'disabled'}
            with self.assertRaisesRegex(ReleaseError, 'directory source service'):
                render.render(value)

    def test_clock_access(self) -> None:
        """Query the private command socket as the daemon user without capabilities."""
        files = render.render(site())
        observer = files[UNITS + 'router-policy-clock.service']
        facts = files[UNITS + 'router-policy-facts.service']

        self.assertIn('Wants=router-policy-clock.service', facts)
        self.assertIn('User=_chrony\nGroup=_chrony', observer)
        self.assertIn('ReadWritePaths=-/run/chrony\n', observer)
        self.assertIn('RestrictAddressFamilies=AF_UNIX\n', observer)
        self.assertIn('CapabilityBoundingSet=\n', observer)
        self.assertIn('CapabilityBoundingSet=\n', facts)

    def test_enforce(self) -> None:
        """Keep signed credentials stable while qualifying an exact migration."""
        value = site()
        credentials = credential_config.encoded(render.normalize(value))
        shadow = render.render(value)
        plan = preview(json.loads(shadow[CONFIG]))
        enforce(value, plan, 'c' * 64)
        files = render.render(value)

        self.assertEqual(credential_config.encoded(render.normalize(value)), credentials)
        self.assertEqual(json.loads(files[PREVIEW]), plan)
        self.assertNotIn(additive.SHADOW_RULES, files)
        self.assertEqual(shadow[additive.SHADOW_RULES], files['etc/nftables.conf'])
        self.assertNotIn('implicit_restrictions', files[CONFIG])
        helper = files[UNITS + 'router-policy-helper.service']
        self.assertIn('CAP_NET_ADMIN', helper)
        self.assertIn(
            'RuntimeDirectory=router-policy-reader', files[UNITS + 'router-policy-reader.service']
        )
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

        for target in ['path4', 'path6', 'delivery']:
            lookups = [
                line
                for line in files[EXTENSION].splitlines()
                if '_gate ' in line and line.endswith('_' + target)
            ]
            self.assertEqual(len(lookups), 4)
            for line, bank in zip(lookups, 'abab', strict=True):
                self.assertIn(
                    f'@r3_{bank}_gate numgen inc mod 1 @r3_{bank}_window goto r3_{bank}_{target}',
                    line,
                )

        value['identity']['additive']['generation'] += 1
        with self.assertRaises(ReleaseError):
            render.render(value)

    def test_connection_capacity_is_shared_between_banks(self) -> None:
        """Keep one admission ceiling in front of all dynamic branches."""
        program = extension(['lan0', 'lan1'])
        ceiling = 'ct state new ct mark 0 ct count over 8192 return'

        self.assertEqual(program.count('ct count over'), 1)
        fallback = program.split('chain r3_fallback {', 1)[1]
        self.assertLess(fallback.index(ceiling), fallback.index('@r3_a_gate'))
        self.assertLess(fallback.index(ceiling), fallback.index('@r3_b_gate'))

    def test_shared_prefix_never_authorizes_on_its_own(self) -> None:
        """Every lookup must check the device and service, then erase a missed classifier."""
        lines = extension(['lan0', 'lan1']).splitlines()
        for bank in ('a', 'b'):
            for family in ('4', '6'):
                prefix = f'r3_{bank}_'
                classifiers = [
                    index
                    for index, line in enumerate(lines)
                    if line.endswith(f'map @{prefix}subnet{family}')
                ]
                self.assertEqual(len(classifiers), 12)

                for index in classifiers:
                    classify, lookup, miss = lines[index : index + 3]
                    self.assertIn('meta mark 0 ', classify)
                    self.assertIn(' . meta mark . ct protocol . ct ', lookup)
                    self.assertIn(' proto-src map @', lookup)
                    self.assertNotIn('accept', lookup)
                    if f'@{prefix}match_' in lookup:
                        self.assertIn('ct mark', lookup)
                        self.assertTrue(lookup.endswith(f'goto {prefix}bound{family}'))
                    else:
                        self.assertIn(f'@{prefix}open_', lookup)
                        self.assertNotIn('goto', lookup)

                    self.assertEqual(
                        miss.strip(), 'meta mark != 0 meta mark & 0xf0000000 == 0 meta mark set 0'
                    )

    def test_review_template(self) -> None:
        """Bind the offline projection to the exact shadow site and require observations."""
        with tempfile.TemporaryDirectory() as root:
            source = Path(root) / 'router.yaml'
            source.write_text(json.dumps(site()))
            target = Path(root) / 'review.json'
            write(source, target)
            document = json.loads(target.read_bytes())
            with self.assertRaises(FileExistsError):
                write(source, target)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

        projection = document['admission']
        self.assertEqual(projection['scopes']['fixed']['on_upstream_reject'], 'accept_local')
        self.assertEqual(projection['scopes']['camera']['on_upstream_reject'], 'reject')
        self.assertEqual(projection['services']['home'], {'dhcp4': True, 'dns': True, 'ntp': True})
        self.assertEqual(projection['access'], {'default': 'deny', 'rules': []})
        self.assertIsNone(document['inventory']['previous_image'])
        self.assertIsNone(document['inventory']['scopes'][0]['supplies_selector'])
        self.assertIsNone(document['cases'])
        self.assertIsNone(document['records'])
        self.assertNotIn('bind_dn', json.dumps(document))

    def test_changed_admission_projection(self) -> None:
        """Reject a plan that disguises disabled-account access or omits a scope."""
        for change in ['reject', 'services', 'access', 'omitted']:
            value = site()
            plan = preview(json.loads(render.render(value)[CONFIG]))
            review = plan['admission']
            if change == 'reject':
                review['scopes']['fixed']['on_upstream_reject'] = 'reject'
            elif change == 'services':
                review['services']['home']['dns'] = False
            elif change == 'access':
                review['access']['default'] = 'allow'
            else:
                del review['scopes']['wifi-camera']

            enforce(value, plan, 'c' * 64)
            with self.subTest(change=change), self.assertRaises(ReleaseError):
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
