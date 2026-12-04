"""Exercise portable access selectors, ordering and fail-closed validation."""

import copy
import unittest
from pathlib import Path

from lanrith.compiler import render as config
from lanrith.compiler.translation import tun_policy
from lanrith.contracts.release.release import ReleaseError

ROOT = Path(__file__).resolve().parents[4]


class AccessTests(unittest.TestCase):
    """Compile access rules for routed networks and the uplink."""

    def setUp(self) -> None:
        """Load the segmented example so each test can modify its routed access policy."""
        self.value = config.load(ROOT / 'examples/segmented.yaml')

    def firewall(self, rules: list[dict], **settings: object) -> str:
        """Render the firewall with the supplied access rules and settings."""
        value = copy.deepcopy(self.value)
        value['access'] = {'default': 'deny', 'rules': rules, **settings}
        return config.render(value)['etc/nftables.conf']

    def test_network_and_uplink_rules_need_no_component_roles(self) -> None:
        """Network and uplink rules need no component roles."""
        text = self.firewall([{'action': 'allow', 'from': ['home', 'guest'], 'to': 'uplink'}])
        for name in ('lan.10', 'lan.20'):
            self.assertIn(f'"{name}" . 0.0.0.0/0', text)
        self.assertIn('"wan" . 0.0.0.0/0', text)
        self.assertIn('policy drop;', text)
        self.assertNotIn(
            'chain forward { type filter hook forward priority filter; policy accept;', text
        )

    def test_host_ports_and_interface_must_all_match(self) -> None:
        """Host ports and interface must all match."""
        text = self.firewall(
            [
                {
                    'action': 'allow',
                    'from': 'home',
                    'to': {'network': 'guest', 'addresses': '172.20.20.7'},
                    'protocol': 'tcp',
                    'ports': [443, 80],
                }
            ]
        )

        self.assertIn('"lan.10" . 0.0.0.0/0', text)
        self.assertIn('"lan.20" . 172.20.20.7/32', text)
        self.assertIn('meta l4proto tcp tcp dport { 80, 443 }', text)
        self.assertNotIn('"lan.20" . 172.20.20.0/24', text)

    def test_explicit_denies_keep_list_order_for_original_flows(self) -> None:
        """Explicit denies keep list order for original flows."""
        text = self.firewall(
            [
                {
                    'action': 'deny',
                    'from': 'home',
                    'to': {'network': 'uplink', 'addresses': '203.0.113.9'},
                },
                {'action': 'allow', 'from': 'home', 'to': 'uplink'},
            ]
        )
        rules = text.split(' chain tp_access {', 1)[1].split(' }', 1)[0].splitlines()

        self.assertTrue(rules[1].endswith(' drop'))
        self.assertTrue(rules[2].endswith(' goto tp_inherit'))
        self.assertIn('"wan" . 203.0.113.9/32', text)
        forward = text.split(' chain forward {', 1)[1].split(' chain output', 1)[0]

        self.assertIn('ct direction reply', forward)
        self.assertNotIn('ct state established,related accept', forward)

    def test_address_family_is_explicit_or_derived_without_cross_family_matches(self) -> None:
        """Address family is explicit or derived without cross family matches."""
        text = self.firewall(
            [
                {
                    'action': 'allow',
                    'from': ['192.0.2.7', '2001:db8:1::7'],
                    'to': ['198.51.100.8', '2001:db8:2::8'],
                }
            ]
        )
        rules = [line for line in text.splitlines() if 'goto tp_inherit' in line]

        self.assertEqual(len(rules), 2)
        self.assertTrue(any('meta nfproto ipv4' in line for line in rules))
        self.assertTrue(any('meta nfproto ipv6' in line for line in rules))

    def test_mac_state_direction_and_return_flags_are_generic_optional_selectors(self) -> None:
        """MAC state direction and return flags are generic optional selectors."""
        text = self.firewall(
            [
                {
                    'action': 'allow',
                    'from': {
                        'interface': 'lan.20',
                        'addresses': '172.20.20.0/24',
                        'mac': '02:00:00:00:00:07',
                    },
                    'to': 'home',
                    'protocol': 'tcp',
                    'tcp_flags': ['ack'],
                    'states': ['established'],
                    'direction': 'reply',
                }
            ]
        )

        self.assertIn('"lan.20" . 172.20.20.0/24 . 02:00:00:00:00:07', text)
        self.assertIn(
            'ct state { established } ct direction reply tcp flags & (ack) == (ack) goto '
            'tp_inherit',
            text,
        )
        forward = text.split(' chain forward {', 1)[1]

        self.assertLess(
            forward.index('ct state invalid,untracked drop'), forward.index('goto tp_access')
        )

    def test_icmp_types_and_non_transport_protocols_are_supported(self) -> None:
        """ICMP types and non transport protocols are supported."""
        text = self.firewall(
            [
                {
                    'action': 'allow',
                    'from': 'home',
                    'to': 'guest',
                    'protocol': 'icmpv6',
                    'icmp_types': ['echo-reply', 2],
                    'icmp_codes': [0],
                },
                {'action': 'allow', 'from': 'home', 'to': 'uplink', 'protocol': 'esp'},
            ]
        )

        self.assertIn('meta nfproto ipv6', text)
        self.assertIn('meta l4proto ipv6-icmp icmpv6 type { echo-reply, 2 }', text)
        self.assertIn('icmpv6 code { 0 }', text)
        self.assertIn('meta l4proto esp', text)

    def test_default_rules_exclude_invalid_connections(self) -> None:
        """Exclude invalid connections from the default firewall rules."""
        text = self.firewall([{'action': 'allow', 'from': 'home', 'to': 'guest'}])
        forward = text.split(' chain forward {', 1)[1]

        self.assertLess(
            forward.index('ct state invalid,untracked drop'), forward.index('goto tp_access')
        )

    def test_optional_names_survive_compilation_without_changing_firewall_permissions(self) -> None:
        """Optional names survive compilation without changing firewall permissions."""
        rule = {'action': 'allow', 'from': 'home', 'to': 'guest', 'protocol': 'tcp', 'ports': [443]}

        unnamed = self.firewall([rule])
        value = copy.deepcopy(self.value)
        for name in ('Home access to guest web service', 'Lab "web"; accept — café'):
            with self.subTest(name=name):
                value['access'] = {'rules': [{'name': name, **rule}]}

                compiled = config.render(value)
                resolved = config.normalize(value)

                self.assertEqual(resolved['access']['rules'][0]['name'], name)
                self.assertEqual(compiled['etc/nftables.conf'], unnamed)

    def test_names_are_bounded_printable_labels_and_unique_ignoring_case(self) -> None:
        """Names are bounded printable labels and unique ignoring case."""
        rule = {'action': 'allow', 'from': 'home', 'to': 'guest'}
        for name in (
            None,
            False,
            7,
            [],
            {},
            '',
            ' ',
            ' Leading',
            'Trailing ',
            'private-value\nnew rule',
            'private-value\t',
            'private-value\x00',
            'private-value\x1b[31m',
            'private-value\u202e',
            'x' * 97,
        ):
            with self.subTest(name=name), self.assertRaises(ReleaseError) as caught:
                self.firewall([{'name': name, **rule}])
            self.assertNotIn('private-value', str(caught.exception))
        self.firewall([{'name': 'x' * 96, **rule}])

        with self.assertRaises(ReleaseError):
            self.firewall([{'name': 'Web access', **rule}, {'name': 'web ACCESS', **rule}])

    def test_masquerading_is_independent_of_access_permissions(self) -> None:
        """Masquerading is independent of access permissions."""
        value = copy.deepcopy(self.value)
        value['access'] = {'rules': []}
        value['uplink']['masquerade'] = True
        text = config.render(value)['etc/nftables.conf']

        self.assertIn('ip saddr 192.168.10.0/24 oifname "wan" masquerade', text)
        wan_rules = [
            line.strip() for line in text.splitlines() if 'iifname "lan.10" oifname "wan"' in line
        ]

        self.assertEqual(wan_rules, ['iifname "lan.10" oifname "wan" meta nfproto ipv6 drop'])
        value['uplink']['masquerade'] = False
        without_masquerade = config.render(value)['etc/nftables.conf']

        self.assertNotIn('ip saddr 192.168.10.0/24 oifname "wan" masquerade', without_masquerade)
        self.assertEqual(
            text.split(' chain forward {', 1)[1].split('\n }', 1)[0],
            without_masquerade.split(' chain forward {', 1)[1].split('\n }', 1)[0],
        )

    def test_existing_internet_and_connection_files_still_render(self) -> None:
        """Preserve the rendering of existing internet and inter-network access declarations."""
        value = copy.deepcopy(self.value)
        value['access'] = {
            'internet': ['home'],
            'between_networks': [
                {'from': 'home', 'to': 'guest', 'protocol': 'tcp', 'ports': [443]}
            ],
        }
        value['uplink'].pop('masquerade', None)
        text = config.render(value)['etc/nftables.conf']
        before = copy.deepcopy(value)
        ordered = copy.deepcopy(value)
        ordered['access'] = {
            'rules': [
                {'action': 'allow', 'from': 'home', 'to': 'uplink'},
                {
                    'action': 'allow',
                    'from': 'home',
                    'to': 'guest',
                    'protocol': 'tcp',
                    'ports': [443],
                },
            ]
        }
        a, b = (tun_policy.compile_policy(config.normalize(item)) for item in (value, ordered))

        self.assertEqual(a['rules'], b['rules'])
        self.assertEqual(a['declarations'], b['declarations'])
        self.assertEqual(value, before)
        self.assertIn('ip saddr 192.168.10.0/24 oifname "wan" masquerade', text)

    def test_invalid_and_injectable_selectors_are_rejected_without_echoing_values(self) -> None:
        """Invalid and injectable selectors are rejected without echoing values."""
        base = {'action': 'allow', 'from': 'home', 'to': 'guest'}
        changes = (
            {'action': 'accept'},
            {'action': True},
            {'protocol': 'any', 'ports': [443]},
            {'protocol': 'tcp', 'ports': [True]},
            {'protocol': 'udp', 'ports': [53, 53]},
            {'protocol': 'tcp', 'ports': []},
            {'protocol': 'icmp', 'family': 'ipv6'},
            {'family': None},
            {'direction': None},
            {'states': ['arbitrary']},
            {'states': []},
            {'states': ['invalid']},
            {'states': ['untracked']},
            {'from': []},
            {'from': {}},
            {'from': {'network': 'home', 'interface': 'tap0'}},
            {'from': {'addresses': '192.0.2.7/24'}},
            {'from': {'addresses': []}},
            {'from': {'addresses': 'fe80::1%eth0'}},
            {'from': {'mac': 'bad'}},
            {'to': {'mac': '02:00:00:00:00:01'}},
            {'protocol': 'udp', 'tcp_flags': ['ack']},
            {'protocol': 'icmp', 'icmp_types': ['nd-router-advert']},
            {'protocol': 'tcp', 'icmp_codes': [0]},
            {'protocol': 'icmp', 'icmp_codes': [True]},
            {'from': {'interface': 'private-value\nflush ruleset'}},
            {'to': 'private-value; accept'},
            {'description': 'private-value\nnew rule'},
            {'from': '192.0.2.1', 'to': '2001:db8::1'},
        )
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ReleaseError) as caught:
                self.firewall([{**base, **change}])
            self.assertNotIn('private-value', str(caught.exception))

    def test_default_allow_unknown_fields_and_mixed_policy_models_are_rejected(self) -> None:
        """Default allow unknown fields and mixed policy models are rejected."""
        for change in ({'default': 'allow'}, {'internet': ['home']}, {'kubernetes': {}}):
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                self.firewall([], **change)

    def test_expansion_is_bounded_before_configuration_is_admitted(self) -> None:
        """Expansion is bounded before configuration is admitted."""
        rules = [{'action': 'allow', 'from': ['home'] * 16, 'to': ['guest'] * 16}] * 17

        with self.assertRaises(ReleaseError):
            self.firewall(rules)


if __name__ == '__main__':
    unittest.main()
