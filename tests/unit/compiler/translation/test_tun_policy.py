"""TUN compilation retains selector conjunctions, ordering and bounded code."""

import ipaddress as ip
import json
import unittest

from lanrith.compiler import intent
from lanrith.compiler import render as config
from lanrith.compiler.firewall import firewall
from lanrith.compiler.policy import policy_agent
from lanrith.compiler.translation import tun_policy
from lanrith.contracts.release.release import ReleaseError
from tests.native.translation.nat64_native import declaration as nat64_declaration
from tests.support.policy.policy_agent import declaration as directory_declaration
from tests.support.translation.nat46 import declaration as nat46_declaration


def controller_declaration() -> dict:
    """Build one managed reservation behind an explicit controller rule."""
    raw = directory_declaration()
    raw['networks']['home']['vlan'] = 1
    raw['translation'] = {'nat64': {'enabled': True}}
    raw['networks']['devices']['dhcp4'] = {
        'pools': ['192.168.22.100-192.168.22.150'],
        'reservations': [{'mac': '02:00:00:00:00:11', 'address': '192.168.22.11'}],
    }
    raw['access']['rules'][1].update(
        {
            'protocol': 'tcp',
            'to': {'network': 'devices', 'addresses': '192.168.22.11'},
            'allow_unbound_destination': True,
        }
    )
    return raw


class TunPolicyTests(unittest.TestCase):
    """Preserve the interface, address and transport scope of translated permissions."""

    def test_unbound_controller_retains_history_and_checks_both_legs(self) -> None:
        """The physical guards enforce the retained mappings and reservation."""
        raw = controller_declaration()
        retained = {'fd42:1234:5678:10::84': '10.255.223.89'}

        files = config.render(raw, retained_allocations=retained)
        program = files['etc/nftables.conf']
        identity = program.split(' chain tp_identity {')[1].split('\n }')[0]
        wire = files['usr/lib/lanrith-build/policy-egress.nft']

        self.assertLess(identity.index('@tp_history4'), identity.index('tcp dport { 6053 }'))
        self.assertIn('iifname "nat64-internal" ip saddr { ', identity)
        self.assertIn('10.255.223.89', identity)
        self.assertIn('ip daddr 192.168.22.11 tcp dport { 6053 } ct direction original', identity)
        self.assertIn('ether saddr 02:00:00:00:00:11 ip saddr 192.168.22.11', identity)
        self.assertIn('tcp sport { 6053 } ct state established ct direction reply', identity)
        self.assertIn('ct original ip daddr 192.168.22.11 ct original proto-dst { 6053 }', program)
        self.assertIn(
            'ip saddr 192.168.22.1 ip daddr 192.168.22.11 tcp dport { 6053 } '
            'ether daddr 02:00:00:00:00:11 return',
            wire,
        )
        self.assertLess(wire.index('@tp_history4'), wire.index('tcp dport { 6053 }'))

    def test_native_controller_still_uses_the_ordered_acl(self) -> None:
        """Skip only binding checks with a matching source host and interface."""
        raw = controller_declaration()
        raw['access']['rules'][1]['from'] = {'network': 'home', 'addresses': '192.168.10.12'}

        files = config.render(raw)
        program = files['etc/nftables.conf']
        acl = program.split(' chain tp_access {')[1].split('\n }')[0]

        self.assertIn('ip saddr { 192.168.10.12 } oifname', program)
        self.assertNotIn('chain tp_reserved_requests', program)
        self.assertLess(acl.index('drop'), acl.index('tcp dport { 6053 }'))
        self.assertIn('tcp dport { 6053 } goto tp_owner', acl)

    def test_unbound_permission_rejects_ambiguous_or_delegated_access(self) -> None:
        """Never turn a wildcard or a delegated grant into static access."""
        for change in (
            {'from': 'home'},
            {'from': {'group': 'automation'}},
            {'from': {'network': 'home', 'addresses': '192.168.10.0/24'}},
            {'from': {'network': 'devices', 'addresses': '192.168.22.12'}},
            {'to': 'devices'},
            {'to': {'network': 'devices', 'addresses': '192.168.22.12'}},
            {'authorization': 'directory'},
            {'authorization': 'inherit'},
            {'ports': []},
            {'protocol': 'udp'},
            {'allow_unbound_destination': 'true'},
        ):
            raw = controller_declaration()
            raw['access']['rules'][1].update(change)

            with self.subTest(change=change), self.assertRaises(ReleaseError):
                config.normalize(raw)

        with self.assertRaisesRegex(ReleaseError, 'TUN firewall'):
            config.render(controller_declaration(), access_backend='legacy')

    def test_nat64_partial_permission_keeps_interface_address_mac_and_port(self) -> None:
        """NAT64 partial permission keeps interface address MAC and port."""
        raw = nat64_declaration()
        raw['access']['rules'] = [
            {
                'action': 'allow',
                'authorization': 'owner',
                'protocol': 'tcp',
                'ports': [443],
                'from': {
                    'network': 'home',
                    'addresses': 'fd42:1234:5678:10::2',
                    'mac': '02:00:00:00:01:02',
                },
                'to': {'network': 'servers', 'addresses': '192.0.2.2'},
            }
        ]

        value = config.normalize(raw)
        program = tun_policy.compile_policy(value)

        self.assertEqual(program['access_rules'], 1)
        self.assertIn('ether saddr', program['rules'][0])
        self.assertIn('tcp dport { 443 }', program['rules'][0])

        data = '\n'.join(program['declarations'])

        self.assertIn('"lan" . fd42:1234:5678:10::2/128 . 02:00:00:00:01:02', data)
        self.assertIn('"nat64-internal" . fd42:1234:5678:fd65::c000:202/128', data)
        self.assertNotIn('"nat64-internal" . fd42:1234:5678:fd65::/96', data)

    def test_source_group_alternatives_do_not_mix_attachment_and_address(self) -> None:
        """Source group alternatives do not mix attachment and address."""
        value = config.normalize(nat64_declaration())
        compiler = tun_policy.Compiler(value)
        rows = set().union(
            *(
                compiler.sources(compiler.endpoint(endpoint, source=True), 6)
                for endpoint in (
                    {'network': 'home', 'addresses': 'fd42:1234:5678:10::2'},
                    {'network': 'guest', 'addresses': 'fd42:1234:5678:20::2'},
                )
            )
        )

        self.assertIn(('lan', ip.ip_network('fd42:1234:5678:10::2'), None), rows)
        self.assertNotIn(('lan', ip.ip_network('fd42:1234:5678:20::2'), None), rows)

    def test_ipv4_source_to_wan_does_not_emit_an_unreachable_ipv6_callback(self) -> None:
        """IPv4 source to wan does not emit an unreachable IPv6 callback."""
        raw = nat64_declaration()
        raw['access']['rules'] = [
            {
                'action': 'deny',
                'from': {'network': 'servers', 'addresses': '192.0.2.2'},
                'to': 'uplink',
            }
        ]

        program = tun_policy.compile_policy(config.normalize(raw))

        self.assertEqual(program['access_rules'], 1)
        self.assertIn('meta nfproto ipv4', program['rules'][0])

    def test_mapping_count_changes_data_instead_of_copying_policy(self) -> None:
        """Mapping count changes data instead of copying policy."""
        counts = []
        for size in (1, 6, 60):
            raw = nat46_declaration()
            raw['access']['rules'] = [raw['access']['rules'][1]]
            raw['translation']['nat46']['mappings'] = {
                'service' + str(i): {
                    'ipv4': '10.255.200.' + str(i + 2),
                    'ipv6': 'fd42:1234:5678:20::' + format(i + 10, 'x'),
                }
                for i in range(size)
            }

            program = tun_policy.compile_policy(config.normalize(raw))
            counts.append(program['access_rules'])
        self.assertEqual(counts, [3, 3, 3])

    def test_nat46_ptb_requires_its_transit_tuple_before_general_reply_rules(self) -> None:
        """NAT46 ptb requires its transit tuple before general reply rules."""
        raw = nat46_declaration()
        raw['addressing']['ula_prefix'] = 'fd18:ac10:70::/48'
        raw['hardware']['interfaces']['servers']['name'] = 'service-link'
        raw['translation']['nat64'] = {'enabled': True}
        raw['translation']['nat46']['mappings'] = {
            'one': {'ipv4': '10.255.200.8', 'ipv6': 'fd18:ac10:70:20::29'}
        }

        value = config.normalize(raw)
        text = firewall.render(value, access_backend='tun')
        component = intent.translations(value)['nat46']
        prefix = component['prefix']
        scope = f'  oifname "{component["interface"]}" icmpv6 type packet-too-big'
        rules = [line for line in text.splitlines() if line.startswith(scope)]
        expected = [
            f'{scope} icmpv6 code 0 ip6 daddr {prefix} ct '
            f'state related ct mark {tun_policy.TRANSIT} '
            f'ct direction {direction} ct {quoted} ip6 saddr {prefix} '
            f'ct {quoted} ip6 daddr {{ fd18:ac10:70:20::29 }} accept'
            for direction, quoted in (('reply', 'original'), ('original', 'reply'))
        ]

        self.assertEqual(rules, [*expected, scope + ' drop'])
        boundary = text.split(' chain tp_boundary {', 1)[1].split('\n }', 1)[0]
        for rule in rules:
            self.assertIn(rule, boundary)
        forward = text.split(' chain forward {', 1)[1].split('\n }', 1)[0]

        self.assertLess(
            forward.index('oifname { "nat46", "nat64", "nat64-internal" } drop'),
            forward.index('jump tp_boundary'),
        )
        self.assertLess(
            forward.index('jump tp_boundary'), forward.index('ct direction reply ct mark')
        )
        self.assertIn(
            'ct state related ct mark '
            + str(tun_policy.OWNER)
            + ' ct direction original ct original ip saddr { 10.255.200.8 } accept',
            text,
        )

    def test_address_lists_and_network_groups_do_not_copy_transport_clauses(self) -> None:
        """Address lists and network groups do not copy transport clauses."""
        raw = nat64_declaration()
        raw['groups'] = {
            'sources': [
                {
                    'network': 'home',
                    'addresses': ['fd42:1234:5678:10::' + format(i + 2, 'x') for i in range(60)],
                }
            ]
        }
        raw['access']['rules'] = [
            {
                'action': 'allow',
                'from': {'group': 'sources'},
                'to': {'translation': 'nat64'},
                'protocol': ['tcp', 'udp', 'icmp'],
                'authorization': 'owner',
            }
        ]

        self.assertEqual(tun_policy.compile_policy(config.normalize(raw))['access_rules'], 3)

    def test_ordered_deny_and_terminal_directory_survive_a_later_owner_allow(self) -> None:
        """Ordered deny and terminal directory survive a later owner allow."""
        value = config.normalize(directory_declaration())
        program = tun_policy.compile_policy(value)

        self.assertTrue(program['rules'][0].endswith('drop'))

        directory = next(
            i for i, line in enumerate(program['rules']) if line.endswith('goto tp_directory')
        )

        self.assertGreater(directory, 0)

        code = '\n'.join(tun_policy.definitions(value))

        self.assertIn(
            f'chain tp_directory {{ ct mark set {tun_policy.DIRECTORY} goto tp_fresh;', code
        )
        self.assertIn('ct original proto-dst @tp_grants6 accept\n  drop\n }', code)

    def test_directory_grants_follow_every_static_rule(self) -> None:
        """Keep explicit deny and owner decisions ahead of both grant directions."""
        raw = directory_declaration()
        raw['access']['rules'] = raw['access']['rules'][:2]
        value = config.normalize(raw)

        baseline = policy_agent.baseline(value)['network_model']['rules']
        packet_rules = tun_policy.compile_policy(value)['rules']
        static = intent.access(value)['rules']

        self.assertEqual(len(static), 3)
        self.assertEqual(baseline[0]['action'], 'deny')
        self.assertEqual([rule['authorization'] for rule in baseline[1:3]], ['owner', 'owner'])
        self.assertEqual(len(baseline), 7)
        for rule in baseline[3:]:
            self.assertEqual(rule['authorization'], 'directory')
            self.assertIn(rule['protocol'], ('tcp', 'udp'))
            self.assertIn([{'interface': 'lan.22'}], [rule['from'], rule['to']])
            self.assertEqual(
                {endpoint['interface'] for endpoint in rule['from'] + rule['to']},
                {'lan', 'lan.22'},
            )

        self.assertTrue(packet_rules[0].endswith('drop'))
        self.assertTrue(packet_rules[-9].endswith('goto tp_owner'))
        self.assertTrue(all(line.endswith('goto tp_directory') for line in packet_rules[-8:]))

    def test_directory_fallback_requires_managed_networks(self) -> None:
        """Leave unmanaged forwarding on the original default drop."""
        value = config.normalize(directory_declaration())
        for policy in (
            {'enabled': False, 'networks': ['devices']},
            {'enabled': True, 'networks': []},
        ):
            value['identity']['policy'] = policy

            self.assertEqual(intent.tun_access_rules(value), intent.access(value)['rules'])

    def test_rule_names_and_descriptions_leave_enforcement_unchanged(self) -> None:
        """Rule names and descriptions leave enforcement unchanged."""
        raw = nat64_declaration()
        before = tun_policy.definitions(config.normalize(raw))
        for i, rule in enumerate(raw['access']['rules']):
            rule.update(name='Description ' + str(i), description='Owner metadata')
        self.assertEqual(tun_policy.definitions(config.normalize(raw)), before)

    def test_inherit_recognizes_a_managed_peer_after_nat64(self) -> None:
        """Recognize a managed peer after NAT64 when applying inherited access."""
        raw = directory_declaration()
        raw['translation'] = {'nat64': {'enabled': True}}

        value = config.normalize(raw)
        text = '\n'.join(tun_policy.definitions(value))

        self.assertIn(
            'iifname "nat64-internal" ip6 saddr fd42:1234:5678:fd65::c0a8:1600/120 goto '
            'tp_directory',
            text,
        )
        self.assertIn(
            'oifname "nat64-internal" ip6 daddr fd42:1234:5678:fd65::c0a8:1600/120 goto '
            'tp_directory',
            text,
        )
        self.assertLess(
            tun_policy.forward().index('  ct status & 512 != 0 drop'),
            tun_policy.forward().index(
                '  ct state established,related ct direction '
                f'reply ct mark {tun_policy.OWNER} accept'
            ),
        )

    def test_retained_source_assignments_bound_both_tayga_and_callback_guards(self) -> None:
        """Bind TAYGA mappings and callback guards to the retained source assignments."""
        raw = nat64_declaration()
        raw['access']['rules'].append(
            {
                'action': 'allow',
                'from': 'fd42:1234:5678:10::2',
                'to': {'translation': 'nat64'},
                'authorization': 'owner',
            }
        )
        value = config.normalize(raw)
        retained = {'fd42:1234:5678:10::2': '10.255.223.200'}

        text = '\n'.join(tun_policy.definitions(value, retained))

        self.assertIn('oifname "nat64-internal" ip daddr { 10.255.223.200 }', text)
        self.assertIn('ip6 daddr != { fd42:1234:5678:10::2 } drop', text)
        self.assertIn('oifname "nat64" meta nfproto ipv4 drop', text)
        self.assertNotIn('dynamic.map', text)

    def test_each_enablement_combination_removes_disabled_components(self) -> None:
        """Each enablement combination removes disabled components."""
        for nat64 in (False, True):
            for nat46 in (False, True):
                raw = nat64_declaration()
                raw['translation']['nat64']['enabled'] = nat64
                raw['translation']['nat46'] = nat46_declaration()['translation']['nat46']
                raw['translation']['nat46']['enabled'] = nat46
                raw['access']['rules'] = []

                text = '\n'.join(tun_policy.definitions(config.normalize(raw)))
                with self.subTest(nat64=nat64, nat46=nat46):
                    self.assertEqual('oifname "nat64"' in text, nat64)
                    self.assertEqual('oifname "nat46"' in text, nat46)
                    self.assertEqual('map tp_routes4' in text, nat64)
                    self.assertEqual('map tp_routes6' in text, nat46)

    def test_declared_route_partition_excludes_lans_from_wan(self) -> None:
        """Declared route partition excludes lans from wan."""
        value = config.normalize(nat64_declaration())
        routes = tun_policy.route_scopes(value, 4)
        for address, expected in (('192.0.2.2', 'servers'), ('93.184.216.2', 'wan')):
            matches = [
                interface for prefix, interface in routes if ip.ip_address(address) in prefix
            ]

            self.assertEqual(matches, [expected])

    def test_longest_prefix_static_route_retains_its_attachment(self) -> None:
        """Longest prefix static route retains its attachment."""
        value = config.normalize(nat64_declaration())
        value['routing'] = {
            'static_routes': [{'to': '198.51.100.0/24', 'network': 'servers', 'on_link': True}]
        }

        routes = tun_policy.route_scopes(value, 4)

        self.assertEqual(
            [interface for prefix, interface in routes if ip.ip_address('198.51.100.9') in prefix],
            ['servers'],
        )

    def test_unknown_backend_is_rejected_and_tun_is_the_default(self) -> None:
        """Unknown backend is rejected and TUN is the default."""
        value = config.normalize(nat64_declaration())

        self.assertEqual(firewall.render(value), firewall.render(value, access_backend='tun'))
        with self.assertRaises(ReleaseError):
            firewall.render(value, access_backend='unknown')

        text = firewall.render(value, access_backend='tun')
        for retired in ('timeout 2s', 'meta mark & 0xff000000', 'chain n64_first', '_pending'):
            self.assertNotIn(retired, text)
        self.assertIn('oifname "nat64" meta nfproto ipv6', text)
        self.assertIn('iifname "nat64-internal" meta nfproto ipv6', text)
        self.assertIn(
            'iifname "nat46" meta nfproto ipv4',
            firewall.render(config.normalize(nat46_declaration()), access_backend='tun'),
        )

    def test_build_selector_emits_native_services_and_strict_runtime_contract(self) -> None:
        """Build selector emits native services and strict runtime contract."""
        raw = directory_declaration()
        raw['networks']['home']['vlan'] = 1
        raw['translation'] = {'nat64': {'enabled': True}}

        files = config.render(raw, access_backend='tun')

        self.assertIn('jump tp_identity', files['etc/nftables.conf'])
        self.assertEqual(files['usr/lib/lanrith-build/policy-backend'], 'tun\n')

        contract = json.loads(files['etc/router-policy-agent/runtime/runtime.json'])

        self.assertEqual(contract['backend'], 'tun')
        for name in ('nat64', 'nat64-internal'):
            unit = files['usr/lib/systemd/system/lanrith-' + name + '.service']

            self.assertIn('TasksMax=65\n', unit)
            self.assertIn('User=lanrith-' + name, unit)
            self.assertIn('CapabilityBoundingSet=\n', unit)
            self.assertIn(
                'ExecStart=/usr/lib/lanrith/tayga-internal --nodetach --config /etc/', unit
            )
        text = '\n'.join(files.values())

        self.assertNotIn('tests.support.translation.nat64_runtime', text)
        self.assertNotIn('nat64-runtime/runtime.json', files)

    def test_identity_guards_precede_owner_reply_shortcut_and_are_optional(self) -> None:
        """Identity guards precede owner reply shortcut and are optional."""
        value = config.normalize(directory_declaration())

        self.assertEqual(tun_policy.forward(value)[0], '  jump tp_identity')

        text = '\n'.join(tun_policy.definitions(value))

        self.assertIn('iifname . ether saddr . ip saddr @tp_bound4 return', text)
        self.assertIn('oifname . ip6 daddr @tp_dest6 return', text)
        self.assertEqual(text.count('numgen inc mod 1 != @tp_started drop'), 1)
        for name in ('tp_source4', 'tp_source6', 'tp_target4', 'tp_target6', 'tp_fresh'):
            self.assertIn(f' chain {name} {{\n  jump tp_ready\n', text)
        for name in ('tp_identity', 'tp_access', 'tp_transit', 'tp_inherit'):
            body = text.split(f' chain {name} {{', 1)[1].split('\n }', 1)[0]
            self.assertNotIn('@tp_started', body)
            self.assertNotIn('jump tp_ready', body)

        value['identity']['policy']['enabled'] = False

        self.assertNotIn('tp_identity', '\n'.join(tun_policy.definitions(value)))
        self.assertNotIn('tp_started', '\n'.join(tun_policy.definitions(value)))
        self.assertNotIn('tp_ready', '\n'.join(tun_policy.definitions(value)))

    def test_asymmetric_replies_are_ipv6_scoped_and_keep_identity_checks(self) -> None:
        """Asymmetric replies are IPv6 scoped and keep identity checks."""
        raw = directory_declaration()
        raw['routing'] = {
            'asymmetric_replies': [
                {
                    'mode': mode,
                    'from': {'network': 'home', 'addresses': 'fd42:1234:5678:10::2'},
                    'to': {'network': 'home', 'addresses': 'fd42:1234:5678:10::3'},
                }
                for mode in ('tcp_dsr', 'icmp_echo_reply')
            ]
        }

        value = config.normalize(raw)
        text = firewall.render(value, access_backend='tun')

        self.assertLess(
            text.index('  jump tp_asymmetric'), text.index('  ct state invalid,untracked drop')
        )

        code = '\n'.join(tun_policy.asymmetric_definitions(value))

        self.assertIn('tcp flags & (syn | ack | rst) == ack goto tp_asymmetric_allow', code)
        self.assertIn('icmpv6 type echo-reply goto tp_asymmetric_allow', code)
        self.assertIn('chain tp_asymmetric_allow {\n  jump tp_identity\n  accept', code)
        self.assertNotIn('ipv4_addr', code)

        raw['routing']['asymmetric_replies'][0]['authorization'] = 'owner'
        with self.assertRaisesRegex(ReleaseError, 'retain the identity guard'):
            config.render(raw)

    def test_unrecoverable_callback_mac_is_rejected_rather_than_ignored(self) -> None:
        """Unrecoverable callback MAC is rejected rather than ignored."""
        value = config.normalize(nat64_declaration())
        value['access']['rules'] = [
            {
                'action': 'deny',
                'from': {
                    'network': 'servers',
                    'addresses': '192.0.2.2',
                    'mac': '02:00:00:00:01:02',
                },
                'to': {'network': 'home', 'addresses': 'fd42:1234:5678:10::2'},
            }
        ]

        with self.assertRaisesRegex(ReleaseError, 'physical ingress evidence'):
            tun_policy.compile_policy(value)


if __name__ == '__main__':
    unittest.main()
