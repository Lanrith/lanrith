"""The policy helper consumes the same ordered model as the packet compiler."""

import json
import unittest

from lanrith.compiler import render as config
from lanrith.compiler.firewall import firewall
from lanrith.compiler.policy import policy_agent
from lanrith.compiler.translation import nat64, tun_policy
from lanrith.contracts.release.release import ReleaseError
from tests.support.dns.authoritative import declaration as authority_declaration
from tests.support.network.intent import minimal
from tests.support.network.wan import six_lans
from tests.support.policy.policy_agent import declaration
from tests.support.routing.declarations import declaration as routing_declaration


class PolicyAgentContractTests(unittest.TestCase):
    """Validate native policy declarations and their supported translation backend."""

    def test_dynamic_translation_requires_the_live_wan_contract(self) -> None:
        """Dynamic NAT is restricted to verified interface addresses with timed sets."""
        for family, mode in (('ipv4', 'dhcp'), ('ipv6', 'ra')):
            value = declaration()
            value['networks']['home']['vlan'] = 1
            value['uplink'][family] = mode

            files = config.render(value)
            baseline = json.loads(files['usr/lib/lanrith-build/policy-baseline.json'])
            model = baseline['network_model']

            self.assertEqual(model['schema_version'], 2)
            self.assertEqual(model['live_wan'][family], mode)
            self.assertIn('usr/share/lanrith/wan.json', files)
            self.assertIn('ct status snat ip saddr != @wan_nat4 drop', files['etc/nftables.conf'])
            self.assertIn('ct status snat ip6 saddr != @wan_nat6 drop', files['etc/nftables.conf'])
            value['uplink']['masquerade'] = False
            self.assertIn('usr/share/lanrith/wan.json', config.render(value))

        self.assertNotIn('usr/share/lanrith/wan.json', config.render(minimal()))

    def test_delegated_service_replies_require_a_live_prefix_on_the_correct_vlan(self) -> None:
        """Check conntrack and the current VLAN prefix before allowing DNS and NTP replies."""
        files = config.render(six_lans())

        host = files['etc/nftables.conf'].splitlines()
        egress = files['usr/lib/lanrith-build/policy-egress.nft']
        self.assertNotIn('@wan_pd_', egress)
        for protocol, port, address in (('tcp', 53, '10'), ('udp', 53, '10'), ('udp', 123, '40')):
            wire = (
                '  oifname "lan-vlan22" ip6 daddr 2000::/3 '
                f'ip6 saddr {{ fd42:1234:5678:fe02::{address} }} {protocol} sport {port}'
            )
            replies = [rule for rule in host if rule.startswith(wire + ' ')]
            with self.subTest(protocol=protocol, port=port):
                self.assertEqual(len(replies), 2)
                self.assertIn(
                    'iifname "lr-services" ct direction reply ct state established', replies[0]
                )
                self.assertTrue(
                    replies[0].endswith(f'ct reply proto-src {port} ip6 daddr @wan_pd_1022 return')
                )
                self.assertEqual(replies[1], wire + ' drop')
                self.assertIn(wire + ' return', egress)

    def test_routed_dynamic_ethernet_keeps_version_one_without_translation(self) -> None:
        """Require live NAT evidence as soon as a translated service is selected."""
        raw = declaration()
        raw['uplink'].update(ipv4='dhcp', ipv6='ra', masquerade=False)
        raw['networks']['home']['vlan'] = 1
        raw['services'] = {key: {'enabled': False} for key in ('dns', 'ntp')}

        files = config.render(raw)
        model = json.loads(files['usr/lib/lanrith-build/policy-baseline.json'])['network_model']

        self.assertEqual(model['schema_version'], 1)
        self.assertNotIn('live_wan', model)
        self.assertNotIn('usr/share/lanrith/wan.json', files)
        self.assertNotIn('wan_translation', files['etc/nftables.conf'])

        raw['services']['dns']['enabled'] = True
        self.assertIn('usr/share/lanrith/wan.json', config.render(raw))

    def test_nat64_masquerade_needs_live_dhcp_even_without_lan_masquerade(self) -> None:
        """Track the translated pool's source when no other service needs live addresses."""
        raw = declaration()
        raw['uplink'].update(ipv4='dhcp', masquerade=False)
        raw['networks']['home']['vlan'] = 1
        raw['services'] = {key: {'enabled': False} for key in ('dns', 'ntp')}
        raw['translation'] = {'nat64': {'enabled': True}}

        files = config.render(raw)
        model = json.loads(files['usr/lib/lanrith-build/policy-baseline.json'])['network_model']

        self.assertEqual(model['live_wan']['ipv4'], 'dhcp')
        self.assertIn('ct status snat ip saddr != @wan_nat4 drop', files['etc/nftables.conf'])

    def test_guard_activation_uses_only_declared_links_and_normal_helper_dependencies(self) -> None:
        """Guard activation uses only declared links and normal helper dependencies."""
        raw = declaration()
        raw['hardware']['interfaces']['wan']['name'] = 'test-wan'
        raw['networks']['home']['vlan'] = 1

        files = config.render(raw)
        units = 'usr/lib/systemd/system/'
        devices = [
            f'sys-subsystem-net-devices-{name}.device'
            for name in ('lan.1', 'lan.22', r'test\x2dwan')
        ]
        bound = files[units + 'lanrith-policy-guards.service.d/50-links.conf'].splitlines()
        for directive in ('BindsTo=', 'After='):
            self.assertIn(directive + ' '.join(devices), bound)
        sources = {
            name.removeprefix(units).split('.d/')[0]
            for name in files
            if name.endswith('.device.d/50-lanrith-policy.conf')
        }

        self.assertEqual(sources, set(devices))
        retry = files[units + 'lanrith-policy-guard-retry.timer']

        self.assertIn('Unit=lanrith-policy-guard-retry.target', retry)
        self.assertIn(
            'OnSuccess=lanrith-policy-helper.service',
            files[units + 'lanrith-policy-guard-retry.target'],
        )
        self.assertEqual(
            {
                line.split('/')[-1]
                for line in retry.splitlines()
                if line.startswith('ConditionPathExists=')
            },
            {'lan.1', 'lan.22', 'test-wan'},
        )
        self.assertNotIn(units + 'lanrith-policy-guard-retry.timer', config.render(minimal()))

    def test_generation_file_is_read_only_but_the_lock_directory_is_local(self) -> None:
        """The pinned agent creates its exclusive lock beside the signed generation."""
        value = declaration()
        value['networks']['home']['vlan'] = 1

        files = config.render(value)
        units = 'usr/lib/systemd/system/'
        name = r'run-lanrith\x2dpolicy-generation-generation.json.mount'
        mount = files[units + name]
        bootstrap = files[units + 'lanrith-policy-bootstrap.service']

        self.assertIn('What=/etc/router-policy-agent/generation/generation.json\n', mount)
        self.assertIn('Where=/run/lanrith-policy/generation/generation.json\n', mount)
        self.assertIn('Options=bind,ro\nDirectoryMode=0700\n', mount)
        self.assertNotIn(units + r'run-lanrith\x2dpolicy-generation.mount', files)
        for directive in ('After=', 'Requires='):
            dependencies = [s for s in bootstrap.splitlines() if s.startswith(directive)]
            self.assertTrue(any(name in line for line in dependencies))

    def test_mounts_require_private_parents_before_local_filesystems(self) -> None:
        """A file bind mount alone leaves a 0755 parent on a fresh boot."""
        raw = declaration()
        raw['networks']['home']['vlan'] = 1

        files = config.render(raw)
        units = 'usr/lib/systemd/system/'
        prepare = 'lanrith-policy-directories.service'
        unit = files[units + prepare]

        self.assertIn('DefaultDependencies=no\n', unit)
        self.assertIn('RemainAfterExit=yes\n', unit)
        self.assertIn('RuntimeDirectory=lanrith-policy lanrith-policy/generation\n', unit)
        self.assertIn('RuntimeDirectoryMode=0700\n', unit)
        for suffix in ('config.mount', 'generation-generation.json.mount'):
            mount = files[units + r'run-lanrith\x2dpolicy-' + suffix]
            self.assertIn(f'Requires={prepare}\n', mount)
            self.assertIn(f'After={prepare}\n', mount)
            self.assertIn('Options=bind,ro\n', mount)
        self.assertNotIn(units + prepare, config.render(minimal()))

    def test_local_services_answer_before_identity_and_maintain_reply_provenance(self) -> None:
        """DHCP, DNS and time must also work for new and formerly managed clients."""
        raw = declaration()
        raw['networks']['devices']['dhcp4'] = {'pools': ['192.168.22.5-192.168.22.19']}
        value = config.normalize(raw)

        guards = tun_policy.identity_egress(value)
        rules = firewall.render(value)
        exceptions, history = guards.split('ether daddr @tp_history_mac', 1)

        self.assertIn('ip saddr 192.168.22.1 udp sport 67 udp dport 68 return', exceptions)
        self.assertIn('oifname "lan.22" ip daddr 192.168.22.0/24 jump tp_target4', history)
        self.assertIn('type filter hook postrouting priority 101;', rules)
        for family, subnet, base in (
            ('ip', '192.168.22.0/24', '10.255.254.'),
            ('ip6', 'fd42:1234:5678:16::/64', 'fd42:1234:5678:fe02::'),
        ):
            for protocol, port, offset in (
                ('udp', 53, '10'),
                ('tcp', 53, '10'),
                ('udp', 123, '40'),
            ):
                listener = f'{{ {base}{offset} }}'
                reply = (
                    f'oifname "lan.22" {family} daddr {{ {subnet} }} '
                    f'{family} saddr {listener} {protocol} sport {port}'
                )
                self.assertIn(f'{reply} return\n', exceptions)
                self.assertIn(
                    f'{reply} iifname "lr-services" ct direction reply ct state established '
                    f'ct reply {family} saddr {listener} ct reply proto-src {port} return\n'
                    f'  {reply} drop\n',
                    rules,
                )
        self.assertNotIn('tcp sport 123', exceptions)
        self.assertNotIn('sport 1812', exceptions)

    def test_service_switches_do_not_open_other_networks_or_protocols(self) -> None:
        """A disabled service has neither a request grant nor an identity exception."""
        raw = declaration()
        raw['networks']['devices'].update(dns=False, ntp=False)
        value = config.normalize(raw)

        guards = tun_policy.identity_egress(value)
        rules = firewall.render(value)

        self.assertNotIn('oifname "lan.22" ip daddr { 192.168.22.0/24 }', guards)
        self.assertNotIn('oifname "lan.22" ip6 daddr { fd42:1234:5678:16::/64 }', guards)
        self.assertNotIn('iifname "lan.22" oifname "lr-services"', rules)
        self.assertIn('ip saddr { 10.255.254.10 } udp sport 53 return', guards)
        self.assertNotIn('tp_service_replies', firewall.render(config.normalize(minimal())))

    def test_intercepted_time_checks_the_pre_nat_responder(self) -> None:
        """The client sees its original destination but only Chrony may answer."""
        raw = declaration()
        raw['networks']['devices']['ntp_intercept'] = True
        value = config.normalize(raw)

        rules = firewall.render(value)
        guards = tun_policy.identity_egress(value)

        wire = 'oifname "lan.22" ip daddr { 192.168.22.0/24 } udp sport 123'
        self.assertIn(wire + ' return', guards)
        self.assertIn(
            f'{wire} iifname "lr-services" ct direction reply ct state established '
            'ct reply ip saddr { 10.255.254.40 } ct reply proto-src 123 return\n'
            f'  {wire} drop',
            rules,
        )

    def test_base_firewall_enforces_identity_without_permission_carrier_marks(self) -> None:
        """Base firewall enforces identity without permission carrier marks."""
        value = config.normalize(declaration())
        text = firewall.render(value)

        self.assertIn(
            'chain source_guard { type filter hook prerouting priority -300; policy accept;', text
        )
        self.assertNotIn('meta mark & 0xff000000', text)
        self.assertNotIn('chain n64_', text)
        self.assertNotIn('chain nat46_input', text)
        forward = text.split(' chain forward {', 1)[1].split(' chain output', 1)[0]

        self.assertLess(
            forward.index('jump tp_identity'), forward.index('ct direction reply ct mark')
        )
        self.assertNotIn('ct state established,related accept', forward)

        unmanaged = firewall.render(config.normalize(minimal()))

        self.assertNotIn('jump tp_identity', unmanaged)

    def test_nat64_transit_is_selected_behind_mandatory_guards(self) -> None:
        """NAT64 transit is selected behind mandatory guards."""
        raw = declaration()
        for enabled in (False, True):
            with self.subTest(nat64=enabled):
                raw['translation'] = {'nat64': {'enabled': enabled}}

                text = firewall.render(config.normalize(raw))
                forward = text.split(' chain forward {', 1)[1].split(' chain output', 1)[0]
                for guard in (
                    'ct state invalid,untracked drop',
                    'jump tp_identity',
                    'jump tp_boundary',
                ):
                    self.assertLess(forward.index(guard), forward.index('jump tp_transit'))
                self.assertEqual('oifname "nat64" meta nfproto ipv6' in text, enabled)
                self.assertNotIn('meta mark & 0xff000000', text)
                self.assertNotIn('ct state established,related accept', forward)

    def test_service_source_allocations_are_not_inferred_from_delegation_ceilings(self) -> None:
        """Service source allocations are not inferred from delegation ceilings."""
        raw = declaration()
        raw['access']['delegation_limits'] = {'networks': ['172.31.0.0/16']}
        raw['addressing']['services'] = {
            'ipv4': '172.30.40.0/24',
            'ipv6': 'fd42:1234:5678:700::/64',
        }
        model = policy_agent.baseline(config.normalize(raw))['network_model']

        self.assertEqual(model['service_prefixes'], ['172.30.40.0/24', 'fd42:1234:5678:700::/64'])
        self.assertNotIn('172.31.0.0/16', model['service_prefixes'])
        raw['services'] = {'dns': {'enabled': False}, 'ntp': {'enabled': False}}
        disabled = policy_agent.baseline(config.normalize(raw))['network_model']

        self.assertEqual(disabled['service_prefixes'], [])
        self.assertEqual(disabled['rules'], model['rules'])

    def test_named_networks_and_partial_rules_do_not_become_controller_capabilities(self) -> None:
        """Named networks and partial rules do not become controller capabilities."""
        value = config.normalize(declaration())
        result = policy_agent.baseline(value)

        self.assertNotIn('controller_initiators', result)
        self.assertEqual(result['network_model']['managed_networks'], ['devices'])
        self.assertEqual(
            [(n['role'], n['vlan']) for n in result['zones']], [('home', 0), ('devices', 22)]
        )
        rules = result['network_model']['rules']

        self.assertEqual(len(rules), 9)
        self.assertEqual(rules[0]['action'], 'deny')
        self.assertEqual(rules[1]['authorization'], 'owner')
        self.assertEqual(rules[1]['protocol'], 'tcp')
        self.assertEqual(rules[1]['ports'], [6053])
        self.assertEqual(
            rules[1]['from'],
            [
                {'interface': 'lan', 'addresses': ['fd42:1234:5678:10::84/128']},
                {'interface': 'lan', 'addresses': ['fd42:1234:5678:10::85/128']},
            ],
        )
        self.assertEqual(rules[1]['to'], [{'interface': 'lan.22'}])
        self.assertEqual(rules[2]['protocol'], 'udp')
        self.assertEqual(rules[3]['authorization'], 'directory')
        self.assertEqual(rules[4]['authorization'], 'inherit')
        self.assertTrue(all(rule['authorization'] == 'directory' for rule in rules[5:]))
        # The runtime is compiled from the same model. Use an all-tagged trunk
        # for the render fixture; the baseline-only fixture above deliberately
        # retains its legacy untagged attachment.
        rendered = declaration()
        rendered['networks']['home']['vlan'] = 1

        files = config.render(rendered)
        runtime = files['etc/router-policy-agent/runtime/runtime.json']

        self.assertNotIn('access', runtime)
        self.assertNotIn('networks', runtime)
        self.assertIn('usr/lib/systemd/system/lanrith-policy-helper.service', files)
        self.assertEqual(
            files['usr/lib/sysctl.d/60-lanrith-policy-netlink.conf'],
            'net.core.wmem_max = 16777216\nnet.core.rmem_max = 16777216\n',
        )
        self.assertIn(
            'After=nftables.service systemd-networkd.service systemd-sysctl.service',
            files['usr/lib/systemd/system/lanrith-policy-guards.service'],
        )
        for name, budget in {
            'bindings': 'MemoryMax=128M\nMemorySwapMax=0\nTasksMax=32\nLimitNOFILE=1024\n',
            'helper': 'MemoryMax=512M\nMemorySwapMax=0\nTasksMax=64\nLimitNOFILE=4096\n',
            'reader': 'MemoryMax=256M\nMemorySwapMax=0\nTasksMax=64\nLimitNOFILE=1024\n',
        }.items():
            self.assertIn(
                budget, files['usr/lib/systemd/system/lanrith-policy-' + name + '.service']
            )

    def test_core_contract_tracks_service_ranges_families_and_network_switches(self) -> None:
        """Reflect service ranges, address families and network switches in the core contract."""
        raw = declaration()
        raw['addressing']['services'] = {
            'ipv4': '172.30.40.0/24',
            'ipv6': 'fd42:1234:5678:700::/64',
        }
        raw['networks']['home'].update(dns=False)
        result = policy_agent.baseline(config.normalize(raw))['network_model']['core_services']

        self.assertEqual([entry['kind'] for entry in result], ['dns', 'ntp'])
        dns, ntp = result

        self.assertEqual(dns['interface'], 'lr-services')
        self.assertEqual(dns['addresses'], ['172.30.40.10', 'fd42:1234:5678:700::10'])
        self.assertEqual(
            dns['clients'],
            [{'interface': 'lan.22', 'addresses': ['192.168.22.0/24', 'fd42:1234:5678:16::/64']}],
        )
        self.assertEqual({entry['interface'] for entry in ntp['clients']}, {'lan', 'lan.22'})
        raw['services'] = {'ntp': {'enabled': False}}

        self.assertEqual(
            [
                entry['kind']
                for entry in policy_agent.baseline(config.normalize(raw))['network_model'][
                    'core_services'
                ]
            ],
            ['dns'],
        )
        raw['networks']['devices']['dns'] = False

        self.assertEqual(
            policy_agent.baseline(config.normalize(raw))['network_model']['core_services'], []
        )

    def test_core_contract_retains_explicit_vpn_dns_without_ntp_or_other_routes(self) -> None:
        """Core contract retains explicit vpn DNS without NTP or other routes."""
        raw = declaration()

        routes = routing_declaration()
        raw['groups'].update(routes['groups'])
        raw['routing'] = routes['routing']
        result = policy_agent.baseline(config.normalize(raw))['network_model']['core_services']
        scopes = {
            entry['kind']: {prefix for client in entry['clients'] for prefix in client['addresses']}
            for entry in result
        }

        self.assertIn('fd42:9876:5432::/48', scopes['dns'])
        self.assertNotIn('fd42:9876:5432::/48', scopes['ntp'])
        self.assertNotIn('fd42:1234:5678:400::/56', scopes['dns'])
        self.assertNotIn('fd42:1234:5678:500::/64', scopes['dns'])

    def test_delegation_preserves_explicit_bgp_dns_on_the_same_interface(self) -> None:
        """Route approved VPN replies before checking the LAN's changing global prefix."""
        raw = declaration()
        routes = routing_declaration()
        raw['groups'].update(routes['groups'], vpn=['2001:db8:abcd::/48'])
        raw['routing'] = routes['routing']
        raw['networks']['home']['vlan'] = 1
        raw['networks']['home']['ipv6']['gua'] = True
        raw['uplink'].update(ipv6='ra', prefix_delegation={'hint': 48})

        files = config.render(raw)

        host = files['etc/nftables.conf']
        for protocol in ('tcp', 'udp'):
            with self.subTest(protocol=protocol):
                source = f'ip6 saddr {{ fd42:1234:5678:fe02::10 }} {protocol} sport 53'
                fixed = 'oifname "lan.1" ip6 daddr { 2001:db8:abcd::/48 } ' + source
                dynamic = 'oifname "lan.1" ip6 daddr 2000::/3 ' + source
                self.assertLess(host.index(fixed + ' iifname'), host.index(dynamic + ' drop'))
                self.assertEqual(host.count(dynamic + ' drop'), 1)

        self.assertNotIn(
            'ip6 daddr { 2001:db8:abcd::/48 } ip6 saddr { fd42:1234:5678:fe02::40 }', host
        )

    def test_core_dependency_contract_pins_source_nat_and_disabled_uplink_families(self) -> None:
        """Bind source NAT and disabled uplink families in the core dependency contract."""
        raw = declaration()
        raw['uplink']['ipv4'] = {'address': '10.243.0.2/24', 'gateway': '10.243.0.1'}
        raw['uplink']['ipv6'] = {
            'address': '2001:db8:100::2/48',
            'gateway': '2001:db8:100::1',
            'downstream_prefix': '2001:db8:100::/48',
            'delivery': 'on_link',
        }
        paths = policy_agent.baseline(config.normalize(raw))['network_model']['core_egress']

        self.assertEqual({path['kind'] for path in paths}, {'dns', 'ntp'})
        protected = policy_agent.baseline(config.normalize(raw))['protected_networks'][0][
            'networks'
        ]

        self.assertIn('10.243.0.2/32', protected)
        self.assertIn('2001:db8:100::2/128', protected)
        for path in paths:
            if ':' in path['address']:
                self.assertFalse(path['masquerade'])
                self.assertNotIn('translated_addresses', path)
            else:
                self.assertTrue(path['masquerade'])
                self.assertEqual(path['translated_addresses'], ['10.243.0.2'])
        raw['uplink']['ipv4'] = 'disabled'

        self.assertTrue(
            all(
                ':' in path['address']
                for path in policy_agent.baseline(config.normalize(raw))['network_model'][
                    'core_egress'
                ]
            )
        )
        raw['uplink']['ipv4'] = 'dhcp'
        dynamic = policy_agent.baseline(config.normalize(raw))['network_model']['core_egress']

        self.assertTrue(
            all(
                path['masquerade'] and not path.get('translated_addresses')
                for path in dynamic
                if ':' not in path['address']
            )
        )

    def test_forward_only_dns_uses_exact_pinned_firewall_and_paired_contract(self) -> None:
        """Forward only DNS uses exact pinned firewall and paired contract."""
        raw = declaration()
        raw['services'] = {
            'dns': {'enabled': True},
            'dhcp4': {'enabled': False},
            'ntp': {'enabled': False},
        }
        peer = '10.250.13.53'
        for kind in ('dns', 'dns_tls'):
            with self.subTest(kind=kind):
                value = config.normalize(raw)
                if kind == 'dns':
                    value['services']['dns']['upstreams'] = [peer]
                else:
                    value['services']['dns']['tls_forwarding'] = {
                        'trust': 'system',
                        'upstreams': [{'address': peer, 'authentication_name': 'dns.example.test'}],
                    }
                current = policy_agent.baseline(value)['network_model']['core_egress']

                self.assertFalse(any(p['kind'].startswith('dns') for p in current))
                if kind == 'dns':
                    legacy = policy_agent.baseline(value, access_backend='legacy')['network_model'][
                        'core_egress'
                    ]

                    self.assertEqual(
                        [p['destinations'] for p in legacy if p['kind'] == 'dns'], [['0.0.0.0/0']]
                    )
                candidate = policy_agent.bounded_baseline(value, {})['network_model']['core_egress']

                self.assertEqual(
                    [
                        (p['kind'], p['destinations'])
                        for p in candidate
                        if p['kind'].startswith('dns')
                    ],
                    [(kind, [peer + '/32'])],
                )

    def test_ntp_numeric_dns_dependency_is_exact_and_disappears_with_ntp(self) -> None:
        """NTP numeric DNS dependency is exact and disappears with NTP."""
        raw = declaration()
        # Baseline-only coverage includes dynamic IPv6 geometry; runtime
        # admission separately rejects its unqualified post-NAT source.
        raw['uplink']['ipv6'] = 'ra'
        raw['services'] = {
            'dns': {'enabled': False, 'upstreams': ['9.9.9.9', '2620:fe::fe']},
            'ntp': {'enabled': True, 'upstreams': ['named.example.test']},
        }
        paths = policy_agent.baseline(config.normalize(raw))['network_model']['core_egress']

        self.assertEqual({path['kind'] for path in paths}, {'ntp', 'ntp_dns'})
        resolvers = {
            destination
            for path in paths
            if path['kind'] == 'ntp_dns'
            for destination in path['destinations']
        }

        self.assertEqual(resolvers, {'9.9.9.9/32', '2620:fe::fe/128'})
        raw['services']['ntp'] = {'enabled': False}

        self.assertEqual(
            policy_agent.baseline(config.normalize(raw))['network_model']['core_egress'], []
        )

    def test_asymmetric_replies_are_distinct_ipv6_return_predicates(self) -> None:
        """Asymmetric replies are distinct IPv6 return predicates."""
        raw = declaration()
        raw['routing'] = {
            'asymmetric_replies': [
                {
                    'mode': 'tcp_dsr',
                    'from': {'network': 'home', 'addresses': 'fd42:1234:5678:10::/64'},
                    'to': {'network': 'home', 'addresses': 'fd42:1234:5678:10::50/128'},
                },
                {
                    'mode': 'icmp_echo_reply',
                    'from': {'network': 'devices', 'addresses': 'fd42:1234:5678:16::20/128'},
                    'to': {'network': 'home', 'addresses': 'fd42:1234:5678:10::50/128'},
                },
            ]
        }
        replies = policy_agent.baseline(config.normalize(raw))['network_model'][
            'asymmetric_replies'
        ]

        self.assertEqual(
            replies,
            [
                {
                    'mode': 'tcp_dsr',
                    'source_interface': 'lan',
                    'source_addresses': ['fd42:1234:5678:10::/64'],
                    'destination_interface': 'lan',
                    'destination_addresses': ['fd42:1234:5678:10::50/128'],
                },
                {
                    'mode': 'icmp_echo_reply',
                    'source_interface': 'lan.22',
                    'source_addresses': ['fd42:1234:5678:16::20/128'],
                    'destination_interface': 'lan',
                    'destination_addresses': ['fd42:1234:5678:10::50/128'],
                },
            ],
        )

    def test_optional_listener_contract_uses_exact_existing_clients(self) -> None:
        """Optional listener contract uses exact existing clients."""
        raw = declaration()
        raw['services'] = authority_declaration()['services']
        raw['networks']['devices']['dns'] = False
        raw['observability'] = {
            'metrics': {
                'enabled': True,
                'clients': [{'network': 'home', 'addresses': '192.168.10.30/32'}],
            }
        }
        services = {
            item['kind']: item
            for item in policy_agent.baseline(config.normalize(raw))['network_model'][
                'core_services'
            ]
        }

        self.assertEqual(
            services['metrics']['addresses'], ['10.255.254.50', 'fd42:1234:5678:fe02::50']
        )
        self.assertEqual(
            services['metrics']['clients'],
            [{'interface': 'lan', 'addresses': ['192.168.10.30/32']}],
        )
        authority_sources = {
            prefix
            for client in services['authoritative']['clients']
            for prefix in client['addresses']
        }

        self.assertIn('192.168.10.20/32', authority_sources)
        self.assertIn('192.168.10.21/32', authority_sources)
        self.assertNotIn('192.168.22.0/24', authority_sources)
        raw['services']['dns']['authoritative']['enabled'] = False
        raw['observability']['metrics']['enabled'] = False

        self.assertEqual(
            {
                item['kind']
                for item in policy_agent.baseline(config.normalize(raw))['network_model'][
                    'core_services'
                ]
            },
            {'dns', 'ntp'},
        )

    def test_uplink_source_nat_geometry_tracks_real_masquerade_and_retains_access(self) -> None:
        """Uplink source NAT geometry tracks real masquerade and retains access."""
        raw = declaration()
        raw['uplink']['ipv4'] = {'address': '10.243.0.2/24', 'gateway': '10.243.0.1'}
        raw['hardware']['interfaces']['oob'] = {
            'name': 'oob',
            'match': {'mac': '02:00:00:00:99:01'},
        }
        raw['networks']['management'] = {
            'interface': 'oob',
            'role': 'management',
            'ipv4': '10.99.0.0/24',
        }

        value = config.normalize(raw)
        model = policy_agent.baseline(value)['network_model']

        self.assertEqual(
            model['uplink_nat'],
            [
                {'interface': 'lan', 'sources': ['192.168.10.0/24'], 'addresses': ['10.243.0.2']},
                {
                    'interface': 'lan.22',
                    'sources': ['192.168.22.0/24'],
                    'addresses': ['10.243.0.2'],
                },
            ],
        )
        original_rules = model['rules']
        for path in model['uplink_nat']:
            for prefix in path['sources']:
                self.assertIn(f'ip saddr {prefix} oifname "wan" masquerade', firewall.render(value))
        raw['uplink']['masquerade'] = False
        disabled = policy_agent.baseline(config.normalize(raw))['network_model']

        self.assertEqual(disabled['uplink_nat'], [])
        self.assertEqual(disabled['rules'], original_rules)
        raw['uplink']['masquerade'] = True
        raw['uplink']['ipv4'] = 'dhcp'

        self.assertTrue(
            all(
                not path['addresses']
                for path in policy_agent.baseline(config.normalize(raw))['network_model'][
                    'uplink_nat'
                ]
            )
        )
        raw['uplink']['ipv4'] = 'disabled'

        self.assertEqual(
            policy_agent.baseline(config.normalize(raw))['network_model']['uplink_nat'], []
        )

    def test_metadata_does_not_change_ceiling_but_enforcement_changes_do(self) -> None:
        """Metadata does not change ceiling but enforcement changes do."""
        raw = declaration()

        original = policy_agent.baseline(config.normalize(raw))
        raw['access']['rules'][0]['name'] = 'Descriptive metadata'
        raw['access']['rules'][0]['description'] = 'For operators'

        self.assertEqual(original, policy_agent.baseline(config.normalize(raw)))
        raw['access']['rules'][1]['ports'] = [80]

        self.assertNotEqual(
            original['generation'], policy_agent.baseline(config.normalize(raw))['generation']
        )

    def test_implicit_router_management_services_and_explicit_delegation_ceilings(self) -> None:
        """Bound implicit management services and explicitly delegated permissions."""
        raw = declaration()
        raw['hardware']['interfaces']['oob'] = {
            'name': 'oob',
            'match': {'mac': '02:00:00:00:99:01'},
        }
        raw['networks']['management'] = {
            'interface': 'oob',
            'role': 'management',
            'ipv4': {'subnet': '10.99.0.0/24', 'address': '10.99.0.11'},
        }
        raw['access']['delegation_limits'] = {
            'networks': ['fd42:1234:5678:400::/56'],
            'endpoints': [{'addresses': '192.168.10.40/30', 'protocol': 'tcp', 'ports': [22, 443]}],
        }

        result = policy_agent.baseline(config.normalize(raw))

        self.assertEqual({n['role'] for n in result['zones']}, {'home', 'devices'})
        networks = [p for block in result['protected_networks'] for p in block['networks']]
        for prefix in (
            '10.99.0.0/24',
            '10.99.0.11/32',
            '192.168.10.1/32',
            '10.255.254.0/24',
            'fd42:1234:5678:fe02::/64',
            'fd42:1234:5678:400::/56',
        ):
            self.assertIn(prefix, networks)
        self.assertIn(
            {
                'protection_id': 'P02',
                'networks': ['192.168.10.40/30'],
                'protocol': 'tcp',
                'ports': [22, 443],
                'destination_only': True,
            },
            result['protected_endpoints'],
        )

    def test_each_translator_has_its_own_ceiling_and_disabled_components_disappear(self) -> None:
        """Each translator has its own ceiling and disabled components disappear."""
        for n64, n46 in ((True, False), (False, True), (True, True), (False, False)):
            raw = declaration()
            raw['translation'] = {
                'nat64': {'enabled': n64},
                'nat46': {
                    'enabled': n46,
                    'mappings': {
                        'application': {'ipv4': '10.255.200.10', 'ipv6': 'fd42:1234:5678:10::20'}
                    },
                },
            }
            with self.subTest(nat64=n64, nat46=n46):
                result = policy_agent.baseline(config.normalize(raw))

                self.assertEqual(len(result['nat64']), 2 if n64 else 0)
                self.assertEqual(len(result['nat46']), 1 if n46 else 0)
                self.assertEqual(bool(result['nat46_pools']), n46)
                if n46:
                    self.assertEqual(
                        result['network_model']['nat46_prefix'],
                        config.intent.translations(config.normalize(raw))['nat46']['prefix'],
                    )
                else:
                    self.assertNotIn('nat46_prefix', result['network_model'])
                floor = firewall.render(config.normalize(raw))

                self.assertNotIn('flags dynamic,timeout', floor)
                self.assertNotIn('chain nat46_input', floor)
                self.assertNotIn('chain n64_input', floor)
                self.assertEqual('nat64' in floor, n64)
                self.assertEqual('nat46' in floor, n46)
                if n64:
                    runtime = json.loads(
                        nat64.render(config.normalize(raw))[
                            'etc/router-policy-agent/nat64-runtime/runtime.json'
                        ]
                    )
                    for index, component in enumerate(runtime['components']):
                        self.assertEqual(component['pending_family'], 'inet')
                        self.assertEqual(component['pending_table'], 'router_policy_agent')
                        self.assertEqual(component['pending_set'], f'native_n64_{index}_pending')

    def test_unsupported_packet_predicates_are_not_silently_discarded(self) -> None:
        """Unsupported packet predicates are not silently discarded."""
        for field, entry in (
            ('states', ['established']),
            ('tcp_flags', ['ack']),
            ('direction', 'reply'),
        ):
            raw = declaration()
            raw['access']['rules'][1]['protocol'] = 'tcp'
            raw['access']['rules'][1][field] = entry

            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ReleaseError, 'packet-state-specific'),
            ):
                policy_agent.baseline(config.normalize(raw))
        raw = declaration()
        raw['identity']['policy']['enabled'] = False
        raw['access']['rules'] = []

        with self.assertRaises(ReleaseError):
            policy_agent.baseline(config.normalize(raw))

    def test_retained_nat64_sources_do_not_depend_on_nat46_destination_maps(self) -> None:
        """Retained NAT64 sources do not depend on NAT46 destination maps."""
        raw = declaration()
        raw['translation'] = {'nat64': {'enabled': True}, 'nat46': {'enabled': False}}
        retained = {
            'fd42:1234:5678:10::84': '10.255.223.200',
            'fd42:1234:5678:10::85': '10.255.223.201',
            'fd42:1234:5678:10::86': '10.255.223.202',
        }

        result = policy_agent.baseline(config.normalize(raw), retained)

        self.assertEqual(result['nat46'], [])
        self.assertEqual(result['nat46_pools'], [])

        component = next(c for c in result['nat64'] if c['id'] == 'nat64-internal')

        self.assertEqual(component['source_pool'], '10.255.208.0/20')
        self.assertEqual(
            {item['source']: item['alias'] for item in component['source_mappings']}, retained
        )
        self.assertEqual(
            [item['ready'] for item in component['source_mappings']], [True, True, False]
        )
        with self.assertRaises(ReleaseError):
            policy_agent.baseline(
                config.normalize(raw), {**retained, 'fd42:1234:5678:10::87': '10.255.223.200'}
            )
        raw['translation']['nat64']['enabled'] = False

        with self.assertRaises(ReleaseError):
            policy_agent.baseline(config.normalize(raw), retained)
