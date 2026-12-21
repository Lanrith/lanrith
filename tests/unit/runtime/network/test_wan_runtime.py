"""Prove live WAN provenance, delegated source restrictions, renewal and withdrawal."""

import ipaddress as ip
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.compiler import render
from lanrith.compiler.network import live
from lanrith.contracts.network.wan import subnet as provider_subnet
from lanrith.runtime.metrics.query import QueryError
from lanrith.runtime.network import wan_runtime as wan
from tests.support.network.wan import six_lans

NOW = 1_000_000
VALID = NOW + 600 * wan.SECOND
POOL = '2001:db8:200::/48'
ND = '2001:db8:100:1::2'
PPP = 'ppp-wan'
TRUSTED = 'lan-vlan1'
UNTRUSTED = 'lan-vlan22'
HOST = '192.0.2.10'
DNS = 'fd42:1234:5678:fe02::10'


def lease(network: str) -> dict:
    """Use the networkd representation with boot-relative valid and preferred deadlines."""
    prefix = ip.IPv6Network(network)
    return {
        'Prefix': list(prefix.network_address.packed),
        'PrefixLength': prefix.prefixlen,
        'ValidLifetimeUSec': VALID,
        'PreferredLifetimeUSec': VALID,
    }


def assignment(address: str, source: str) -> dict:
    """Build networkd's configured interface address evidence."""
    addr = ip.ip_address(address)
    return {
        'Family': socket.AF_INET6 if ':' in address else socket.AF_INET,
        'Address': list(addr.packed),
        'ConfigSource': source,
        'ConfigState': 'configured',
        'PrefixLength': 64 if ':' in address else 32,
        'ValidLifetimeUSec': VALID,
        'PreferredLifetimeUSec': VALID,
    }


def observations(policy: dict, pool: str = POOL) -> dict:
    """Keep the ISP neighbour-discovery prefix outside every delegated LAN."""
    links = {
        PPP: {
            'Index': 10,
            'Type': 'ppp',
            'Addresses': [assignment(HOST, 'foreign'), assignment(ND, 'NDisc')],
            'DHCPv6Client': {'Prefixes': [lease(pool)]},
        }
    }
    for lan in policy['lans'].values():
        if lan['id'] is None:
            continue
        subnet = provider_subnet(ip.IPv6Network(pool), lan['id'])
        if subnet:
            address = str(subnet.network_address + 1)
            links[lan['interface']] = {'Addresses': [assignment(address, 'DHCP-PD')]}
    return links


class LiveWANTests(unittest.TestCase):
    """Exercise the same signed geometry used by the directory policy compiler."""

    def setUp(self) -> None:
        """Prepare an isolated six-LAN dual-stack lease."""
        self.value = render.normalize(six_lans())
        self.policy = live.manifest(self.value)
        self.links = observations(self.policy)

    def snapshot(self) -> dict:
        """Keep the live routes constant across evidence changes."""
        return wan.snapshot(self.policy, self.links, [4, 6], NOW)

    def test_signed_policy_and_timed_sets(self) -> None:
        """Bind the six original IDs, firewall names, Ethernet guard and RADIUS VLAN."""
        files = render.render(self.value)
        baseline = json.loads(files['usr/lib/lanrith-build/policy-baseline.json'])
        model = baseline['network_model']
        contract = json.loads(files['etc/router-policy-agent/runtime/runtime.json'])
        state = self.snapshot()

        self.assertEqual(model['schema_version'], 2)
        self.assertEqual(model['managed_networks'], ['untrusted'])
        self.assertEqual(model['uplink_interface'], PPP)
        self.assertEqual(model['live_wan'], live.policy_contract(self.value))
        self.assertEqual(model['rules'][0]['action'], 'deny')
        self.assertEqual(model['rules'][1]['authorization'], 'directory')
        self.assertIn('wan0', contract['guard_interfaces'])
        self.assertNotIn(PPP, contract['guard_interfaces'])
        self.assertEqual(contract['binding_collector']['vlan'], 22)
        self.assertEqual(state['ipv4'], [HOST])
        self.assertEqual(state['ipv6'], [ND])
        self.assertEqual(state['pools'], [POOL])
        self.assertEqual(state['service_sources'][DNS], '2001:db8:200:fe02::10')
        self.assertEqual(state['service_targets']['2001:db8:200:fe02::10'], DNS)
        self.assertEqual(wan.advertised(self.policy, state), set(self.value['networks']))
        self.assertIn(
            'oifname "lan-vlan22" ip6 daddr 2000::/3 jump tp_target6',
            files['usr/lib/lanrith-build/policy-egress.nft'],
        )
        batch = wan.transaction(self.policy, state)
        self.assertNotIn('tp_', batch)
        for interface, identifier in model['live_wan']['subnets'].items():
            prefix = f'2001:db8:200:{identifier:x}::/64'
            self.assertEqual(state['delegated'][interface], [prefix])
            self.assertIn(f'wan_pd_{identifier:x} {{ {prefix} }}', batch)

    def test_independent_renewal_and_withdrawal(self) -> None:
        """An ND address is neither necessary nor sufficient for a delegated subnet."""
        initial = self.snapshot()
        renewed = wan.snapshot(self.policy, self.links, [4, 6], NOW + wan.SECOND)
        self.assertEqual(initial['generation'], renewed['generation'])
        self.assertGreater(renewed['expires_boottime_us'], initial['expires_boottime_us'])

        nd = self.links[PPP]['Addresses'].pop()
        only_pd = self.snapshot()
        self.assertEqual(only_pd['ipv6'], [])
        self.assertEqual(only_pd['delegated'], initial['delegated'])
        self.assertTrue(wan.advertised(self.policy, only_pd))

        self.links[PPP]['Addresses'].append(nd)
        self.links[PPP]['DHCPv6Client']['Prefixes'] = []
        only_nd = self.snapshot()
        self.assertEqual(only_nd['ipv6'], [ND])
        self.assertEqual(only_nd['delegated'], {})
        self.assertEqual(only_nd['service_targets'], {})
        self.assertEqual(only_nd['service_sources'][DNS], ND)
        self.assertFalse(wan.advertised(self.policy, only_nd))
        self.assertNotIn('2001:db8:200:', wan.transaction(self.policy, only_nd))

    def test_delegation_requires_current_assigned_gateways(self) -> None:
        """A LAN cannot claim another LAN's subnet, a stale prefix or a foreign assignment."""
        other = self.links[TRUSTED]['Addresses'][0]
        home = self.links[UNTRUSTED]['Addresses'][0]
        for bad in (other, {**home, 'ConfigSource': 'foreign'}, {**home, 'ValidLifetimeUSec': NOW}):
            with self.subTest(bad=bad):
                self.links[UNTRUSTED]['Addresses'] = [bad]

                state = self.snapshot()

                self.assertNotIn(UNTRUSTED, state['delegated'])
                self.assertIn(TRUSTED, state['delegated'])
                self.assertNotIn('untrusted', wan.advertised(self.policy, state))

    def test_expected_provider_prefix_requires_one_matching_live_lease(self) -> None:
        """Withdraw authorization on a missing, changed, shortened or additional prefix."""
        self.policy.update(expected_prefix=POOL, required=True)
        active = self.snapshot()
        self.assertEqual(active['pools'], [POOL])
        self.assertIn(TRUSTED, active['delegated'])
        self.assertTrue(wan.ready_for_online(self.policy, active))

        other = '2001:db8:201::/48'
        for pools in ([], [other], ['2001:db8:200::/47'], [POOL, other], [other, POOL]):
            self.links = observations(self.policy, pools[0] if pools else POOL)
            self.links[PPP]['DHCPv6Client']['Prefixes'] = [lease(p) for p in pools]

            state = self.snapshot()

            with self.subTest(pools=pools):
                self.assertEqual(state['pools'], [])
                self.assertEqual(state['delegated'], {})
                self.assertEqual(state['service_targets'], {})
                self.assertEqual(wan.advertised(self.policy, state), set())
                self.assertFalse(wan.ready_for_online(self.policy, state))
                self.assertEqual(state['ipv4'], [HOST])
                self.assertEqual(state['ipv6'], [ND])
                self.assertEqual(set(state['service_sources'].values()), {ND})
                batch = wan.transaction(self.policy, state)
                for lan in self.policy['lans'].values():
                    self.assertIn(f'flush set inet lanrith {lan["set"]}', batch)
                    self.assertNotIn(f'add element inet lanrith {lan["set"]}', batch)

    def test_expired_conflicting_and_untrusted_allocations(self) -> None:
        """Invalid or ambiguous evidence cannot populate a timed allow set."""
        self.policy['reserved'].append('2001:db8:201:1::/64')
        for entries in (
            [lease('fd42:1234:5678::/48')],
            [lease('2001:db8:100::/48')],
            [lease('2001:db8:201::/48')],
            [lease(POOL), lease('2001:db8:201::/48')],
            [lease('fd42:1234:5678::/48'), lease(POOL)],
            [lease(POOL), lease('2001:db8:200:1001::/64')],
            [{**lease(POOL), 'ValidLifetimeUSec': NOW}],
            [{**lease(POOL), 'PreferredLifetimeUSec': NOW + wan.SECOND}],
            [{'Prefix': lease(POOL)['Prefix'], 'PrefixLength': 48}],
        ):
            with self.subTest(entries=entries):
                self.links[PPP]['DHCPv6Client']['Prefixes'] = entries
                state = self.snapshot()

                self.assertFalse(state['pools'])
                self.assertFalse(state['delegated'])
                self.assertFalse(wan.advertised(self.policy, state))
                self.assertTrue(
                    all(
                        'wan_pd_' not in row or 'flush' in row or 'wan_pd_out' in row
                        for row in wan.transaction(self.policy, state).splitlines()
                    )
                )

    def test_actual_lease_size_overrides_hint_without_truncating(self) -> None:
        """Keep full subnet IDs and use service-only fallback on a narrow allocation."""
        for length, identifier in ((53, 0x321), (56, 0x22), (60, 2), (64, 0)):
            with self.subTest(length=length):
                self.policy['lans']['untrusted'].update(id=identifier, set=f'wan_pd_{identifier:x}')
                self.links = observations(self.policy, f'2001:db8:200::/{length}')
                self.links[PPP]['Addresses'].pop()
                state = self.snapshot()

                self.assertEqual(list(state['delegated']), [UNTRUSTED])
                subnet = ip.IPv6Network(state['delegated'][UNTRUSTED][0])
                self.assertEqual(state['service_targets'], {})
                self.assertEqual(state['service_sources'][DNS], str(subnet.network_address + 1))
                self.assertEqual(wan.advertised(self.policy, state), {'untrusted'})

        self.links = observations(self.policy, '2001:db8:200::/80')
        self.assertFalse(self.snapshot()['delegated'])

    def test_loss_of_default_does_not_remove_local_service_mapping(self) -> None:
        """Stop advertising transit while preserving local addressing and client DNS."""
        state = wan.snapshot(self.policy, self.links, [4], NOW)
        batch = wan.transaction(self.policy, state)

        self.assertFalse(wan.advertised(self.policy, state))
        self.assertIn('add element inet lanrith wan_pd_in', batch)
        self.assertNotIn('add element inet lanrith wan_pd_out', batch)
        self.assertNotIn('add element inet lanrith wan_nat6', batch)
        self.assertIn('add element inet lanrith wan_nat4', batch)

    def test_disconnect_and_wrong_link_type(self) -> None:
        """A reused PPP name alone is insufficient evidence after disconnect."""
        self.links[PPP]['Type'] = 'ether'
        empty = self.snapshot()
        self.assertEqual(empty, wan.snapshot(self.policy, {}, [], NOW))
        self.assertNotIn('add element', wan.transaction(self.policy, empty))
        self.assertTrue(wan.ready_for_online(self.policy, empty))
        self.policy['required'] = True
        self.assertFalse(wan.ready_for_online(self.policy, empty))

    def test_renumbering_retires_only_lost_selectors_before_publication(self) -> None:
        """Use exact translated tuples and original client CIDRs, preserving IPv4."""
        first = self.snapshot()
        self.links = observations(self.policy, '2001:db8:300::/48')
        next_state = self.snapshot()
        commands = []

        def execute(*args: str) -> str:
            commands.append(args)
            return ''

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with (
                patch.object(wan, 'RUNTIME', root),
                patch.object(wan, 'STATE', root / 'state.json'),
                patch.object(wan, '_command', execute),
                patch.object(wan, '_advertise'),
            ):
                wan.apply(self.policy, first, next_state)
            self.assertEqual(json.loads((root / 'state.json').read_bytes()), next_state)
            deletes = (root / 'retire.conntrack').read_text().splitlines()

        self.assertEqual(commands[0][0], '/usr/sbin/nft')
        self.assertEqual(
            commands[1:], [('/usr/sbin/conntrack', '-R', str(root / 'retire.conntrack'))]
        )
        self.assertTrue(deletes)
        for row in deletes:
            action, flag, family, field, address = row.split()
            self.assertEqual((action, flag, family), ('-D', '-f', 'ipv6'))
            self.assertTrue(address.startswith('2001:db8:200:'))
            if '/' in address:
                self.assertIn(field, ('--orig-src', '--orig-dst'))

    def test_reused_link_and_default_loss_revoke_old_nat(self) -> None:
        """Retire old peer translations without clearing unrelated local connections."""
        first = self.snapshot()
        without_v4 = wan.snapshot(self.policy, self.links, [6], NOW)
        self.links[PPP]['Index'] += 1
        new_peer = self.snapshot()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with (
                patch.object(wan, 'RUNTIME', root),
                patch.object(wan, 'STATE', root / 'state.json'),
                patch.object(wan, '_command'),
                patch.object(wan, '_advertise'),
            ):
                wan.apply(self.policy, first, without_v4)
                batch = (root / 'retire.conntrack').read_text()
                self.assertIn('--reply-dst ' + HOST, batch)
                self.assertNotIn('ipv6', batch)

                wan.apply(self.policy, first, new_peer)
                batch = (root / 'retire.conntrack').read_text()
                self.assertIn('--reply-dst ' + HOST, batch)
                self.assertIn('--orig-src 2001:db8:200:1022::/64', batch)
                self.assertNotIn('fd42:', batch)

    def test_required_wan_checks_all_delegations_and_requested_addresses(self) -> None:
        """Allow a prefix-only link but require IA_NA when explicitly selected."""
        self.policy['required'] = True
        self.links[PPP]['Addresses'].pop()
        self.assertTrue(wan.ready_for_online(self.policy, self.snapshot()))

        self.policy['ipv6'] = 'dhcp'
        self.assertFalse(wan.ready_for_online(self.policy, self.snapshot()))
        self.links[PPP]['Addresses'].append(assignment(ND, 'DHCPv6'))
        self.assertTrue(wan.ready_for_online(self.policy, self.snapshot()))

        del self.links[TRUSTED]
        self.assertFalse(wan.ready_for_online(self.policy, self.snapshot()))

    def test_static_wan_rejects_addresses_from_other_producers(self) -> None:
        """Only the static PPP IPv4 request accepts an externally configured address."""
        self.policy.update(ipv4='static', ipv6='static', static=[HOST, ND])
        self.assertEqual(self.snapshot()['ipv4'], [HOST])
        self.assertEqual(self.snapshot()['ipv6'], [])

        self.policy['pppoe'] = False
        self.links[PPP]['Addresses'].append(assignment(ND, 'static'))
        self.assertEqual(self.snapshot()['ipv4'], [])
        self.assertEqual(self.snapshot()['ipv6'], [ND])

    def test_failed_firewall_clear_withdraws_state_and_ra(self) -> None:
        """The offline-default fragments disappear even during a netfilter failure."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for key in self.policy['lans']:
                (root / f'40-{key}.network.d').mkdir()
            with (
                patch.object(wan, 'RUNTIME', root),
                patch.object(wan, 'STATE', root / 'state.json'),
                patch.object(wan, 'NETWORKD', root),
                patch.object(wan, '_command') as command,
            ):
                first = self.snapshot()
                wan.apply(self.policy, None, first)
                fragment = root / '40-untrusted.network.d/70-lanrith-wan.conf'
                self.assertIn('Announce=yes', fragment.read_text())
                self.assertIn('RouterLifetimeSec=1800', fragment.read_text())
                command.reset_mock()
                command.side_effect = [QueryError, '']

                with self.assertRaises(QueryError):
                    wan.withdraw(self.policy, first)

                self.assertFalse(wan.STATE.exists())
                self.assertFalse(any(root.glob('*.network.d/70-lanrith-wan.conf')))
                command.assert_called_with('/usr/bin/networkctl', 'reload')

    def test_kernel_and_networkd_must_agree(self) -> None:
        """Never count tentative, expired or stale interface addresses."""
        entry = assignment(ND, 'NDisc')
        lan = {'Name': PPP, 'Index': 10, 'CarrierState': 'carrier', 'Addresses': [entry]}
        info = {'local': ND, 'scope': 'global', 'preferred_life_time': 65}
        link = {'ifname': PPP, 'ifindex': 10, 'flags': ['UP', 'LOWER_UP'], 'addr_info': [info]}
        self.assertEqual(wan.confirmed([lan], [link])[PPP]['Addresses'], [entry])

        for change in ({'tentative': True}, {'deprecated': True}, {'preferred_life_time': 1}):
            modified = {**link, 'addr_info': [{**info, **change}]}
            self.assertEqual(wan.confirmed([lan], [modified])[PPP]['Addresses'], [])
        self.assertFalse(wan.confirmed([lan], [{**link, 'ifindex': 11}]))
        self.assertFalse(wan.confirmed([lan], [{**link, 'flags': ['UP']}]))
