"""Check WAN link resolution, lease selection, allocation math and PPP credential custody."""

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.build import credential_image, runtime_files
from lanrith.compiler import intent, loader, render, runtime_plan
from lanrith.compiler.credentials import credential_config
from lanrith.contracts.release.release import ReleaseError
from tests.support.network.intent import minimal

SERVICE_PREFIX_BITS = 48
ROOT = Path(__file__).resolve().parents[4]
WAN = 'etc/systemd/network/20-uplink.network'
UNIT = 'usr/lib/systemd/system/lanrith-pppoe.service'
WAITER = 'etc/systemd/system/systemd-networkd-wait-online.service.d/60-lanrith.conf'


def pppoe() -> dict:
    """Read fresh synthetic WAN intent with independently supplied credentials."""
    return loader.load(ROOT / 'examples/pppoe.yaml')


class UplinkTests(unittest.TestCase):
    """Exercise the actual owner examples and all supported WAN address combinations."""

    def test_six_lans(self) -> None:
        """Keep the provider's /48 request independent of its WAN ND prefix."""
        value = render.normalize(pppoe())

        files = render.render(value)
        policy = json.loads(files['usr/share/lanrith/wan.json'])

        self.assertEqual(render.normalize(value), value)
        self.assertEqual(policy['interface'], 'ppp-wan')
        self.assertEqual(policy['service_id'], 0xFE02)
        self.assertEqual(
            {name: lan['id'] for name, lan in policy['lans'].items()},
            {
                'trusted': 0x1001,
                'guest': 0x1011,
                'untrusted': 0x1022,
                'infra': 0x1023,
                'security': 0x1055,
                'assessment': 0x1098,
            },
        )
        for key, lan in policy['lans'].items():
            network = files[f'etc/systemd/network/40-{key}.network']
            self.assertIn(f'SubnetId={lan["id"]:#x}', network)
            self.assertIn('UplinkInterface=ppp-wan', network)
            self.assertIn('RouterLifetimeSec=0', network)
            self.assertIn(f'Address=fd42:1234:5678:{lan["id"]:x}::1/64', network)
            self.assertIn(f'ip6 saddr @{lan["set"]}', files['etc/nftables.conf'])
            self.assertIn(
                f'oifname "{lan["interface"]}" ip6 daddr 2000::/3 ip6 daddr != @{lan["set"]} drop',
                files['etc/nftables.conf'],
            )
        self.assertIn('IPv6AcceptRA=yes', files[WAN])
        self.assertIn('IPv6ProxyNDP=no', files[WAN])
        self.assertIn('UseAddress=no\nUseDelegatedPrefix=yes', files[WAN])
        self.assertIn('DUIDType=uuid', files[WAN].split('[DHCPv6]\n')[1])
        self.assertIn('PrefixDelegationHint=::/48', files[WAN])
        self.assertIn('Bandwidth=100M', files[WAN])
        self.assertNotIn('ppp-wan', files[WAITER])
        self.assertNotIn('lanrith-pppoe.service', runtime_plan.required_units(value))
        self.assertIn('lanrith-wan.service', runtime_plan.required_units(value))

    def test_expected_prefix_still_requires_a_dhcpv6_lease(self) -> None:
        """Request the known network and leave both its LANs and service mirror dynamic."""
        raw = pppoe()
        raw['uplink']['prefix_delegation'] = {'expected_prefix': '2001:db8:0200::/48'}

        value = render.normalize(raw)
        files = render.render(value)
        policy = json.loads(files['usr/share/lanrith/wan.json'])

        self.assertEqual(render.normalize(value), value)
        self.assertEqual(value['uplink']['prefix_delegation']['hint'], SERVICE_PREFIX_BITS)
        self.assertEqual(policy['expected_prefix'], '2001:db8:200::/48')
        self.assertIn('PrefixDelegationHint=2001:db8:200::/48', files[WAN])
        self.assertIn('UseAddress=no\nUseDelegatedPrefix=yes', files[WAN])
        lan = files['etc/systemd/network/40-trusted.network']
        self.assertIn('DHCPPrefixDelegation=yes', lan)
        self.assertIn('Announce=no', lan)
        self.assertNotIn('2001:db8:200:', lan)
        self.assertEqual(len(intent.service_networks(value)), 2)

    def test_reject_invalid_or_conflicting_expected_prefix(self) -> None:
        """Keep the assigned provider allocation separate from other routed destinations."""
        for delegation in (
            {'expected_prefix': '192.0.2.0/24'},
            {'expected_prefix': 'fd42:1234:5678::/48'},
            {'expected_prefix': '2001:db8:200::1/48'},
            {'expected_prefix': '2001:db8:200::/56'},
            {'expected_prefix': '2001:db8:200::/48', 'hint': 56},
            {'expected_prefix': None},
        ):
            raw = pppoe()
            raw['uplink']['prefix_delegation'] = delegation
            with self.subTest(delegation=delegation), self.assertRaises(ReleaseError):
                render.normalize(raw)

        raw = pppoe()
        raw['uplink']['prefix_delegation'] = {'expected_prefix': '2001:db8:200::/48'}
        raw['routing'] = {
            'static_routes': [{'network': 'trusted', 'to': '2001:db8:200:9::/64', 'on_link': True}]
        }

        with self.assertRaisesRegex(ReleaseError, 'Expected delegation overlaps'):
            render.normalize(raw)

    def test_delegated_destination_scope_keeps_declared_routes(self) -> None:
        """Make expired /64s unreachable without blocking independent routed allocations."""
        raw = pppoe()
        raw['routing'] = {
            'static_routes': [
                {'network': 'trusted', 'to': '2001:db8:9::/64', 'on_link': True},
                {'network': 'trusted', 'to': 'fd42:1234:9999::/64', 'on_link': True},
            ]
        }

        rules = render.render(raw)['etc/nftables.conf']

        guard = (
            'oifname "lan-vlan1" ip6 daddr 2000::/3 ip6 daddr != @wan_pd_1001 '
            'ip6 daddr != { 2001:db8:9::/64 } drop'
        )
        self.assertLess(rules.index(guard), rules.index('goto tp_access'))
        self.assertIn(
            'oifname "lan-vlan11" ip6 daddr 2000::/3 ip6 daddr != @wan_pd_1011 drop', rules
        )

    def test_tagged_dhcp_and_cloned_mac(self) -> None:
        """Keep the parent unnumbered and pin the original selector before changing the MAC."""
        value = render.load(ROOT / 'examples/dhcpv6.yaml')
        files = render.render(value)

        link = files['etc/systemd/network/10-wan.link']
        self.assertIn('[Match]\nMACAddress=02:00:00:00:01:01\nKind=!vlan', link)
        self.assertIn('MACAddressPolicy=none\nMACAddress=02:00:00:00:02:01', link)
        self.assertIn('VLAN=wan-vlan101', files['etc/systemd/network/16-wan.network'])
        self.assertIn('DHCP=no', files['etc/systemd/network/16-wan.network'])
        self.assertIn('[VLAN]\nId=101', files['etc/systemd/network/17-wan.netdev'])
        self.assertIn('Name=wan-vlan101', files[WAN])
        self.assertIn('DHCP=yes', files[WAN])
        self.assertIn('UseAutonomousPrefix=no', files[WAN])
        self.assertIn('UseAddress=yes\nUseDelegatedPrefix=yes', files[WAN])
        self.assertNotIn('DUIDType=', files[WAN])
        self.assertNotIn(UNIT, files)
        self.assertIn('SubnetId=0x11', files['etc/systemd/network/40-guest.network'])
        self.assertNotIn('DHCPPrefixDelegation', files['etc/systemd/network/40-security.network'])
        rules = files['etc/nftables.conf']
        self.assertIn('iifname "wan-vlan101" meta nfproto ipv6 udp sport 547 udp dport 546', rules)
        self.assertIn('oifname "wan-vlan101" meta nfproto ipv6 udp sport 546 udp dport 547', rules)
        self.assertIn('oifname "wan-vlan101" masquerade', rules)

    def test_dhcpv6_without_delegation(self) -> None:
        """Request just IA_NA while using RA for upstream routes."""
        raw = minimal()
        raw['uplink'].update(ipv4='disabled', ipv6='dhcp', dhcpv6_duid='vendor')

        files = render.render(raw)

        self.assertIn('DHCP=ipv6', files[WAN])
        self.assertIn('UseAddress=yes\nUseDelegatedPrefix=no', files[WAN])
        self.assertIn('DUIDType=vendor', files[WAN])
        self.assertNotIn('wan_pd_', files['etc/nftables.conf'])
        self.assertNotIn('usr/share/lanrith/wan.json', files)
        self.assertNotIn('iifname "wan" udp sport 67', files['etc/nftables.conf'])

    def test_dhcpv6_identifier_requires_a_lease_request(self) -> None:
        """Keep DUID selection scoped to DHCPv6 and reject arbitrary networkd directives."""
        raw = minimal()
        raw['uplink']['dhcpv6_duid'] = 'uuid'

        with self.assertRaisesRegex(ReleaseError, 'dhcpv6_duid'):
            render.normalize(raw)

        raw['uplink']['ipv6'] = 'dhcp'
        for duid in ('uuid\nUseDNS=yes', 'unknown', True, None, ['uuid']):
            raw['uplink']['dhcpv6_duid'] = duid
            with self.subTest(duid=duid), self.assertRaisesRegex(ReleaseError, 'dhcpv6_duid'):
                render.normalize(raw)

    def test_vlan_pppoe_mtu_and_readiness(self) -> None:
        """Carry a 1500-byte IP packet over a tagged 1508-byte PPPoE bearer."""
        raw = pppoe()
        raw['hardware']['interfaces']['wan']['mtu'] = 1508
        raw['uplink'].update(mtu=1500, mru=1500, vlan=4094, required_for_online=True)
        value = render.normalize(raw)

        files = render.render(value)

        self.assertIn('nic-wan-vlan4094 ifname ppp-wan mtu 1500 mru 1500', files[UNIT])
        self.assertIn('DHCP=no', files['etc/systemd/network/18-pppoe.network'])
        self.assertIn('IPv6AcceptRA=no', files['etc/systemd/network/18-pppoe.network'])
        self.assertIn('--interface=ppp-wan', files[WAITER])
        self.assertNotIn('--interface=wan0', files[WAITER])
        self.assertIn('lanrith-pppoe.service', runtime_plan.required_units(value))
        requirement = runtime_plan.network_requirements(value)[-1]
        self.assertEqual(requirement['name'], 'ppp-wan')
        self.assertEqual(requirement['routable_families'], [4])
        self.assertEqual(requirement['routes'], [{'to': '0.0.0.0/0'}, {'to': '::/0'}])

    def test_fixed_ppp_and_protocol_defaults(self) -> None:
        """Ask IPCP for the fixed /32 and leave the static IPv6 address with networkd."""
        raw = pppoe()
        for key in ('ipv4', 'mtu', 'mru'):
            del raw['uplink'][key]
        default = render.render(raw)
        self.assertIn('mtu 1492 mru 1492', default[UNIT])
        self.assertIn('noipdefault defaultroute +ipv6 defaultroute6', default[UNIT])

        raw['uplink'].update(
            ipv4={'address': '192.0.2.2/32', 'gateway': '192.0.2.1'},
            ipv6={'address': '2001:db8:100:1::2/64', 'gateway': 'fe80::1'},
            mru=1440,
        )
        files = render.render(raw)

        self.assertIn('192.0.2.2:192.0.2.1', files[UNIT])
        self.assertIn('mtu 1492 mru 1440', files[UNIT])
        self.assertNotIn('192.0.2.2', files[WAN])
        self.assertIn('Address=2001:db8:100:1::2/64\nGateway=fe80::1', files[WAN])
        self.assertNotIn('defaultroute6', files[UNIT])

    def test_single_stack_ppp(self) -> None:
        """Start IPCP or IPv6CP independently and never run DHCPv4 over PPP."""
        raw = pppoe()
        raw['uplink']['ipv4'] = 'disabled'

        files = render.render(raw)

        self.assertIn(' noip +ipv6 ', files[UNIT])
        self.assertNotIn('iifname "ppp-wan" udp sport 67', files['etc/nftables.conf'])
        raw['uplink'].update(ipv4='ipcp', ipv6='disabled')
        del raw['uplink']['prefix_delegation']
        del raw['uplink']['dhcpv6_duid']
        for lan in raw['networks'].values():
            lan['ipv6']['gua'] = False

        files = render.render(raw)

        self.assertIn(' defaultroute noipv6 ', files[UNIT])
        self.assertIn('LinkLocalAddressing=no', files[WAN])
        self.assertNotIn('udp dport 547 ', files['etc/nftables.conf'])

    def test_provider_sizes(self) -> None:
        """Validate subnet IDs using all available bits and preserve the ULA /48."""
        for length in (40, 48, 53, 56, 60, 63, 64):
            identifier = (1 << (64 - length)) - 1
            raw = minimal()
            raw['uplink']['downstream_prefix'] = f'2001:db8::/{length}'
            raw['networks']['home']['ipv6'] = {'subnet_id': 42, 'gua_subnet_id': identifier}

            value = render.normalize(raw)

            with self.subTest(length=length):
                self.assertEqual(value, render.normalize(value))
                self.assertIn('fd42:1234:5678:2a::1/64', value['networks']['home']['addresses'])
                self.assertEqual(
                    bool(intent.service_networks(value)[2:]), length <= SERVICE_PREFIX_BITS
                )
                raw['networks']['home']['ipv6']['gua_subnet_id'] += 1
                with self.assertRaises(ReleaseError):
                    render.normalize(raw)
                del raw['uplink']['downstream_prefix']
                raw['uplink']['prefix_delegation'] = {'hint': length}
                with self.assertRaises(ReleaseError):
                    render.normalize(raw)

    def test_explicit_non_slaac_allocation(self) -> None:
        """Allow an explicit /80 allocation but never automatically expand it to a /64."""
        raw = minimal()
        raw['uplink']['downstream_prefix'] = '2001:db8:200::/80'
        raw['networks']['home']['ipv6'] = {'subnet_id': 1}
        with self.assertRaises(ReleaseError):
            render.normalize(raw)
        raw['networks']['home'] = {
            'interface': 'lan',
            'addresses': ['192.168.10.1/24', '2001:db8:200::1/80'],
        }

        files = render.render(raw)

        self.assertIn('2001:db8:200::1/80', files['etc/systemd/network/40-home.network'])
        self.assertNotIn('[IPv6Prefix]', files['etc/systemd/network/40-home.network'])
        self.assertIn('table ip6 lanrith_service_nat', files['etc/nftables.conf'])

    def test_provider_and_wan_prefixes(self) -> None:
        """Validate the entire routed pool before choosing any individual LAN /64."""
        raw = minimal()
        raw['uplink'].update(
            ipv6={'address': '2001:db8:200:7::1/64', 'gateway': 'fe80::1'},
            downstream_prefix='2001:db8:200::/48',
        )

        with self.assertRaisesRegex(ReleaseError, 'overlaps the WAN'):
            render.normalize(raw)

    def test_unhinted_subnet_still_needs_to_fit_global_unicast_space(self) -> None:
        """The largest possible global pool has 61 subnet bits before the host ID."""
        raw = minimal()
        raw['uplink']['prefix_delegation'] = {}
        raw['networks']['home']['ipv6'] = {'subnet_id': 1, 'gua_subnet_id': 1 << 61}

        with self.assertRaisesRegex(ReleaseError, 'subnet ID does not fit'):
            render.normalize(raw)

    def test_invalid_links(self) -> None:
        """Reject malformed encapsulation, ambiguous identities and insufficient headroom."""
        raw = pppoe()
        for entry in (
            {'vlan': 0},
            {'vlan': True},
            {'vlan': 4095},
            {'mru': 1500},
            {'mru': False},
            {'mtu': 1500},
            {'mtu': 1279},
            {'ipv4': 'dhcp'},
            {'ipv6': 'disabled'},
            {'ipv4': {'address': '192.0.2.1/24'}},
            {'pppoe': {'username': 'cleartext'}},
            {
                'pppoe': {
                    'username_credential': 'pppoe_password',
                    'password_credential': 'pppoe_password',
                }
            },
            {'downstream_prefix': '2001:db8::/48'},
            {'delivery': 'on_link'},
            {'mac_address': '01:02:03:04:05:06'},
            {'mac_address': '00:00:00:00:00:00'},
            {'mac_address': '02:00:00:00:01:02'},
            {'mac_address': 'ff:ff:ff:ff:ff:ff'},
            {'mac_address': '02:8f:ae:8c:46:ee'},
            {'prefix_delegation': {'hint': 0}},
            {'prefix_delegation': {'hint': 129}},
            {'prefix_delegation': {'hint': True}},
            {'prefix_delegation': {'hint': 56}},
        ):
            with self.subTest(entry=entry), self.assertRaises(ReleaseError):
                render.normalize({**raw, 'uplink': raw['uplink'] | entry})

        direct = minimal()
        for entry in ({'mru': 1492}, {'ipv4': 'ipcp'}, {'mtu': 1501}):
            with self.subTest(entry=entry), self.assertRaises(ReleaseError):
                render.normalize({**direct, 'uplink': direct['uplink'] | entry})

    def test_wan_names_cannot_be_reused_on_untagged_lans(self) -> None:
        """Reject physical and generated interface collisions before rendering firewall rules."""
        for name in ('wan', 'wan-vlan101'):
            raw = minimal()
            raw['uplink']['vlan'] = 101
            raw['networks']['home']['name'] = name

            with self.subTest(name=name), self.assertRaises(ReleaseError):
                render.normalize(raw)

    def test_delegation_obeys_lan_time_interception(self) -> None:
        """Only the selected LAN's current prefix may reach the local interception path."""
        raw = minimal()
        raw['uplink']['prefix_delegation'] = {}
        raw['networks']['home']['ipv6'] = {'subnet_id': 0x10}
        rule = (
            'iifname "lan" ip6 saddr @wan_pd_10 udp dport 123 dnat ip6 to fd42:1234:5678:fe02::40'
        )
        self.assertNotIn(rule, render.render(raw)['etc/nftables.conf'])

        raw['networks']['home']['ntp_intercept'] = True
        self.assertIn(rule, render.render(raw)['etc/nftables.conf'])

    def test_collisions(self) -> None:
        """Reserve the service ID, logical links and a single dedicated WAN port."""
        for mutation in (
            {'name': 'ppp-wan'},
            {'name': 'wan-vlan100'},
            {'interface': 'wan'},
            {'ipv6': {'subnet_id': 12, 'gua_subnet_id': 0x1001}},
            {'ipv6': {'subnet_id': 12, 'gua_subnet_id': 0xFE02}},
            {'ipv6': {'subnet_id': 12, 'gua': False, 'gua_subnet_id': 7}},
        ):
            raw = pppoe()
            raw['uplink']['vlan'] = 100
            raw['networks']['guest'].update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(ReleaseError):
                render.normalize(raw)


class PPPImageTests(unittest.TestCase):
    """Verify login values enter only the private image assembly path."""

    def test_private_slot(self) -> None:
        """Keep quoted words and trailing line endings out of public configuration and argv."""
        raw = pppoe()
        environment = {
            'LANRITH_SERVICE_PPPOE_USERNAME': 'example login #router\n',
            'LANRITH_SERVICE_PPPOE_PASSWORD': 'a # " \\ end\n',
        }
        value = render.normalize(raw)

        with patch.dict(os.environ, environment, clear=True):
            supplied = credential_image.resolve(value, {}, environment_only=True)
            files = render.render(value)

        self.assertEqual(
            {entry['format'] for entry in credential_config.catalog(value)['credentials']},
            {'pppoe-username', 'pppoe-password'},
        )
        for body in supplied.values():
            self.assertNotIn(body.decode().strip(), str(files))
        self.assertIn('file %d/pppoe-options', files[UNIT])
        self.assertNotIn(' password ', files[UNIT])
        self.assertIn('StandardOutput=null', files[UNIT])
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            credential_image.install(root, value, supplied, {})

            path = root / 'usr/lib/lanrith/credentials/native/pppoe-options'
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(
                path.read_bytes(), b'user "example login #router"\npassword "a # \\" \\\\ end"\n'
            )

    def test_private_files_and_rejected_values(self) -> None:
        """Read private files locally, reject controls, and refuse hosted filesystem inputs."""
        value = pppoe()
        with tempfile.TemporaryDirectory() as name:
            for reference in value['credentials']:
                path = Path(name) / reference
                path.write_bytes(b'private fixture\n')
                path.chmod(0o600)
                value['credentials'][reference] = {'file': str(path)}
            normalized = render.normalize(value)
            supplied = credential_image.resolve(normalized, {})

            self.assertEqual(set(supplied), set(value['credentials']))
            with self.assertRaises(ReleaseError):
                credential_image.resolve(normalized, {}, environment_only=True)
            for body in (b'', b'\n', b'a\noption', b'a\0b', b'user\r', b'x' * 256, b'\xff'):
                path.write_bytes(body)
                with self.subTest(length=len(body)), self.assertRaises(ReleaseError):
                    credential_image.resolve(normalized, {})

    def test_runtime_inventory(self) -> None:
        """Install and retire the lease worker together with its only dependencies."""
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            marker = root / 'usr/share/lanrith/wan.json'
            module = 'runtime/network/wan_runtime.py'
            self.assertNotIn(module, runtime_files.steady_files(root))
            marker.parent.mkdir(parents=True)
            marker.touch()

            selected = runtime_files.steady_files(root)

            self.assertTrue({module, 'wan_runtime.py', 'runtime/metrics/query.py'} <= selected)
