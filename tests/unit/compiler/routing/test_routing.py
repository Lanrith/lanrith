"""Routing supplies reachability while data-plane access remains explicit."""

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

from lanrith.compiler import render as config
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.routing import routing_runtime
from tests.support.routing.declarations import declaration


class RoutingTests(unittest.TestCase):
    """Check routing declarations against the generated FRR, networkd and firewall policies."""

    def test_bounded_imports_no_exports_and_explicit_control_plane(self) -> None:
        """Import declared BGP prefixes, deny exports and restrict peer traffic."""
        value = config.normalize(declaration())
        files = config.render(value)
        text = files['etc/frr/frr.conf']

        self.assertIn('fd42:1234:5678:400::/56 ge 64 le 64', text)
        self.assertIn('permit fd42:9876:5432::/48\n', text)
        self.assertLess(
            text.index(' no bgp graceful-restart notification\n'),
            text.index(' neighbor LR0 peer-group'),
        )
        self.assertIn('neighbor LR1 timers 3 9', text)
        self.assertIn('neighbor LR0 maximum-prefix 17', text)
        self.assertIn('route-map LR0-OUT deny 10', text)
        self.assertNotIn('redistribute', text)
        self.assertNotIn('default-originate', text)
        self.assertIn('bgp listen limit 8', text)
        self.assertIn(
            'Destination=fd42:1234:5678:500::/64\n', files['etc/systemd/network/40-home.network']
        )
        self.assertNotIn('Scope=', files['etc/systemd/network/40-home.network'])
        firewall = files['etc/nftables.conf']

        self.assertIn(
            'ip6 saddr { fd42:1234:5678:10::e100/120 } '
            'ip6 daddr { fd42:1234:5678:10::1 } tcp dport 179 accept',
            firewall,
        )
        self.assertIn('meta skuid "frr" oifname "lan"', firewall)
        forward = firewall.split(' chain forward {')[1].split(' chain output {')[0]

        self.assertNotIn('dport 179', forward)
        self.assertNotIn('ip6 daddr { fd42:1234:5678:400::/56 }', forward)
        # VPN service permission is DNS only, not general router admission.
        self.assertIn(
            'ip6 saddr { fd42:9876:5432::/48 } ip6 daddr '
            '{ fd42:1234:5678:fe02::10 } tcp dport 53 accept',
            forward,
        )
        self.assertNotIn(
            'ip6 saddr { fd42:9876:5432::/48 } ip6 daddr { fd42:1234:5678:fe02::40 }', forward
        )
        self.assertIn(
            'access-control: fd42:9876:5432::/48 allow',
            files['etc/unbound/unbound.conf.d/lanrith.conf'],
        )
        self.assertNotIn('allow fd42:9876:5432::/48', files['etc/chrony/chrony.conf'])
        self.assertEqual(value, config.normalize(value))

    def test_conflicting_fallback_and_direct_delivery_are_rejected(self) -> None:
        """Reject overlapping import policies that disagree on fallback or on-link delivery."""
        value = declaration()
        clause = value['routing']['bgp']['peer_groups']['nodes']['import'][0]
        clause['fallback'] = 'bgp_only'
        value['groups']['work'] += ['198.51.100.0/24']
        del clause['prefix_length']
        clause['exact'] = True
        network = config.render(value)['etc/systemd/network/10-bgp-fallback.network']

        self.assertIn('Destination=198.51.100.0/24\nType=unreachable\nMetric=4278190080', network)
        self.assertIn('Destination=fd42:1234:5678:400::/56\nType=unreachable', network)
        group = value['routing']['bgp']['peer_groups']['vpn']
        group['import'].append(dict(clause, fallback='routing_table'))

        with self.assertRaisesRegex(ReleaseError, 'agree on their fallback'):
            config.normalize(value)
        group['import'].pop()
        value['routing']['static_routes'][0]['to'] = '198.51.100.128/25'

        with self.assertRaisesRegex(ReleaseError, 'explicitly on-link'):
            config.normalize(value)

    def test_import_ownership_checks_every_declared_origin_and_prefix_length(self) -> None:
        """Match each claimed prefix and prefix length to every peer allowed to originate it."""
        value = declaration()
        bgp = value['routing']['bgp']
        nodes = bgp['peer_groups']['nodes']
        a, b = 'fd42:1234:5678:10::20', 'fd42:1234:5678:10::21'
        nodes['peers']['node-b'] = b
        rows = bgp['import_ownership'] = [
            {'prefix': 'fd42:1234:5678:401::/64', 'origins': [a, b]},
            {'prefix': 'fd42:1234:5678:401::/65', 'origins': []},
            {'prefix': 'fd42:1234:5678:700::/64', 'origins': []},
            {'prefix': 'fd42:9876:5432::/48', 'origins': ['fd42:1234:5678:10::e100/120']},
        ]

        self.assertEqual(config.normalize(value), config.normalize(config.normalize(value)))
        rows[0]['origins'] = [a]

        with self.assertRaisesRegex(ReleaseError, 'origins differ.*401::/64'):
            config.normalize(value)
        del nodes['peers']['node-b']
        config.normalize(value)
        rows[-1]['origins'] = ['fd42:1234:5678:10::e101']

        with self.assertRaisesRegex(ReleaseError, 'origins differ.*5432::/48'):
            config.normalize(value)

    def test_disabled_bgp_removes_peer_services_credentials_and_prefixes(self) -> None:
        """Keep static routes when disabling BGP removes FRR, its credentials and imports."""
        value = declaration()
        value['routing']['bgp']['enabled'] = False

        files = config.render(value)

        self.assertFalse(any('frr' in name or 'routing.json' in name for name in files))
        self.assertNotIn('fd42:9876:5432::/48', files['etc/nftables.conf'])
        self.assertNotIn('fd42:9876:5432::/48', files['etc/unbound/unbound.conf.d/lanrith.conf'])
        self.assertIn('[Route]', files['etc/systemd/network/40-home.network'])

    def test_frr_clears_the_package_reload_for_all_enabled_peer_configs(self) -> None:
        """Clear the packaged FRR reload command for peer groups with and without credentials."""
        value = declaration()
        dropin = 'etc/systemd/system/frr.service.d/60-lanrith-routing.conf'
        for credentialed in (True, False):
            if not credentialed:
                del value['routing']['bgp']['peer_groups']['vpn']
            files = config.render(value)
            service = files[dropin].split('[Service]\n')[1]

            self.assertEqual(
                [line for line in service.splitlines() if line.startswith('ExecReload=')],
                ['ExecReload='],
            )
            self.assertEqual('BindReadOnlyPaths=' in service, credentialed)
            self.assertEqual(
                'usr/lib/systemd/system/lanrith-routing-credentials.service' in files, credentialed
            )

    def test_ipv4_direct_routes_keep_link_scope(self) -> None:
        """Give directly attached IPv4 routes link scope in the generated networkd configuration."""
        value = declaration()
        value['routing']['static_routes'] = [
            {'to': '198.51.100.0/24', 'network': 'home', 'on_link': True}
        ]

        self.assertIn(
            'Destination=198.51.100.0/24\nScope=link\n',
            config.render(value)['etc/systemd/network/40-home.network'],
        )

    def test_additional_attachments_keep_their_own_gateway_without_ra(self) -> None:
        """Configure each additional gateway address without advertising its prefix to clients."""
        value = declaration()
        value['networks']['home']['additional_subnets'] = [
            'fd42:1234:5678:500::60/124',
            'fd42:1234:5678:500::80/124',
        ]

        files = config.render(value)
        text = files['etc/systemd/network/40-home.network']

        self.assertIn('Address=fd42:1234:5678:500::61/124', text)
        self.assertIn('Address=fd42:1234:5678:500::81/124', text)
        self.assertNotIn('Prefix=fd42:1234:5678:500::', text)

    def test_router_identifier_is_stable_without_ipv4(self) -> None:
        """Generate an IPv4-formatted BGP router ID even on an IPv6-only router."""
        value = declaration()
        del value['networks']['home']['ipv4'], value['networks']['home']['dhcp4']
        files = config.render(value)

        self.assertRegex(files['etc/frr/frr.conf'], r'bgp router-id 10\.\d+\.\d+\.\d+')

    def test_static_route_does_not_admit_new_source_identities(self) -> None:
        """Installing a static route must leave the firewall source allowlist unchanged."""
        value = declaration()
        value['routing']['bgp']['enabled'] = False

        files = config.render(value)

        self.assertIn(
            'Destination=fd42:1234:5678:500::/64', files['etc/systemd/network/40-home.network']
        )
        self.assertNotIn('fd42:1234:5678:500::/64', files['etc/nftables.conf'])

    def test_reject_routes_into_other_attachments_and_control_addresses(self) -> None:
        """Reject static routes that overlap managed attachments or router control addresses."""
        for prefix in ('fd42:1234:5678:fe02::/64', 'fd42:1234:5678:10::/64', '192.168.10.1/32'):
            value = declaration()
            value['routing']['static_routes'][0]['to'] = prefix

            with self.subTest(prefix=prefix), self.assertRaises(ReleaseError):
                config.normalize(value)
        value = declaration()
        value['networks']['guest'] = {'interface': 'lan', 'vlan': 30, 'ipv4': '192.168.30.0/24'}
        value['routing']['static_routes'][0]['to'] = '192.168.30.0/24'

        with self.assertRaises(ReleaseError):
            config.normalize(value)

    def test_static_routes_cannot_claim_the_provider_service_subnet(self) -> None:
        """Reserve the service-plane subnet when validating owner-supplied static routes."""
        value = declaration()
        value['uplink']['ipv6'] = {
            'address': '2001:db8:20::2/48',
            'gateway': '2001:db8:20::1',
            'downstream_prefix': '2001:db8:20::/48',
            'delivery': 'on_link',
        }
        value['routing']['static_routes'][0]['to'] = '2001:db8:20:fe02::/64'

        with self.assertRaisesRegex(ReleaseError, 'managed service'):
            config.normalize(value)

    def test_dynamic_limits_cannot_be_silently_merged(self) -> None:
        """Reject peer groups with inseparable dynamic connection limits."""
        value = declaration()
        groups = value['routing']['bgp']['peer_groups']
        groups['extra'] = copy.deepcopy(groups['vpn'])
        groups['extra']['dynamic']['range'] = 'fd42:1234:5678:10::e200/120'

        with self.assertRaisesRegex(ReleaseError, 'One bounded'):
            config.normalize(value)

    def test_unsafe_dsr_remains_gated(self) -> None:
        """Reject direct server return when asymmetric replies violate the access policy."""
        value = declaration()
        value['routing']['asymmetric_replies'] = [
            {
                'mode': 'tcp_dsr',
                'from': {'network': 'home', 'addresses': 'fd42:1234:5678:10::/64'},
                'to': {'network': 'home', 'group': 'work'},
            }
        ]

        with self.assertRaisesRegex(ReleaseError, 'asymmetric repl'):
            config.render(value)

    def test_credentials_are_references_not_build_inputs(self) -> None:
        """Render a credential reference for FRR to resolve when the router starts."""
        value = config.normalize(declaration())
        files = config.render(value)
        manifest = json.loads(files['usr/share/lanrith/routing.json'])

        self.assertEqual(manifest['credentials'], {'@LANRITH_BGP_1@': 'vpn_bgp'})
        self.assertIn(
            'LoadCredential=vpn_bgp:/var/lib/lanrith/credentials/vpn_bgp',
            files['usr/lib/systemd/system/lanrith-routing-credentials.service'],
        )
        self.assertIn(
            'BindReadOnlyPaths=/run/lanrith-routing/frr.conf:/etc/frr/frr.conf',
            files['etc/systemd/system/frr.service.d/60-lanrith-routing.conf'],
        )

    @unittest.skipUnless(os.geteuid() == 0, 'systemd credentials require root ownership')
    def test_credential_materialization_is_atomic_and_rejects_injection(self) -> None:
        """Preserve the last valid FRR configuration when the replacement credential is invalid."""
        manifest = json.loads(config.render(declaration())['usr/share/lanrith/routing.json'])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, target = root / 'vpn_bgp', root / 'frr.conf'
            source.write_text('synthetic-test-password\n')
            source.chmod(0o600)
            routing_runtime.materialize(manifest, root, target)
            original = target.read_bytes()

            self.assertIn(b'neighbor LR1 password synthetic-test-password\n', original)
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)
            for bad in (
                'bad\nrouter bgp 1',
                'bad password',
                'bad;password',
                '@unresolved@',
                'x' * 81,
            ):
                source.write_text(bad)

                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    routing_runtime.materialize(manifest, root, target)
                self.assertEqual(target.read_bytes(), original)
            source.write_text('safe')
            source.chmod(0o644)

            with self.assertRaises(ValueError):
                routing_runtime.materialize(manifest, root, target)
            source.unlink()
            source.symlink_to(target)

            with self.assertRaises(OSError):
                routing_runtime.materialize(manifest, root, target)
            self.assertEqual(target.read_bytes(), original)
