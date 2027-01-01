"""Check that reader and producer permissions remain independent."""

import json
import unittest

from lanrith.compiler import render as config
from lanrith.compiler.discovery import discovery
from lanrith.compiler.dns import authoritative, dns64
from lanrith.compiler.network import service_plane
from lanrith.compiler.runtime_plan import required_units
from lanrith.contracts.release.release import ReleaseError
from tests.support.discovery.declarations import declaration, sharing_declaration


class SharingTests(unittest.TestCase):
    """Compile DNS-only, denied and single-role declarations."""

    def test_dns_grant(self) -> None:
        """Map the owner network to an explicit resolver grant."""
        value = declaration()
        settings = value['services']['discovery']
        settings.pop('external_publishers')
        settings['sharing'] = [{'from': 'home', 'to': 'dns'}]

        files = discovery.render(config.normalize(value))
        manifest = json.loads(files['etc/discovery-bridge/router.json'])

        self.assertEqual(manifest['sharing'][0]['from'], 'home')
        self.assertEqual(manifest['dns'][0]['id'], 'dns')
        self.assertNotIn('peers', manifest)
        self.assertEqual(json.loads(files['etc/discovery-bridge/dns.json']), manifest)
        self.assertEqual(len(manifest['dns'][0]['also_listen']), 1)

    def test_reader_only(self) -> None:
        """Do not open the registration port for a reader."""
        value = declaration()
        settings = value['services']['discovery']
        reader = settings.pop('external_publishers')['cluster']
        reader.pop('addresses')
        reader['fingerprint'] = 'a' * 64
        settings['workload_readers'] = {'reader': reader}
        settings['sharing'] = [{'from': 'home', 'to': 'reader'}]

        normalized = config.normalize(value)
        rules = '\n'.join(discovery.firewall_rules(normalized, 'input'))
        files = discovery.render(normalized)

        self.assertIn('9443', rules)
        self.assertNotIn('9444', rules)
        self.assertNotIn('etc/discovery-bridge/dns.json', files)

    def test_unknown_network(self) -> None:
        """Block unresolved paths before image assembly."""
        value = declaration()
        value['services']['discovery']['sharing'] = [{'from': 'unknown', 'to': 'home'}]

        with self.assertRaises(ReleaseError):
            config.normalize(value)

    def test_disabled(self) -> None:
        """Disable discovery without changing the owner's saved grants."""
        value = sharing_declaration()
        value['services']['discovery']['enabled'] = False

        normalized = config.normalize(value)

        self.assertEqual(discovery.render(normalized), {})
        self.assertFalse(discovery.firewall_rules(normalized, 'input'))
        self.assertFalse(any('discovery-bridge' in unit for unit in required_units(normalized)))
        self.assertNotIn('discovery', service_plane.topology(normalized)['endpoints'])

    def test_lan_only(self) -> None:
        """LAN selections, browse interests and DNS labels confer no other access."""
        value = sharing_declaration()

        normalized = config.normalize(value)
        files = config.render(value)
        router = json.loads(files['etc/discovery-bridge/router.json'])

        self.assertEqual(
            [(r['from'], r['to']) for r in router['sharing']],
            [('untrusted', 'trusted'), ('infra', 'trusted')],
        )
        self.assertEqual(router['sharing'][1]['services'], ['_ipp._tcp', '_smb._tcp'])
        self.assertTrue(
            all('zone' not in link and 'reverse' not in link for link in router['links'])
        )
        self.assertNotIn('dns', router)
        self.assertNotIn('peers', router)
        self.assertNotIn('etc/discovery-bridge/dns.json', files)
        self.assertNotIn('etc/unbound/unbound.conf.d/61-lanrith-discovery.conf', files)
        self.assertNotIn('discovery-bridge-dns.service', required_units(normalized))
        self.assertNotIn('discovery', service_plane.topology(normalized)['endpoints'])
        self.assertEqual(dns64.reverse_stubs(normalized), {})
        self.assertNotRegex(files['etc/nftables.conf'], r'\b944[34]\b')

    def test_delegation_and_reverse_follow_only_granted_zones(self) -> None:
        """Omit the configured default if its source is outside the DNS grant."""
        value = sharing_declaration()
        settings = value['services']['discovery']
        settings['sharing'].append({'from': 'infra', 'to': 'dns'})

        normalized = config.normalize(value)
        files = config.render(value)
        zones = files['etc/unbound/unbound.conf.d/61-lanrith-discovery.conf']

        self.assertIn('infrastructure.devices.example.test.', zones)
        self.assertNotIn('untrusted.devices.example.test.', zones)
        self.assertNotIn('db._dns-sd._udp', zones)
        self.assertEqual(list(dns64.reverse_stubs(normalized)), ['40.17.10.in-addr.arpa.'])
        self.assertIn('discovery-bridge-dns.service', required_units(normalized))
        self.assertIn('discovery', service_plane.topology(normalized)['endpoints'])
        entry = {'discovery_delegation': {'views': ['untrusted']}}
        with self.assertRaisesRegex(ReleaseError, 'distinct declared views'):
            authoritative.add_delegation(normalized, settings['domain'], entry, {})

    def test_renumber_and_nested_exclusion(self) -> None:
        """Follow a VLAN prefix change in the collector, firewall and resolver."""
        value = sharing_declaration()
        value['networks']['infra']['ipv4'] = '10.17.44.0/24'
        settings = value['services']['discovery']
        settings['sharing'].append({'from': 'infra', 'to': 'dns'})
        settings['revision'] = 2
        settings['exclude'] = ['10.17.44.64/26', '10.17.44.80/28']

        files = config.render(value)
        router = json.loads(files['etc/discovery-bridge/router.json'])
        link = next(link for link in router['links'] if link['id'] == 'infra')
        rules = discovery.firewall_rules(config.normalize(value), 'input')
        line = next(line for line in rules if '"lan.40"' in line and '5353' in line)

        self.assertEqual(router['revision'], 2)
        self.assertEqual(link['prefixes'], ['10.17.44.0/24'])
        self.assertIn('10.17.44.64/26', link['exclude'])
        self.assertIn('10.17.44.0/26', line)
        self.assertNotIn('10.17.44.64/26', line)
        self.assertIn('10.17.44.128/25', line)
        self.assertNotIn('10.17.40.', line)
        self.assertEqual(link['reverse'], ['44.17.10.in-addr.arpa.'])
        self.assertIn('lan.40', files['etc/avahi/avahi-daemon.conf'])

    def test_producer_and_reader_are_independent(self) -> None:
        """Add and remove each role without implicitly opening its counterpart."""
        value = declaration()
        settings = value['services']['discovery']
        publisher = settings['external_publishers']['cluster']
        publisher['fingerprint'] = 'a' * 64
        settings['sharing'] = [{'from': 'cluster', 'to': 'home', 'services': ['_http._tcp']}]

        producer_files = config.render(value)
        peers = json.loads(producer_files['etc/discovery-bridge/peers.json'])

        self.assertEqual([(p['scope'], p['writer']) for p in peers], [('cluster', True)])
        self.assertIn('tcp dport 9444 accept', producer_files['etc/nftables.conf'])
        self.assertNotIn('tcp dport 9443 accept', producer_files['etc/nftables.conf'])

        settings['workload_readers'] = {
            'reader': {'network': 'home', 'clients': publisher['clients'], 'fingerprint': 'b' * 64}
        }
        settings['sharing'].append({'from': 'home', 'to': 'reader'})

        both = config.render(value)
        peers = json.loads(both['etc/discovery-bridge/peers.json'])

        self.assertEqual({p['writer'] for p in peers}, {True, False})
        self.assertIn('tcp dport 9443 accept', both['etc/nftables.conf'])
        self.assertIn('tcp dport 9444 accept', both['etc/nftables.conf'])
        settings['workload_readers']['reader']['fingerprint'] = 'A' * 64
        with self.assertRaisesRegex(ReleaseError, 'credentials must differ'):
            config.normalize(value)

        del settings['external_publishers']
        settings['sharing'].pop(0)

        reader_files = config.render(value)
        self.assertIn('tcp dport 9443 accept', reader_files['etc/nftables.conf'])
        self.assertNotIn('tcp dport 9444 accept', reader_files['etc/nftables.conf'])

    def test_invalid_grants(self) -> None:
        """Reject malformed paths and exclusions during validation."""
        for invalid in (
            {'from': []},
            {'to': 'untrusted'},
            {'to': 'missing'},
            {'services': []},
            {'services': ['_ipp._tcp'], 'hosts_only': True},
            {'hosts_only': 1},
            {'endpoints': ['v4', 'v4']},
            {'endpoints': [{}]},
            {'deny': ['a..local']},
            {'deny_ports': [65536]},
            {'deny_addresses': ['10.17.0.1/16']},
        ):
            value = sharing_declaration()
            value['services']['discovery']['sharing'][0].update(invalid)

            with self.subTest(invalid=invalid), self.assertRaises(ReleaseError):
                config.normalize(value)

        settings = sharing_declaration()
        rules = settings['services']['discovery']['sharing']
        rules.append(rules[0])
        with self.assertRaises(ReleaseError):
            config.normalize(settings)

    def test_invalid_revision_or_incomplete_opt_in(self) -> None:
        """Prevent unusable revisions and partially upgraded declarations."""
        for revision in (0, True, 1 << 64, '1'):
            value = sharing_declaration()
            value['services']['discovery']['revision'] = revision

            with self.subTest(revision=revision), self.assertRaises(ReleaseError):
                config.normalize(value)

        value = declaration()
        settings = value['services']['discovery']
        settings['external_publishers']['cluster']['fingerprint'] = 'a' * 64
        with self.assertRaises(ReleaseError):
            config.normalize(value)

        settings['sharing'] = []
        with self.assertRaisesRegex(ReleaseError, 'explicit grant'):
            config.normalize(value)

        settings['sharing'] = [{'from': 'cluster', 'to': 'home'}]
        with self.assertRaisesRegex(ReleaseError, 'explicit producer services'):
            config.normalize(value)

    def test_reserved_nameserver_and_invalid_zone(self) -> None:
        """Keep the DNS nameserver out of every delegated zone."""
        for name in ('discovery-proxy', 'invalid_label'):
            value = sharing_declaration()
            settings = value['services']['discovery']
            settings['views'] = {name: 'infra'}
            settings['default_view'] = name
            settings['sharing'].append({'from': 'infra', 'to': 'dns'})

            with self.subTest(name=name), self.assertRaises(ReleaseError):
                config.render(value)

    def test_filters_survive_render(self) -> None:
        """Pass through explicit exclusions and canonicalise native addresses."""
        value = sharing_declaration()
        rule = value['services']['discovery']['sharing'][0]
        rule.update(
            deny=['sensor.', 'Printer._ipp._tcp.local.'],
            deny_ports=[8080],
            deny_addresses=['10.17.30.42'],
            endpoints=['v4'],
        )

        router = discovery.router_manifest(config.normalize(value))
        path = router['sharing'][0]

        self.assertEqual(path['deny'], ['sensor', 'Printer._ipp._tcp.local'])
        self.assertEqual(path['deny_ports'], [8080])
        self.assertEqual(path['deny_addresses'], ['10.17.30.42/32'])
        self.assertEqual(path['endpoints'], ['v4'])
