"""DNS alias resolution, writer boundaries and persistent initialization."""

import base64
import errno
import json
import os
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.compiler import render as config
from lanrith.compiler.dns import authoritative, authoritative_migration
from lanrith.compiler.network import service_plane
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.dns import dns_migration, dns_runtime
from tests.support.dns.authoritative import declaration
from tests.support.routing.declarations import declaration as routed_declaration

GROUP_READ_FILE_MODE = 0o640
MAX_UPDATE_BATCH_BYTES = 32_768


class AuthoritativeTests(unittest.TestCase):
    """Exercise the BIND configuration, zone seeds and persistent writer state."""

    def test_service_lifecycle_does_not_require_the_disabled_command_channel(self) -> None:
        """BIND must stop and reload successfully with its RNDC control channel disabled."""
        files = authoritative.render(config.normalize(declaration()))

        self.assertIn('controls {};', files['etc/bind/named.conf'])
        unit = files['etc/systemd/system/named.service.d/60-lanrith-services.conf']

        self.assertIn('ExecStop=\n', unit)
        self.assertIn('KillSignal=SIGTERM\n', unit)
        self.assertIn('ExecReload=\nExecReload=/usr/bin/kill -HUP $MAINPID\n', unit)
        self.assertNotIn('rndc', unit)

    def test_generated_records_and_nested_source_and_key_checks(self) -> None:
        """Each update grant binds a source ACL to the writer key that owns it."""
        value = config.normalize(declaration())
        files = config.render(value)
        text = files['etc/bind/named.conf']

        self.assertIn(
            'acl "writer-0" { !{ !{ 192.168.10.20/32; }; any; }; key "first-key"; };', text
        )
        self.assertIn('grant "first-key" subdomain example.test. A AAAA CNAME SRV TXT;', text)
        self.assertIn('grant "second-key" name dynamic-second.example.test. A;', text)
        self.assertIn('allow-transfer { "writer-0"; };', text)
        self.assertIn('recursion no;', text)
        zone = files['usr/share/lanrith/zones/db.home.arpa']

        self.assertIn('router IN A 192.168.10.1', zone)
        self.assertIn('@ IN NS ns1.home.arpa.', zone)
        self.assertIn('ns1 IN A 10.255.254.11', zone)
        self.assertIn('ns1 IN AAAA fd42:1234:5678:fe02::11', zone)
        self.assertIn('ntp IN A 10.255.254.40', zone)

        plane = service_plane.topology(value)

        self.assertIn('authoritative', plane['endpoints'])
        resolver = service_plane.render(value)['etc/unbound/unbound.conf.d/lanrith.conf']

        self.assertIn('stub-addr: fd42:1234:5678:fe02::11', resolver)
        self.assertIn('domain-insecure: "example.test."', resolver)
        # BIND can return local DNS replies, never initiate a new connection.
        for line in files['etc/lanrith/services.nft'].splitlines():
            if 'meta skuid "bind"' in line and line.endswith(' accept'):
                self.assertIn('oifname "lo"', line)
                self.assertIn('ct direction reply ct state { established, related }', line)
                self.assertIn('sport { 53 }', line)
        self.assertIn(
            'BindsTo=lanrith-services.service nftables.service lanrith-dns-state.service',
            files['etc/systemd/system/named.service.d/60-lanrith-services.conf'],
        )

    def test_parent_delegates_only_selected_views(self) -> None:
        """A parent zone delegates only the discovery views selected for that zone."""
        value = declaration()
        value['hardware']['interfaces']['guest'] = {
            'name': 'guest',
            'match': {'mac': '02:00:00:00:30:01'},
        }
        value['networks']['guest'] = {'interface': 'guest', 'ipv4': '172.20.30.0/24'}
        value['services']['discovery'] = {
            'enabled': True,
            'domain': 'devices.test',
            'networks': ['home', 'guest'],
            'alias_prefix': 'lab-',
            'views': {'home': 'home', 'other': 'guest'},
            'default_view': 'other',
        }
        entry = {
            'discovery_delegation': {'views': ['home'], 'publish_browse': True},
            'records': {'Discovery-Proxy': {'A': '10.255.254.12'}},
        }
        zones = value['services']['dns']['authoritative']['zones']
        zones['devices.test'] = entry

        def render() -> str:
            return config.render(value)['usr/share/lanrith/zones/db.devices.test']

        output = render()
        for line in (
            'home IN NS discovery-proxy.devices.test.',
            'Discovery-Proxy IN A 10.255.254.12',
            'Discovery-Proxy IN AAAA fd42:1234:5678:fe02::12',
            'b._dns-sd._udp IN PTR home.devices.test.',
            'lb._dns-sd._udp IN PTR home.devices.test.',
        ):
            self.assertIn(line, output.splitlines())
        self.assertNotIn('db._dns-sd._udp', output)
        self.assertNotIn('other.devices.test', output)
        entry['discovery_delegation']['publish_browse'] = False

        self.assertNotIn(' IN PTR ', render())
        entry['discovery_delegation']['publish_browse'] = True
        for label, record in (
            ('HOME', {'CNAME': 'somewhere.test.'}),
            ('ns.home', {'A': '192.0.2.8'}),
            ('B._DNS-SD._UDP', {'A': '192.0.2.9'}),
            ('Discovery-Proxy', {'A': '192.0.2.1'}),
        ):
            original = entry['records']
            entry['records'] = {**original, label: record}

            with self.subTest(label=label), self.assertRaises(ReleaseError):
                render()
            entry['records'] = original
        for child in (
            'home.devices.test',
            'nested.home.devices.test',
            'discovery-proxy.devices.test',
        ):
            zones[child] = {}

            with self.subTest(child=child), self.assertRaises(ReleaseError):
                render()
            del zones[child]
        for views in (['unknown'], ['home', 'home'], ['discovery-proxy']):
            entry['discovery_delegation']['views'] = views

            with self.subTest(views=views), self.assertRaises(ReleaseError):
                render()
        entry['discovery_delegation']['views'] = ['home']
        entry['persistent'] = True

        with self.assertRaises(ReleaseError):
            render()
        del entry['discovery_delegation']

        self.assertNotIn('home IN NS ', render())

    def test_direct_readers_and_bounded_grants(self) -> None:
        """Reader access and writer grants stay within the declared zone boundaries."""
        value = declaration()
        authority = value['services']['dns']['authoritative']
        authority['direct_readers'] = [{'network': 'home', 'addresses': '192.168.10.40'}]

        files = config.render(value)
        for name in ('etc/bind/named.conf', 'etc/lanrith/services.nft', 'etc/nftables.conf'):
            contents = files[name].splitlines()
            admission = [
                line
                for line in contents
                if (
                    'allow-query' in line or ('10.255.254.11' in line and 'dport 53 accept' in line)
                )
            ]

            self.assertTrue(
                any('192.168.10.40/32' in line for line in admission), (name, admission)
            )
            self.assertFalse(
                any('192.168.10.0/24' in line for line in admission), (name, admission)
            )
        for source in (
            {'network': 'home', 'addresses': '192.0.2.1'},
            {'addresses': '192.168.10.40'},
        ):
            authority['direct_readers'] = [source]

            with self.assertRaises(ReleaseError):
                config.render(value)
        del authority['direct_readers']
        writer = authority['writers']['first']
        for grant in (
            {'subtree': '@', 'types': ['ANY']},
            {'name': 'bad.', 'types': ['A']},
            {'name': 'x', 'subtree': 'y', 'types': ['A']},
            {'name': 'x', 'types': []},
            {'subtree': '@', 'types': ['AAA', 'A']},
            {'name': 'x', 'types': ['A', 'A']},
        ):
            writer['grants'] = [grant]

            with self.subTest(grant=grant), self.assertRaises(ReleaseError):
                config.render(value)
        writer['grants'] = []
        transfer_only = config.render(value)['etc/bind/named.conf']

        self.assertIn('allow-transfer { "writer-0"; };', transfer_only)
        self.assertNotIn('grant "first-key"', transfer_only)
        del writer['grants']

        self.assertIn('grant "first-key" zonesub ANY;', config.render(value)['etc/bind/named.conf'])
        authority['enabled'] = False

        self.assertNotIn('etc/bind/named.conf', config.render(value))

    def test_fixed_address_owners_and_their_delegation_path_precede_writer_grants(self) -> None:
        """Writer grants cannot replace a fixed address or an ancestor used for delegation."""
        value = declaration()
        authority = value['services']['dns']['authoritative']
        zone = authority['zones']['example.test']
        zone['records']['Node.Lab'] = {'AAAA': '2001:db8::1'}
        zone['fixed_records'] = ['nODE.lab']
        authority['zones']['child.sub.example.test'] = {}
        authority['zones']['other.child.sub.example.test'] = {}
        authority['zones']['home.arpa']['persistent'] = True
        del authority['writers']['first']['grants']
        files = config.render(value)
        policy = files['etc/bind/named.conf']
        for rule in (
            'deny "*" name node.lab.example.test. ANY;',
            'deny "*" name lab.example.test. DNAME NS;',
            'deny "*" name sub.example.test. DNAME NS;',
            'deny "*" name child.sub.example.test. CNAME DNAME DS NS;',
            'deny "*" name example.test. DNAME NS SOA;',
        ):
            self.assertLess(policy.index(rule), policy.index('grant "first-key" zonesub ANY;'))
        expected = json.loads(files['usr/share/lanrith/dns-fixed.json'])
        checked = {(r['name'], r['type']): r['desired'] for r in expected['example.test']}

        self.assertEqual(checked['node.lab.example.test.', 'AAAA'], ['2001:db8::1'])
        self.assertEqual(checked['node.lab.example.test.', 'A'], [])
        self.assertEqual(checked['lab.example.test.', 'NS'], [])
        self.assertEqual(checked['example.test.', 'NS'], ['ns1.home.arpa.'])
        self.assertIn('ns1.home.arpa.', {r['name'] for r in expected['home.arpa']})
        self.assertNotIn(
            'other.child.sub.example.test.', {r['name'] for r in expected['example.test']}
        )
        self.assertNotIn('seeded.example.test.', {r['name'] for r in expected['example.test']})
        for invalid in ('Node.Lab', ['missing'], ['Node.Lab', 'node.lab'], ['@']):
            zone['fixed_records'] = invalid

            with self.subTest(fixed_records=invalid), self.assertRaises(ReleaseError):
                config.render(value)
        zone['fixed_records'] = ['node.lab']
        authority['zones']['lab.example.test'] = {}

        with self.assertRaisesRegex(ReleaseError, 'most specific'):
            config.render(value)

    def test_fixed_prerequisites_batch_rrsets_and_identify_conflicts(self) -> None:
        """Batch fixed RRset checks and identify the record that conflicts on update."""
        addresses = ['2001:db8::10', '2001:db8::11']
        fixed = {f'host-{n}.example.test.': {'AAAA': addresses} for n in range(500)}
        expected = authoritative_migration.fixed_prerequisites(
            'example.test', fixed, [], [], 'example.test'
        )
        with patch.object(dns_migration, 'transaction', return_value=True) as update:
            dns_migration.check_fixed('example.test', expected, None)
        requests = [call.args[1] for call in update.call_args_list]

        self.assertGreater(len(requests), 1)
        self.assertTrue(
            all(
                sum(len(line) + 32 for line in request) <= MAX_UPDATE_BATCH_BYTES
                for request in requests
            )
        )
        by_line = {line: index for index, request in enumerate(requests) for line in request}
        for name in fixed:
            self.assertEqual(
                len({by_line[f'prereq yxrrset {name} AAAA {address}'] for address in addresses}), 1
            )
        with (
            patch.object(
                dns_migration,
                'transaction',
                side_effect=lambda _z, c, _k: 'prereq nxrrset host-200.example.test. A' not in c,
            ),
            self.assertRaisesRegex(
                dns_migration.MigrationError, r'for host-200\.example\.test\. A'
            ),
        ):
            dns_migration.check_fixed('example.test', expected, None)

    def test_large_zone_keeps_exact_writer_grants(self) -> None:
        """Generating a large zone must preserve each explicitly granted writer scope."""
        value = declaration()
        authority = value['services']['dns']['authoritative']
        records = {f'host-{i}': {'A': '192.0.2.1'} for i in range(4100)}
        authority['zones']['example.test']['records'] = records
        authority['zones']['example.test']['fixed_records'] = list(records)
        writer = authority['writers']['first']
        writer['grants'] = [{'name': name, 'types': ['TXT']} for name in records]

        files = config.render(value)

        self.assertEqual(files['etc/bind/named.conf'].count('deny "*" name host-'), len(records))
        grants = [
            line.strip()
            for line in files['etc/bind/named.conf'].splitlines()
            if line.strip().startswith('grant "first-key"')
        ]

        self.assertEqual(
            grants, [f'grant "first-key" name {name}.example.test. TXT;' for name in records]
        )
        zone_lines = set(files['usr/share/lanrith/zones/db.example.test'].splitlines())

        self.assertTrue(all(f'{name} IN A 192.0.2.1' in zone_lines for name in records))
        writer['grants'][-1]['name'] = 'outside.example.'

        with self.assertRaises(ReleaseError):
            config.render(value)
        writer['grants'] = {'name': 'single', 'types': ['A']}

        with self.assertRaisesRegex(ReleaseError, 'must be a list'):
            config.render(value)

    def test_routed_resolver_client_needs_a_separate_authority_grant(self) -> None:
        """A route to the resolver gives a client no implicit access to BIND."""
        value = routed_declaration()
        dns = declaration()['services']['dns']
        value['services'] = {'dns': dns}
        reader = 'fd42:9876:5432::17'
        for declared in (False, True):
            if declared:
                dns['authoritative']['direct_readers'] = [{'network': 'home', 'addresses': reader}]
            files = config.render(value)
            host = files['etc/nftables.conf'].splitlines()
            for transport in ('udp', 'tcp'):
                target = 'ip6 daddr { fd42:1234:5678:fe02::11 } ' + transport + ' dport 53 accept'

                self.assertEqual(
                    [line.strip() for line in host if target in line],
                    [f'iifname "lan" oifname "lr-services" ip6 saddr {{ {reader}/128 }} ' + target]
                    if declared
                    else [],
                )
            self.assertIn(
                'access-control: fd42:9876:5432::/48 allow',
                files['etc/unbound/unbound.conf.d/lanrith.conf'],
            )
            self.assertNotIn('fd42:9876:5432::/48;', files['etc/bind/named.conf'])

    def test_all_six_aliases_share_translation_targets(self) -> None:
        """DNS and NAT46 must resolve every declared alias to the same translated addresses."""
        value = declaration()
        maps = {
            f'service-{n}': {
                'ipv4': '10.255.200.' + str(n + 2),
                'ipv6': 'fd42:1234:5678:10::' + str(n + 20),
            }
            for n in range(6)
        }
        value['translation'] = {'nat46': {'enabled': True, 'mappings': maps}}
        records = value['services']['dns']['authoritative']['zones']['example.test']['records']
        records.update({name: {'A': {'alias': name}, 'AAAA': {'alias': name}} for name in maps})
        files = authoritative.render(config.normalize(value))
        zone = files['usr/share/lanrith/zones/db.example.test']
        for name, mapping in maps.items():
            self.assertIn(f'{name} IN A {mapping["ipv4"]}', zone)
            self.assertIn(f'{name} IN AAAA {mapping["ipv6"]}', zone)

    def test_disabling_authority_removes_dependencies_and_endpoint(self) -> None:
        """Disabling BIND removes its address and the resolver configuration that depends on it."""
        value = declaration()
        value['services']['dns']['authoritative']['enabled'] = False

        value = config.normalize(value)
        files = config.render(value)

        self.assertFalse(any('bind/' in p or 'dns-state' in p for p in files))
        self.assertNotIn('authoritative', service_plane.topology(value)['endpoints'])

    def test_reject_ambiguous_and_unbounded_writers(self) -> None:
        """Reject writers with ambiguous sources or grants outside their declared bounds."""
        for mutate in (
            lambda a: a['writers']['first'].update(sources={'addresses': '192.168.10.20'}),
            lambda a: a['writers']['first'].update(
                sources={'network': 'home', 'addresses': '192.0.2.20'}
            ),
            lambda a: a['zones']['example.test'].update(persistent=False),
            lambda a: a['writers']['second'].update(key_name='FIRST-KEY'),
            lambda a: a['zones']['home.arpa']['records'].update(
                {'escape.example.': {'A': '192.0.2.1'}}
            ),
            lambda a: a['zones']['home.arpa']['records'].update({'ROUTER': {'A': '192.0.2.1'}}),
            lambda a: a['zones']['home.arpa']['records'].update({'ns1': {'A': '192.0.2.1'}}),
        ):
            value = declaration()
            mutate(value['services']['dns']['authoritative'])

            with self.assertRaises(ReleaseError):
                config.normalize(value)
        value = declaration()
        value['services']['dns']['blocked_domains'] = ['test']

        with self.assertRaisesRegex(ReleaseError, 'blocked domain'):
            config.normalize(value)

    def test_managed_rrsets_are_opt_in_and_validate_prerequisites(self) -> None:
        """Generate update prerequisites only for RRsets enrolled in release management."""

        def with_zone(change: dict) -> dict[str, str]:
            value = declaration()
            zone = value['services']['dns']['authoritative']['zones']['example.test']
            zone.update(change)
            return authoritative.render(config.normalize(value))

        self.assertNotIn('etc/bind/lanrith-migration.conf', with_zone({}))

        files = with_zone({'managed_rrsets': {'seeded': {'A': {'previous': ['192.0.2.10']}}}})

        self.assertEqual(
            json.loads(files['usr/share/lanrith/dns-migration.json']),
            {
                'example.test': [
                    {
                        'name': 'seeded.example.test.',
                        'type': 'A',
                        'previous': ['192.0.2.10'],
                        'desired': ['192.0.2.20'],
                    }
                ]
            },
        )
        policy = files['etc/bind/named.conf']

        self.assertIn('deny "*" name seeded.example.test. A CNAME;', policy)
        private = files['etc/bind/lanrith-migration.conf']

        self.assertIn('grant "lanrith-migration" name seeded.example.test. A;', private)
        self.assertNotIn('zonesub', private)
        self.assertNotIn('lanrith-migration', policy)
        for changes in (
            {'managed_rrsets': {'typo': {'AAAA': {'previous': []}}}},
            {'managed_rrsets': {'seeded': {'A': {'previous': ['2001:db8::1']}}}},
            {'managed_rrsets': {'seeded': {'A': {'previous': [], 'remove': True}}}},
            {'managed_rrsets': {'x': {'A': {'previous': [], 'remove': True}}}},
            {'managed_rrsets': {'seeded.': {'A': {'previous': []}}}},
            {'managed_rrsets': {'seeded': {'A': {'previous': ['192.0.2.1'] * 2}}}},
            {'persistent': False, 'managed_rrsets': {'seeded': {'A': {'previous': []}}}},
        ):
            with self.subTest(changes=changes), self.assertRaises(ReleaseError):
                with_zone(changes)

    def _check_winning_mode(self, prepare: Callable, target: Path, mode: int) -> None:
        def winner(*_args: object, **_kwargs: object) -> None:
            target.write_text('another initializer')
            target.chmod(mode)
            raise FileExistsError

        with patch.object(dns_runtime.os, 'link', side_effect=winner):
            if mode == GROUP_READ_FILE_MODE:
                prepare()
            else:
                with self.assertRaisesRegex(ValueError, 'unsafe metadata'):
                    prepare()
            self.assertEqual(target.read_text(), 'another initializer')
        target.unlink()

        self.assertFalse(list(target.parent.glob('.lanrith-seed-*')))

    def _check_retained_zone(
        self, prepare: Callable, journal: Path, target: Path, runtime: Path
    ) -> None:
        with self.assertRaisesRegex(dns_runtime.IncompleteRestoreError, 'example.test'):
            prepare()
        self.assertFalse(target.exists())
        self.assertEqual(journal.read_bytes(), b'journal marker')
        target.write_bytes(b'retained')
        (runtime / 'keys.conf').write_text('expired')
        prepare()

        self.assertEqual(target.read_bytes(), b'retained')
        self.assertEqual(journal.read_bytes(), b'journal marker')
        self.assertEqual((runtime / 'keys.conf').read_text(), '')

    def test_state_checks_before_allocation_and_verifies_publication_winner(self) -> None:
        """Check state before creating it and verify the winning publication after a race."""
        files = authoritative.render(config.normalize(declaration()))
        manifest = json.loads(files['usr/share/lanrith/authoritative.json'])
        manifest['credentials'] = {}
        uid, gid = os.getuid(), os.getgid()

        account = SimpleNamespace(pw_uid=uid, pw_gid=gid, gr_gid=gid)
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(dns_runtime.pwd, 'getpwnam', return_value=account),
            patch.object(dns_runtime.grp, 'getgrnam', return_value=account),
            patch.object(dns_runtime.os, 'fchown'),
        ):
            root = Path(temporary)
            source = root / manifest['seeds'][0]['source'][1:]
            source.parent.mkdir(parents=True)
            source.write_text('seed')
            target = root / manifest['seeds'][0]['target'][1:]
            target.parent.mkdir(parents=True)
            journal = target.with_name(target.name + '.jnl')
            runtime = root / 'run'
            runtime.mkdir()

            def prepare() -> None:
                dns_runtime.prepare(manifest, root, runtime, root=root)

            allocate = tempfile.mkstemp

            def full_cache(*, prefix: str, **paths: Path) -> tuple[int, str]:
                directory = paths['dir']
                if directory == target.parent:
                    raise OSError(errno.ENOSPC, 'synthetic full cache')
                return allocate(prefix=prefix, dir=directory)

            with patch.object(tempfile, 'mkstemp', side_effect=full_cache):
                with self.assertRaises(OSError) as failure:
                    prepare()
                self.assertEqual(failure.exception.errno, errno.ENOSPC)
                self.assertFalse(target.exists())
                journal.write_bytes(b'journal marker')

                self._check_retained_zone(prepare, journal, target, runtime)
                with (
                    patch.object(
                        dns_runtime.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=uid + 1)
                    ),
                    self.assertRaisesRegex(ValueError, 'unsafe metadata'),
                ):
                    prepare()
                target.chmod(0o664)

                with self.assertRaisesRegex(ValueError, 'unsafe metadata'):
                    prepare()
                target.unlink()
                target.symlink_to(journal)

                with self.assertRaisesRegex(ValueError, 'unsafe metadata'):
                    prepare()
            target.unlink()
            journal.unlink()

            for mode in (0o640, 0o664):
                self._check_winning_mode(prepare, target, mode)

            # A compact declaration can expand into more than one MiB of zone data.
            source.write_text(''.join(f'host-{n} IN AAAA 2001:db8::1\n' for n in range(40000)))
            prepare()

            self.assertEqual(target.read_bytes(), source.read_bytes())

    @unittest.skipUnless(os.geteuid() == 0, 'persistent service state requires package ownership')
    def test_restart_retains_zone_and_journal_and_rejects_bad_credentials(self) -> None:
        """Keep the zone and journal across restarts and reject invalid writer credentials."""
        files = authoritative.render(config.normalize(declaration()))
        manifest = json.loads(files['usr/share/lanrith/authoritative.json'])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            credentials, runtime = root / 'credentials', root / 'runtime'
            credentials.mkdir(mode=0o700)
            runtime.mkdir(mode=0o700)
            state = root / 'var/cache/bind'
            state.mkdir(parents=True)
            for name in ('first_tsig', 'second_tsig'):
                (credentials / name).write_bytes(
                    base64.b64encode(b'synthetic DNS test credential only')
                )
                (credentials / name).chmod(0o600)
            dns_runtime.prepare(manifest, credentials, runtime, root=root)
            zone = state / 'db.example.test'
            zone.write_text('existing dynamic zone contents\n')
            journal = state / 'db.example.test.jnl'
            journal.write_bytes(b'existing binary journal')
            dns_runtime.prepare(manifest, credentials, runtime, root=root)

            self.assertEqual(zone.read_text(), 'existing dynamic zone contents\n')
            self.assertEqual(journal.read_bytes(), b'existing binary journal')
            self.assertFalse(list(state.glob('.lanrith-seed-*')))

            key_file = (runtime / 'keys.conf').read_bytes()
            (credentials / 'first_tsig').write_bytes(b'"; include "/etc/passwd";')

            with self.assertRaises(ValueError):
                dns_runtime.prepare(manifest, credentials, runtime, root=root)
            self.assertEqual((runtime / 'keys.conf').read_bytes(), key_file)
            zone.unlink()
            zone.symlink_to(journal)

            with self.assertRaises(ValueError):
                dns_runtime.prepare(
                    {**manifest, 'credentials': {}}, credentials, runtime, root=root
                )
            self.assertEqual(journal.read_bytes(), b'existing binary journal')
