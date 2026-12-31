"""The alias and IPv6 destination share ordered policy, never an implicit permit."""

import copy
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.build import assembly as build
from lanrith.build.finalize_image import verify_compiled_files
from lanrith.compiler import render as config
from lanrith.compiler.firewall import firewall
from lanrith.compiler.translation import nat46
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.translation import translation_runtime
from tests.support.translation import routes
from tests.support.translation.nat46 import declaration


class Nat46Tests(unittest.TestCase):
    """Keep translated IPv4 destinations bound to their declared network attachment."""

    def test_translated_destination_keeps_address_with_its_attachment(self) -> None:
        """Translated destination keeps address with its attachment."""
        value = config.normalize(declaration())
        entry = next(iter(nat46.component(value)['mappings'].values()))
        for selected, expected in (
            ({'interface': 'nat46', 'addresses': entry['ipv4']}, True),
            ({'network': 'servers', 'addresses': entry['ipv6']}, True),
            ({'interface': 'nat46', 'addresses': entry['ipv6']}, False),
            ({'network': 'servers', 'addresses': entry['ipv4']}, False),
        ):
            with self.subTest(selected=selected):
                rule = {'action': 'allow', 'from': 'home', 'to': selected}

                self.assertEqual(nat46.destinations(value, rule, entry), expected)

    def test_mapped_destination_deny_precedes_alias_permission(self) -> None:
        """Deny a mapped destination before considering its alias permission."""
        value = config.normalize(declaration())
        entry = next(iter(nat46.component(value)['mappings'].values()))
        rules = nat46.original_rules(value, entry)

        self.assertIn('192.168.10.90/32', rules[0])
        self.assertIn('oifname "nat46"', rules[0])
        self.assertTrue(rules[0].endswith('drop'))
        self.assertEqual(len(rules), 4)

        text = firewall.render(value, access_backend='legacy')

        self.assertLess(text.index('jump nat46_output'), text.index('chain output'))
        self.assertLess(text.index('iifname "lr-services" drop'), text.index('jump nat46_output'))
        self.assertIn('@nh,160,32 . tcp sport . tcp dport @n46_0_tcp_forward', text)
        self.assertIn('@nh,128,32 . udp dport . udp sport @n46_5_udp_reply', text)
        self.assertIn('iifname != "nat46" ip6 saddr fd42:1234:5678:fd46::/96 drop', text)
        self.assertIn('ct state related ct direction reply ct original ip6 daddr', text)
        self.assertIn('timeout 2s; size 1024', text)

    def test_static_translation_does_not_take_custody_of_legacy_state(self) -> None:
        """Static translation does not take custody of legacy state."""
        files = config.render(declaration())

        self.assertNotIn('data-dir', files['etc/tayga-nat46.conf'])
        self.assertNotIn('usr/lib/tmpfiles.d/80-lanrith-nat46.conf', files)
        self.assertNotIn('ReadWritePaths=', files['usr/lib/systemd/system/lanrith-nat46.service'])

    def test_partial_owner_permissions_keep_source_ports_and_destination(self) -> None:
        """Partial owner permissions keep source ports and destination."""
        raw = declaration()
        raw['access']['rules'] = [
            {
                'action': 'allow',
                'from': {
                    'network': 'home',
                    'addresses': '192.168.10.2',
                    'mac': '02:00:00:00:01:02',
                },
                'to': {'network': 'servers', 'addresses': 'fd42:1234:5678:20::10'},
                'protocol': 'tcp',
                'ports': [443],
                'authorization': 'owner',
            }
        ]

        value = config.normalize(raw)
        entries = list(nat46.component(value)['mappings'].values())

        result = nat46.original_rules(value, entries[0])

        self.assertEqual(len(result), 1)
        for scope in (
            '192.168.10.2/32',
            'iifname "lan"',
            'ether saddr 02:00:00:00:01:02',
            'tcp dport { 443 }',
        ):
            self.assertIn(scope, result[0])
        self.assertEqual(nat46.original_rules(value, entries[1]), [])
        raw['access']['rules'][0]['to']['network'] = 'home'

        with self.assertRaises(ReleaseError):
            config.normalize(raw)

    def test_directory_requirement_is_terminal_and_remains_gated(self) -> None:
        """Directory requirement is terminal and remains gated."""
        raw = declaration()
        raw['access']['rules'].insert(
            0, {'action': 'allow', 'from': 'home', 'to': 'servers', 'authorization': 'directory'}
        )
        value = config.normalize(declaration())
        value['access']['rules'] = raw['access']['rules']

        rules = nat46.original_rules(value, next(iter(nat46.component(value)['mappings'].values())))

        self.assertTrue(rules[0].endswith('jump directory_grants'))
        with self.assertRaisesRegex(ReleaseError, 'Directory-authorized rules require'):
            config.render(value)
        # A directory rule cannot be enabled accidentally by leaving identity off.
        raw['translation'] = {}
        raw['access']['rules'] = [raw['access']['rules'][0]]

        with self.assertRaisesRegex(ReleaseError, 'Directory-authorized rules require'):
            config.render(raw)

    def test_disabled_component_leaves_no_routes_units_sets_or_interfaces(self) -> None:
        """Disabled component leaves no routes units sets or interfaces."""
        raw = declaration()
        raw['translation']['nat46']['enabled'] = False
        raw['access']['rules'] = []

        value = config.normalize(raw)

        self.assertEqual(nat46.render(value), {})
        self.assertNotIn('nat46', firewall.render(value))

    def test_foreign_interface_is_not_adopted_or_removed(self) -> None:
        """Foreign interface is not adopted or removed."""
        manifest = {'config_sha256': '0' * 64}
        for link in (
            {'ifname': 'nat46', 'linkinfo': {'info_kind': 'dummy'}},
            {
                'ifname': 'nat46',
                'ifalias': 'lanrith-nat46:' + '0' * 64,
                'linkinfo': {'info_kind': 'tun', 'info_data': {'type': 'tun', 'user': 10}},
            },
            {
                'ifname': 'nat46',
                'ifalias': 'lanrith-nat46:' + '0' * 64,
                'linkinfo': {
                    'info_kind': 'tun',
                    'info_data': {'type': 'tun', 'user': 20, 'persist': True, 'multi_queue': False},
                },
            },
        ):
            with (
                patch.object(translation_runtime, 'run', return_value=[link]),
                self.assertRaises(ReleaseError),
            ):
                translation_runtime.existing(manifest, 20)

    def test_tayga_uses_exclusive_multi_queue_tun_with_packet_information(self) -> None:
        """Both backends attach the published translator to the same kind of TUN."""
        for backend in ('tun', 'legacy'):
            files = config.render(declaration(), access_backend=backend)
            manifest = json.loads(files['usr/share/lanrith/nat46.json'])
            unit = files['usr/lib/systemd/system/lanrith-nat46.service']

            with (
                self.subTest(backend=backend),
                patch.object(Path, 'open'),
                patch.object(translation_runtime.fcntl, 'ioctl') as ioctl,
                patch.object(translation_runtime.socket, 'if_nametoindex', return_value=17),
                patch.object(translation_runtime, 'run'),
            ):
                translation_runtime.create_link(manifest, 20)

            self.assertIn('ExecStart=/usr/lib/lanrith/tayga-internal ', unit)
            self.assertEqual(
                ioctl.call_args_list[0].args[1:],
                (0x400454CA, struct.pack('16sH', b'nat46', 0x8101)),
            )

    def test_render_is_independent_of_nat64_and_preserves_all_maps(self) -> None:
        """Render is independent of NAT64 and preserves all maps."""
        raw = declaration()

        value = config.normalize(raw)
        files = nat46.render(value)
        rendered = config.render(value, access_backend='legacy')
        for name, content in files.items():
            self.assertEqual(rendered[name], content)
        self.assertEqual(files['etc/tayga-nat46.conf'].count('\nmap '), 6)
        self.assertNotIn('dynamic-pool', files['etc/tayga-nat46.conf'])
        self.assertIn('User=lanrith-nat46', files['usr/lib/systemd/system/lanrith-nat46.service'])
        self.assertIn(
            'CapabilityBoundingSet=\n', files['usr/lib/systemd/system/lanrith-nat46.service']
        )
        self.assertIn(
            'MemoryMax=128M\nMemorySwapMax=0\nTasksMax=65\nLimitNOFILE=256\n',
            files['usr/lib/systemd/system/lanrith-nat46.service'],
        )
        changed = copy.deepcopy(raw)
        changed['translation']['nat64'] = {'enabled': True}

        self.assertEqual(files, nat46.render(config.normalize(changed)))

    def test_translator_cannot_adopt_a_physical_name_or_mapped_ipv4_target(self) -> None:
        """Translator cannot adopt a physical name or mapped IPv4 target."""
        for change in ('interface', 'target'):
            with self.subTest(change=change):
                value = declaration()
                if change == 'interface':
                    value['hardware']['interfaces']['lan']['name'] = 'nat46'
                else:
                    value['translation']['nat46']['mappings']['service0']['ipv6'] = (
                        '::ffff:192.168.10.2'
                    )
                with self.assertRaises(ReleaseError):
                    config.normalize(value)

    def test_mismatched_configuration_fails_during_finalization(self) -> None:
        """Reject a changed TAYGA configuration before signing the root."""
        value = config.normalize(declaration())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            overlay = root / 'mkosi.extra'
            config.write(value, overlay)
            target = overlay / 'etc/tayga-nat46.conf'
            manifest = json.loads((overlay / 'usr/share/lanrith/nat46.json').read_bytes())
            expected = {'etc/tayga-nat46.conf': manifest['config_sha256']}
            verify_compiled_files(overlay, expected, owner=os.getuid())
            target.write_bytes(b'changed map')

            with self.assertRaisesRegex(ValueError, 'Compiled file changed'):
                verify_compiled_files(overlay, expected, owner=os.getuid())

    def test_restart_retires_only_the_selected_components_connections(self) -> None:
        """Retire only the selected translator's connections on restart."""
        manifest = json.loads(
            nat46.render(config.normalize(declaration()))['usr/share/lanrith/nat46.json']
        )
        for code, diagnostic, allowed in (
            (0, '', True),
            (1, 'conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.\n', True),
            (1, 'permission denied', False),
            (2, 'invalid arguments', False),
        ):
            with (
                self.subTest(code=code, diagnostic=diagnostic),
                patch.object(
                    translation_runtime.subprocess,
                    'run',
                    return_value=SimpleNamespace(returncode=code, stderr=diagnostic),
                ) as run,
            ):
                if not allowed:
                    with self.assertRaises(ReleaseError):
                        translation_runtime.reset_connections(manifest)
                    self.assertEqual(run.call_count, 1)
                    continue
                translation_runtime.reset_connections(manifest)
                arguments = [call.args[0] for call in run.call_args_list]

                self.assertEqual(
                    arguments,
                    [
                        ['/usr/sbin/conntrack', '-D', '-f', family, field, manifest[key]]
                        for family, key in (('ipv4', 'pool'), ('ipv6', 'prefix'))
                        for field in ('--orig-src', '--orig-dst')
                    ],
                )

    def test_failed_setup_removes_only_the_interface_it_created(self) -> None:
        """Failed setup removes only the interface it created."""
        manifest = json.loads(
            nat46.render(config.normalize(declaration()))['usr/share/lanrith/nat46.json']
        )
        for previous_index in (None, 17):
            with (
                self.subTest(previous_index=previous_index),
                patch.object(translation_runtime, 'owned_route', return_value=False),
                patch.object(translation_runtime, 'existing', return_value=17),
                patch.object(translation_runtime, 'create_link', return_value=17),
                patch.object(Path, 'read_text', return_value='1'),
                patch.object(
                    translation_runtime, 'address_state', side_effect=OSError('interrupted')
                ),
                patch.object(translation_runtime, 'delete_index') as delete,
                self.assertRaisesRegex(OSError, 'interrupted'),
            ):
                translation_runtime.setup(manifest, 61000, previous_index)
            if previous_index is None:
                delete.assert_called_once_with(17)
            else:
                delete.assert_not_called()

    def test_effective_routes_include_every_mapping_on_its_client_and_server(self) -> None:
        """Effective routes include every mapping on its client and server."""
        raw = declaration()
        raw['networks']['home']['additional_subnets'] = ['192.0.2.0/28']
        raw['networks']['servers']['routed_prefixes'] = ['198.18.12.7/32']

        value = config.normalize(raw)
        files = nat46.render(value)
        manifest = json.loads(files['usr/share/lanrith/nat46.json'])
        cases = set(routes.forwarding_cases(manifest))

        self.assertEqual(
            manifest['route_contexts']['clients'],
            [['lan', '192.0.2.2'], ['lan', '192.168.10.2'], ['servers', '198.18.12.7']],
        )
        for entry in manifest['mappings'].values():
            self.assertIn((entry['ipv4'], 'lan', '192.168.10.2', 'forward'), cases)
            self.assertIn((entry['ipv4'], 'servers', '198.18.12.7', 'forward'), cases)
            self.assertIn(
                ('fd42:1234:5678:fd46::c612:c07', 'servers', entry['ipv6'], 'return'), cases
            )
            self.assertIn(
                ('fd42:1234:5678:fd46::c0a8:a02', 'servers', entry['ipv6'], 'return'), cases
            )
        self.assertIn((manifest['ipv4'], None, None, 'local'), cases)
        self.assertIn((manifest['ipv6'], None, None, 'local'), cases)
        del manifest['route_contexts']
        older = set(routes.forwarding_cases(manifest))

        self.assertIn((entry['ipv4'], None, None, 'forward'), older)

    def test_native_boundary_checks_declared_aliases_before_access(self) -> None:
        """Native boundary checks declared aliases before access."""
        raw = declaration()
        maps = raw['translation']['nat46']['mappings']
        maps['service2']['ipv4'] = '10.255.200.90'

        policy = firewall.render(config.normalize(raw), access_backend='tun')
        aliases = ', '.join(entry['ipv4'] for entry in maps.values())
        boundary = policy.split(' chain tp_boundary {', 1)[1].split('\n }', 1)[0]

        self.assertIn(f'oifname "nat46" ip daddr != {{ {aliases} }} drop', boundary)
        forward = policy.split(' chain forward {', 1)[1].split('\n }', 1)[0]

        self.assertLess(forward.index('jump tp_boundary'), forward.index('goto tp_fresh'))
        self.assertLess(forward.index('jump tp_boundary'), forward.index('goto tp_access'))

    def test_only_the_declared_direct_route_is_reused(self) -> None:
        """Only the declared direct route is reused."""
        prefix = '10.255.200.0/24'
        row = {'dst': prefix, 'dev': 'nat46', 'scope': 'link', 'flags': ['linkdown']}

        self.assertTrue(translation_runtime.direct(row, prefix, 'nat46'))
        for change in (
            {'dev': 'lan'},
            {'type': 'blackhole'},
            {'scope': 'host'},
            {'table': 'local'},
            {'metric': 2},
            {'protocol': 'bgp'},
            {'gateway': '192.0.2.1'},
            {'nhid': 3},
            {'nexthops': []},
            {'encap': {}},
        ):
            with self.subTest(change=change):
                self.assertFalse(translation_runtime.direct({**row, **change}, prefix, 'nat46'))

    def test_rule_names_are_not_part_of_enforcement(self) -> None:
        """Rule names are not part of enforcement."""
        raw = declaration()

        before = firewall.render(config.normalize(raw))
        for index, rule in enumerate(raw['access']['rules']):
            rule['name'] = 'Descriptive name ' + str(index)
        self.assertEqual(before, firewall.render(config.normalize(raw)))

    def test_assembly_activates_translator_and_requires_its_health(self) -> None:
        """Assembly activates translator and requires its health."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-assembly-input')
            build.assembly(declaration(), base, root / 'image', version='0.1.0', sequence=9)
            overlay = root / 'image/mkosi.extra'
            service = 'lanrith-nat46.service'

            self.assertEqual(
                (overlay / 'usr/lib/systemd/system/multi-user.target.wants' / service).readlink(),
                Path('/usr/lib/systemd/system') / service,
            )
            self.assertIn(
                service, (overlay / 'usr/lib/systemd/system/lanrith-health.service').read_text()
            )
            self.assertTrue(
                (
                    overlay / 'usr/lib/lanrith/lanrith/runtime/translation/translation_runtime.py'
                ).is_file()
            )
            self.assertEqual(
                json.loads((overlay / 'usr/share/lanrith/nat46.json').read_text())['component'],
                'nat46',
            )
            self.assertFalse((overlay / 'etc/tayga.conf').exists())


if __name__ == '__main__':
    unittest.main()
