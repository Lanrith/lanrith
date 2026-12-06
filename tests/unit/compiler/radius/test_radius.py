"""RADIUS is compiled as bounded connectivity, never embedded credentials."""

import copy
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.compiler.policy import policy_agent
from lanrith.compiler.radius import radius
from lanrith.contracts.release.release import ReleaseError
from tests.support.credentials.credential_image import fixture
from tests.support.radius.declarations import (
    OTHER_GROUP,
    declaration,
    group_placement,
    provider_export,
)


class RadiusContractTests(unittest.TestCase):
    """Exercise RADIUS policy admission, credentials and fallback decisions."""

    def test_literal_vlan_groups_with_and_without_firewall_policy(self) -> None:
        """Install a directory lookup and the NAS credential files in either image."""
        for firewall in (True, False):
            value = group_placement()
            if not firewall:
                del value['identity']['policy']
                value['access']['rules'] = []
            with self.subTest(firewall=firewall), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                value = fixture(root, value)
                base = root / 'base.tar'
                base.write_bytes(b'synthetic')
                build.assembly(value, base, root / 'image', version='0.1.0', sequence=1)
                tree = root / 'image/mkosi.extra'
                manifest = json.loads(
                    (tree / 'usr/share/lanrith/radius-placement.json').read_bytes()
                )
                worker = (
                    tree / 'usr/lib/systemd/system/lanrith-radius-placement@.service'
                ).read_text()

                self.assertEqual(manifest['groups'], {'vlan-untrusted': 22, 'Workshop devices': 1})
                self.assertEqual(manifest['default_vlan'], 22)
                self.assertEqual(
                    set(value['credentials']), {'radius_wired', 'radius_wireless', 'directory_bind'}
                )
                self.assertIn(
                    'LoadCredential=directory-password:/usr/lib/lanrith/credentials/core/directory_bind',
                    worker,
                )
                self.assertTrue((tree / 'usr/lib/lanrith/radius-placement').is_file())
                self.assertNotIn(
                    'home_server ', (tree / 'etc/freeradius/3.0/proxy.conf').read_text()
                )

    def test_invalid_placement_group_declarations(self) -> None:
        """Reject wildcard, ambiguous and unresolved group mappings."""
        for groups in (
            {},
            {'vlan-*': 'devices'},
            {'devices': 'missing'},
            {'Workshop': 'home', 'workshop': 'devices'},
            {'  vlan-untrusted': 'devices'},
        ):
            value = group_placement()
            value['identity']['radius']['admission']['vlan_groups'] = groups

            with self.subTest(groups=groups), self.assertRaises(ReleaseError):
                config.normalize(value)

        value = group_placement()
        value['identity']['radius']['proxy'] = declaration()['identity']['radius']['proxy']
        with self.assertRaisesRegex(ReleaseError, 'cannot use a proxy'):
            config.normalize(value)

    def test_backend_requires_both_credential_roles_and_skips_disabled_service(self) -> None:
        """An enabled proxy requires credentials for the NAS and the upstream server."""
        for field, diagnostic in (
            ('clients', 'at least one configured NAS'),
            ('proxy', 'requires an upstream proxy'),
        ):
            value = declaration()
            del value['identity']['radius'][field]

            with self.subTest(field=field), self.assertRaisesRegex(ReleaseError, diagnostic):
                config.normalize(value)
        value = declaration()
        value['identity']['radius'] = {'enabled': False}

        files = config.render(config.normalize(value))

        self.assertNotIn('usr/share/lanrith/radius.json', files)
        self.assertNotIn('etc/systemd/system/freeradius.service.d/60-lanrith.conf', files)
        self.assertNotIn('usr/lib/systemd/system/lanrith-radius-runtime.service', files)

    def test_host_boundary_admits_only_configured_nas_udp_to_radius(self) -> None:
        """Limit host-side UDP access to the exact configured NAS selectors."""
        value = config.normalize(declaration())
        files = config.render(value)
        policy = radius.manifest(value)
        nas = sorted(str(ipaddress.ip_network(c['address'])) for c in policy['clients'])
        network = value['networks'][value['identity']['radius']['network']]['name']
        rules = [
            line.strip()
            for line in files['etc/nftables.conf'].splitlines()
            if 'dport { 1812, 1813 }' in line
        ]
        target = next(a for a in policy['listeners'] if ':' not in a)

        self.assertEqual(
            rules,
            [
                (
                    f'iifname "{network}" oifname "lr-services" '
                    f'ip saddr {{ {", ".join(nas)} }} ip daddr {{ '
                    f'{target} }} udp dport {{ 1812, 1813 }} accept'
                )
            ],
        )
        forward = files['etc/nftables.conf'].split('chain forward', 1)[1]

        self.assertLess(forward.index('ct state invalid,untracked drop'), forward.index(rules[0]))
        self.assertLess(forward.index(rules[0]), forward.index('oifname "lr-services" drop'))
        value['identity']['radius'] = {'enabled': False}

        self.assertNotIn('dport { 1812, 1813 }', config.render(value)['etc/nftables.conf'])

    def test_transport_controls_the_shared_secret_requirement(self) -> None:
        """Require the shared secrets used by the selected UDP transport."""
        value = declaration()
        for client in value['identity']['radius']['clients'].values():
            client['transport'] = 'udp'
        value['identity']['radius']['proxy']['transport'] = 'udp'

        self.assertEqual(
            radius.manifest(config.normalize(value)),
            radius.manifest(config.normalize(declaration())),
        )
        client = value['identity']['radius']['clients']['wired-switch']
        client.pop('credential')

        with self.assertRaisesRegex(ReleaseError, 'UDP NAS client requires a shared-secret'):
            config.normalize(value)
        client['transport'] = 'tls'

        with self.assertRaisesRegex(ReleaseError, 'currently supports UDP'):
            config.normalize(value)

    def test_proxy_admission_does_not_require_a_directory_or_bind_password(self) -> None:
        """Configure a standalone MAC proxy without provisioning LDAP credentials."""
        value = declaration()
        value['identity'] = {'radius': value['identity']['radius']}
        value['identity']['radius']['admission'] = {'network': 'devices'}
        value['access']['rules'] = []
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = fixture(root, value)

            self.assertEqual(
                set(value['credentials']), {'radius_wired', 'radius_wireless', 'radius_upstream'}
            )
            base = root / 'base.tar'
            base.write_bytes(b'synthetic')
            build.assembly(value, base, root / 'image', version='0.1.0', sequence=1)
            tree = root / 'image/mkosi.extra'

            self.assertTrue(
                (tree / 'etc/systemd/system/freeradius.service.d/60-lanrith.conf').exists()
            )
            helper = 'lanrith-radius-runtime.service'

            self.assertFalse((tree / 'usr/lib/systemd/system' / helper).exists())
            self.assertFalse((tree / 'etc/systemd/system' / helper).is_symlink())

            unit = (tree / 'etc/systemd/system/freeradius.service.d/60-lanrith.conf').read_text()
            requires = [
                line.split('=', 1)[1].split()
                for line in unit.splitlines()
                if line.startswith('Requires=')
            ]

            self.assertFalse(any(helper in names for names in requires))
            self.assertFalse((tree / 'etc/router-policy-agent').exists())
            self.assertFalse((tree / 'usr/lib/lanrith/credentials/core/directory_bind').exists())
            self.assertNotIn(
                'control-socket',
                json.loads((tree / 'etc/kea/kea-dhcp4.conf').read_bytes())['Dhcp4'],
            )
            self.assertNotIn(
                'lanrith-policy-reader.service',
                json.loads((tree / 'usr/share/lanrith/health.json').read_bytes())['units'],
            )

    def test_proxy_and_directory_policy_can_be_selected_independently(self) -> None:
        """Select the upstream RADIUS proxy independently of directory authorization."""
        value = declaration()
        value['identity']['radius']['admission'] = {'network': 'devices'}
        value['networks']['devices'].pop('dhcp4')
        value = config.normalize(value)

        self.assertIsNone(policy_agent.runtime_contract(value)['binding_collector'])

        files = config.render(value)

        self.assertNotIn('control-socket', json.loads(files['etc/kea/kea-dhcp4.conf'])['Dhcp4'])
        self.assertIn('etc/systemd/system/freeradius.service.d/60-lanrith.conf', files)

    def test_selected_directory_admission_still_requires_complete_policy(self) -> None:
        """Require directory, group and network declarations when directory admission is enabled."""
        for change in ('group', 'directory', 'policy', 'different-directory', 'proxy'):
            value = declaration()
            if change in ('group', 'directory'):
                value['identity']['radius']['admission'].pop(
                    'group_dn' if change == 'group' else 'directory'
                )
            elif change == 'policy':
                value['identity']['policy']['enabled'] = False
                value['access']['rules'] = []
            elif change == 'different-directory':
                value['identity']['directories']['other'] = copy.deepcopy(
                    value['identity']['directories']['directory']
                )
                value['identity']['radius']['admission']['directory'] = 'other'
            else:
                value['identity']['radius'].pop('proxy')
            with self.subTest(change=change), self.assertRaises(ReleaseError):
                config.normalize(value)

    def test_directory_binding_must_match_the_trusted_effective_policy_export(self) -> None:
        """Compare the declared VLAN and directory binding with the pinned provider export."""
        for field in (
            'group_dn',
            'endpoint',
            'provider',
            'revision',
            'missing',
            'vlan',
            'directory',
        ):
            with self.subTest(field=field):
                value = declaration()
                radius = value['identity']['radius']
                admission = radius['admission']
                if field == 'group_dn':
                    admission['group_dn'] = OTHER_GROUP
                elif field == 'endpoint':
                    radius['proxy']['address'] = '192.168.10.31'
                elif field == 'missing':
                    del admission['provider_policy']
                elif field == 'vlan':
                    value['networks']['devices']['vlan'] = 23
                elif field == 'directory':
                    value['identity']['directories']['directory']['url'] = 'ldaps://192.168.10.30'
                else:
                    admission['provider_policy'][field] = 'a' * 64
                with self.assertRaisesRegex(ReleaseError, 'provider policy'):
                    config.render(value)
        value = declaration()
        value['identity']['radius']['admission'].update(
            group_dn=OTHER_GROUP, provider_policy=provider_export(OTHER_GROUP)
        )
        site = 'etc/freeradius/3.0/sites-enabled/default'

        self.assertNotEqual(config.render(value)[site], config.render(declaration())[site])

    def test_fallback_timing_must_leave_time_for_local_decision(self) -> None:
        """Leave enough of the NAS retry window for the router to make a fallback decision."""
        for response, retry in ((1, 3), (0, 5), (27, 60), (True, 5), (1, None)):
            with self.subTest(response=response, retry=retry):
                value = declaration()
                value['identity']['radius']['fallback'].update(
                    provider_response_seconds=response, nas_retry_seconds=retry
                )

                with self.assertRaisesRegex(ReleaseError, 'NAS retry interval'):
                    config.normalize(value)
        value = declaration()
        value['identity']['radius'].pop('fallback')

        self.assertNotIn('response_window', radius.manifest(config.normalize(value))['proxy'])

    def test_render_uses_only_compiled_policy_and_systemd_credentials(self) -> None:
        """Render credential references and the compiled policy into the service configuration."""
        value = config.normalize(declaration())
        files = config.render(value)
        policy = json.loads(files['usr/share/lanrith/radius.json'])

        self.assertEqual(policy['authentication_port'], 1812)
        self.assertEqual(policy['accounting_port'], 1813)
        self.assertEqual(policy['admission_vlan'], 22)
        self.assertEqual(policy['fallback_clients'], ['wired-switch'])
        unit = files['etc/systemd/system/freeradius.service.d/60-lanrith.conf']
        unit = files['etc/systemd/system/freeradius.service.d/60-lanrith.conf']
        self.assertNotIn('usr/lib/systemd/system/lanrith-radius-runtime.service', files)
        self.assertIn('Requires=lanrith-services.service\n', unit)
        self.assertIn('ExecStartPre=\nExecStartPre=/usr/sbin/freeradius', unit)
        self.assertIn('NetworkNamespacePath=/run/netns/lanrith-services', unit)
        self.assertNotIn('/run/lanrith-radius', unit)
        self.assertNotIn('shared_secret', ''.join(files.values()))
        self.assertEqual(
            files['etc/freeradius/3.0/mods-enabled/eap'],
            '# EAP is intentionally disabled by the Lanrith MAB policy.\n',
        )
        self.assertEqual(
            files['etc/freeradius/3.0/sites-enabled/inner-tunnel'],
            '# The EAP inner tunnel is intentionally disabled by the Lanrith MAB policy.\n',
        )
        self.assertIn(
            'radius-policy-accounting-v1',
            files['etc/freeradius/3.0/mods-enabled/lanrith_accounting'],
        )
        self.assertIn('dport 1813 accept', files['etc/lanrith/services.nft'])
        self.assertEqual(
            json.loads(files['etc/kea/kea-dhcp4.conf'])['Dhcp4']['control-socket'],
            {'socket-type': 'unix', 'socket-name': '/run/kea/kea4-ctrl-socket'},
        )
        self.assertEqual(
            json.loads(files['etc/kea/kea-dhcp4.conf'])['Dhcp4']['hooks-libraries'],
            [{'library': '/usr/lib/x86_64-linux-gnu/kea/hooks/libdhcp_lease_cmds.so'}],
        )
        self.assertIn(
            'RuntimeDirectoryMode=0700\n',
            files['etc/systemd/system/kea-dhcp4-server.service.d/60-lanrith-control.conf'],
        )

    def test_disabled_radius_removes_its_kea_control_dependency(self) -> None:
        """Drop the Kea control dependency when RADIUS is disabled."""
        value = declaration()
        value['identity']['radius'] = {'enabled': False}

        files = config.render(config.normalize(value))
        native = json.loads(files['etc/kea/kea-dhcp4.conf'])['Dhcp4']

        self.assertNotIn('control-socket', native)
        self.assertNotIn('hooks-libraries', native)
        self.assertNotIn(
            'etc/systemd/system/kea-dhcp4-server.service.d/60-lanrith-control.conf', files
        )

    def test_policy_binding_projection_is_exact_and_not_source_intent(self) -> None:
        """Project only the fields the binding worker needs into its runtime configuration."""
        value = config.normalize(declaration())
        runtime = policy_agent.runtime_contract(value)
        collector = runtime['binding_collector']

        self.assertEqual(
            collector,
            {
                'radius_user': 'freerad',
                'nas_prefixes': ['192.168.10.40/32', '192.168.10.48/28'],
                'kea_user': '_kea',
                'kea_socket': '/run/lanrith-kea-leases/leases.sock',
                'subnet_id': 2,
                'ipv4_prefix': '192.168.22.0/24',
                'vlan': 22,
                'maximum_devices': 256,
                'interface': 'lan.22',
                'parent': 'lan',
            },
        )

        encoded = json.dumps(runtime)
        for forbidden in ('group_dn', 'access', 'groups', 'dhcp4', 'radius_wired'):
            self.assertNotIn(forbidden, encoded)
        model = policy_agent.baseline(value)['network_model']
        service = next(item for item in model['core_services'] if item['kind'] == 'radius')

        self.assertEqual(
            service['clients'],
            [{'interface': 'lan.1', 'addresses': ['192.168.10.40/32', '192.168.10.48/28']}],
        )
        self.assertEqual(
            next(item for item in model['core_egress'] if item['kind'] == 'radius_proxy'),
            {
                'kind': 'radius_proxy',
                'interface': 'lr-services',
                'address': '10.255.254.30',
                'destinations': ['192.168.10.30/32'],
                'masquerade': False,
                'destination_interface': 'lan.1',
            },
        )

    def test_unsafe_radius_attachments_and_fallbacks_are_rejected(self) -> None:
        """Reject unsafe NAS attachments and fallback clients before rendering the service."""
        cases = []
        outside_nas = declaration()
        outside_nas['identity']['radius']['clients']['wired-switch']['address'] = '198.51.100.40'
        cases.append(outside_nas)
        outside_proxy = declaration()
        outside_proxy['identity']['radius']['proxy']['address'] = '198.51.100.30'
        cases.append(outside_proxy)
        untagged = declaration()
        untagged['networks']['devices'].pop('vlan')
        cases.append(untagged)
        no_dhcp = declaration()
        no_dhcp['networks']['devices'].pop('dhcp4', None)
        cases.append(no_dhcp)
        wireless_fallback = declaration()
        wireless_fallback['identity']['radius']['fallback']['clients'] = ['wireless']
        cases.append(wireless_fallback)
        unmanaged = declaration()
        unmanaged['identity']['policy']['networks'] = []
        cases.append(unmanaged)
        for value in cases:
            with self.subTest(value=copy.deepcopy(value)), self.assertRaises(ReleaseError):
                config.normalize(value)


if __name__ == '__main__':
    unittest.main()
