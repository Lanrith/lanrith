"""RADIUS is compiled as bounded connectivity, never embedded credentials."""

import copy
import errno
import io
import ipaddress
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.compiler.policy import policy_agent
from lanrith.compiler.radius import radius
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.radius import radius_runtime
from tests.support.credentials.credential_image import fixture
from tests.support.radius.declarations import (
    OTHER_GROUP,
    declaration,
    provider_export,
)


class RadiusContractTests(unittest.TestCase):
    """Exercise RADIUS policy admission, credentials and fallback decisions."""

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

            self.assertTrue((tree / 'usr/lib/systemd/system' / helper).is_file())
            self.assertFalse((tree / 'etc/systemd/system' / helper).is_symlink())

            unit = (tree / 'etc/systemd/system/freeradius.service.d/60-lanrith.conf').read_text()
            requires = [
                line.split('=', 1)[1].split()
                for line in unit.splitlines()
                if line.startswith('Requires=')
            ]

            self.assertTrue(any(helper in names for names in requires))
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
        stage = files['usr/lib/systemd/system/lanrith-radius-runtime.service']
        for reference in ('radius_wired', 'radius_wireless', 'radius_upstream'):
            self.assertIn(
                'LoadCredential=' + reference + ':/var/lib/lanrith/credentials/' + reference, stage
            )
        self.assertNotIn('LoadCredential=', unit)
        self.assertNotIn('radius-runtime stage', unit)
        self.assertIn('Requires=lanrith-services.service lanrith-radius-runtime.service', unit)
        self.assertIn('ExecStartPre=\nExecStartPre=/usr/sbin/freeradius', unit)
        self.assertIn('User=root\nGroup=freerad', stage)
        self.assertIn('RuntimeDirectoryPreserve=yes', stage)
        self.assertNotIn('RemainAfterExit', stage)
        self.assertIn('CapabilityBoundingSet=\n', stage)
        self.assertNotIn('BindReadOnlyPaths', stage)
        self.assertIn('NetworkNamespacePath=/run/netns/lanrith-services', unit)
        self.assertEqual(
            [line for line in unit.splitlines() if line.startswith('BindReadOnlyPaths=')],
            ['BindReadOnlyPaths=/run/lanrith-radius/radius.conf:/etc/freeradius/3.0/proxy.conf'],
        )
        self.assertIn('RuntimeDirectoryMode=0700', stage)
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
            'kea_runtime.py $MAINPID\n',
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


class RadiusStagingTests(unittest.TestCase):
    """Exercise interrupted publication of staged RADIUS state."""

    def test_process_exit_on_both_sides_of_publication(self) -> None:
        """Exercise process exits before and after the credential publication point."""
        policy = radius.manifest(config.normalize(declaration()))
        references = ('radius_wired', 'radius_wireless', 'radius_upstream')
        first = {name: chr(65 + i) * 32 for i, name in enumerate(references)}
        second = {name: chr(68 + i) * 32 for i, name in enumerate(references)}
        expected = (
            radius_runtime.clients_configuration(policy, second)
            + radius_runtime.proxy_configuration(policy, second)
        ).encode()

        def check_interruption(cut: str, *, cold: bool) -> None:
            with (
                self.subTest(cold=cold, cut=cut),
                tempfile.TemporaryDirectory() as tmp,
                mock.patch.object(radius_runtime, 'RUNTIME', Path(tmp)),
                mock.patch.object(os, 'fchown'),
            ):
                target = Path(tmp) / 'radius.conf'
                old = None
                if not cold:
                    radius_runtime.publish(policy, first, os.getgid())
                    old = target.read_bytes()
                child = os.fork()
                if child == 0:
                    replace = os.replace

                    def interrupted(src: str | Path, dst: str | Path) -> None:
                        if cut == 'after_commit':
                            replace(src, dst)
                        os._exit(71)

                    patch = (
                        mock.patch.object(
                            radius_runtime,
                            'proxy_configuration',
                            side_effect=lambda *_: os._exit(71),
                        )
                        if cut == 'between_sections'
                        else mock.patch.object(os, 'replace', interrupted)
                    )
                    try:
                        with patch:
                            radius_runtime.publish(policy, second, os.getgid())
                    finally:
                        os._exit(1)
                self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 71)
                visible = target.read_bytes() if target.exists() else None

                self.assertTrue(visible == (expected if cut == 'after_commit' else old))

        for cold in (False, True):
            for cut in ('between_sections', 'before_commit', 'after_commit'):
                check_interruption(cut, cold=cold)

    def test_first_io_error_recovers_during_the_same_stage(self) -> None:
        """Retry a transient I/O failure within the original credential staging operation."""
        with (
            mock.patch.object(os, 'getuid', return_value=0),
            mock.patch.object(os, 'geteuid', return_value=0),
            mock.patch.object(
                radius_runtime, 'stage_once', side_effect=[OSError(errno.EIO, 'sensitive'), None]
            ) as attempt,
            mock.patch.object(radius_runtime.time, 'sleep') as sleep,
            mock.patch('sys.stderr', new_callable=io.StringIO) as log,
        ):
            self.assertEqual(radius_runtime.main(['stage']), 0)
            self.assertEqual(attempt.call_count, 2)
            sleep.assert_called_once_with(0.25)

            self.assertIn('EIO', log.getvalue())
            self.assertNotIn('sensitive', log.getvalue())

    def test_permanent_errors_do_not_consume_retry_budget(self) -> None:
        """Reserve retries for transient failures and report permanent staging errors."""
        for error in (
            ValueError('malformed'),
            KeyError('group'),
            PermissionError(errno.EACCES, ''),
            FileNotFoundError(errno.ENOENT, ''),
            OSError(errno.EROFS, ''),
        ):
            with (
                self.subTest(error=type(error).__name__),
                mock.patch.object(os, 'getuid', return_value=0),
                mock.patch.object(os, 'geteuid', return_value=0),
                mock.patch.object(radius_runtime, 'stage_once', side_effect=error) as attempt,
                mock.patch.object(radius_runtime.time, 'sleep') as sleep,
            ):
                with self.assertRaises(type(error)):
                    radius_runtime.stage()
                attempt.assert_called_once()
                sleep.assert_not_called()


if __name__ == '__main__':
    unittest.main()
