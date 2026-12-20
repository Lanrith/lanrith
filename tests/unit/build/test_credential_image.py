"""Image credentials are complete at build time and belong to the booted slot."""

import copy
import hashlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.build import assembly as build
from lanrith.build import credential_image
from lanrith.compiler import render as config
from lanrith.compiler import runtime_plan
from lanrith.compiler.credentials import credential_config
from lanrith.compiler.network import service_plane
from lanrith.compiler.routing.routing import resolve_passwords
from lanrith.contracts.release.release import ReleaseError
from tests.native.host_access.ssh_listeners_systemd import run as ssh_command
from tests.support.credentials.catalog import declaration
from tests.support.credentials.credential_image import fixture
from tests.support.dns.authoritative import declaration as dns_declaration
from tests.support.network.intent import minimal
from tests.support.routing.declarations import declaration as routing_declaration


class ImageCredentialsTests(unittest.TestCase):
    """Bind image credentials before creating the private build workspace."""

    def test_environment_sources_match_private_files_and_rotate_individually(self) -> None:
        """Bind each active service independently without expanding YAML or shell metacharacters."""
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        value = fixture(root)
        expected = credential_image.resolve(value, {})
        environment = {}
        for reference, raw in expected.items():
            name = 'LANRITH_SERVICE_' + reference.upper()
            value['credentials'][reference] = '${' + name + '}'
            environment[name] = raw.decode()
        config.normalize(value)

        with patch.dict(os.environ, environment):
            self.assertEqual(credential_image.resolve(value, {}, environment_only=True), expected)
            reference = next(
                key for key, data in expected.items() if data.startswith(b'synthetic-directory-')
            )
            rotated = b'rotated-dollar-${HOME}-literal'
            os.environ['LANRITH_SERVICE_' + reference.upper()] = rotated.decode()
            self.assertEqual(credential_image.resolve(value, {}), {**expected, reference: rotated})
            os.environ.pop('LANRITH_SERVICE_' + reference.upper())
            with self.assertRaisesRegex(ReleaseError, reference):
                credential_image.resolve(value, {})
        for expression in ('${LANRITH_BOOT_KEY}', '${LANRITH_SERVICE_CREDENTIALS}', 'prefix${X}'):
            value['credentials'][reference] = expression
            with self.assertRaisesRegex(ReleaseError, reference):
                config.normalize(value)

    def test_supplied_ssh_identity_is_admitted_and_owned_by_the_slot(self) -> None:
        """Install a specific key and reject encrypted keys or a mismatched pin."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / 'host'
            ssh_command('/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key)
            fingerprint = ssh_command(
                '/usr/bin/ssh-keygen', '-lf', key.with_suffix('.pub')
            ).stdout.split()[1]
            owner = minimal()
            owner['administration'].update(
                host_key_credential='router_ssh',
                host_key_pin={'generation': 'retain', 'fingerprint': fingerprint},
            )
            owner['credentials'] = {'router_ssh': {'file': str(key)}}
            base = root / 'base'
            base.touch()
            build.assembly(owner, base, root / 'build', version='0.1.0', sequence=1)
            tree = root / 'build/mkosi.extra'
            installed = tree / 'etc/ssh/ssh_host_ed25519_key'
            self.assertEqual(installed.read_bytes(), key.read_bytes())
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o600)
            self.assertFalse((tree / 'usr/lib/lanrith/ensure-ssh-host-key').exists())
            self.assertFalse(
                (
                    tree / 'usr/lib/lanrith/lanrith/runtime/host_access/ensure_ssh_host_key.py'
                ).exists()
            )

            owner['administration']['host_key_pin']['fingerprint'] = 'SHA256:' + 'A' * 43
            with self.assertRaisesRegex(ReleaseError, 'router_ssh'):
                credential_image.resolve(config.normalize(owner), {})
            ssh_command('/usr/bin/ssh-keygen', '-p', '-q', '-P', '', '-N', 'fixture', '-f', key)
            with self.assertRaisesRegex(ReleaseError, 'router_ssh'):
                credential_image.resolve(config.normalize(owner), {})

    def test_headscale_password_must_match_one_marker_in_the_final_file(self) -> None:
        """Accept the declared password once and fail closed on ambiguous templates."""
        marker = '@HEADSCALE_BGP_PASSWORD@'
        password = credential_image.validate_headscale_password({}, b'a' * 64 + b'\n')
        self.assertEqual(resolve_passwords(marker, {}, {}, password), 'a' * 64)
        for invalid in ('', marker * 2, marker + '@LANRITH_BGP_00@'):
            with self.subTest(invalid=invalid), self.assertRaises(ReleaseError):
                resolve_passwords(invalid, {}, {}, password)
        with self.assertRaises(ReleaseError):
            resolve_passwords(marker, {}, {}, None)
        with self.assertRaises(ReleaseError):
            credential_image.validate_headscale_password({}, b'bad')

    def test_missing_credentials_fail_before_any_build_workspace_is_created(self) -> None:
        """Missing credentials fail before any build workspace is created."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic')

            with self.assertRaisesRegex(ReleaseError, 'active service'):
                build.assembly(declaration(), base, root / 'work', version='0.1.0', sequence=1)
            self.assertFalse((root / 'work').exists())

    def test_all_native_credentials_are_in_root_without_upload_or_source_yaml(self) -> None:
        """All native credentials are in root without upload or source YAML."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = fixture(root)

            selected = credential_image.resolve(value, {})

            self.assertEqual(len(selected), 9)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic')
            build.assembly(value, base, root / 'work', version='0.1.0', sequence=1)
            tree = root / 'work/mkosi.extra'
            installed = json.loads((tree / 'usr/share/lanrith/installed.json').read_bytes())

            self.assertEqual(installed['credential_delivery'], 'image')
            units = tree / 'usr/lib/systemd/system'
            wants = units / 'multi-user.target.wants'
            required = units / 'boot-complete.target.requires'
            self.assertTrue((wants / 'lanrith-policy-start.timer').is_symlink())
            for worker in ('guards', 'bootstrap', 'bindings', 'helper', 'reader'):
                name = f'lanrith-policy-{worker}.service'
                self.assertTrue((units / name).is_file())
                self.assertFalse((wants / name).is_symlink())
                self.assertFalse((required / name).is_symlink())
                self.assertNotIn(name, (units / 'lanrith-health.service').read_text())
                self.assertIn(name, (root / 'work/mkosi.postinst').read_text())

            for item in credential_config.catalog(value)['credentials']:
                path = tree / item['path'].lstrip('/')

                self.assertEqual(path.read_bytes(), selected[item['reference']])
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            self.assertFalse(any(p.suffix in ('.yaml', '.yml') for p in tree.rglob('*')))
            self.assertFalse((tree / 'usr/lib/systemd/system/lanrith-credentials.socket').exists())
            self.assertFalse(
                (
                    tree / 'etc/systemd/system/sockets.target.wants/lanrith-credentials.socket'
                ).is_symlink()
            )

            self.assertFalse(list(tree.rglob('lanrith-credential-*.service')))
            frr = tree / 'etc/frr/frr.conf'
            self.assertIn(selected['vpn_bgp'].strip(), frr.read_bytes())
            self.assertNotIn(b'@LANRITH_BGP_', frr.read_bytes())
            self.assertIn(
                selected['radius_wired'].strip(),
                (tree / 'etc/freeradius/3.0/proxy.conf').read_bytes(),
            )
            self.assertIn(
                selected['first_tsig'].strip(), (tree / 'etc/bind/lanrith-keys.conf').read_bytes()
            )
            self.assertEqual(
                selected['ingest'].removesuffix(b'\n'),
                (tree / 'usr/lib/lanrith/credentials/native/alloy-password').read_bytes(),
            )
            for path in tree.rglob('*'):
                if path.is_file() and not path.is_symlink():
                    self.assertNotIn(
                        str(root).encode(), path.read_bytes(), str(path.relative_to(tree))
                    )
            snmp = (tree / 'usr/lib/systemd/system/snmpd.service').read_text()

            self.assertNotIn('ReadWritePaths=/var/lib/snmp /usr/', snmp)
            self.assertIn('-c /usr/lib/lanrith/credentials/core/monitor_user/snmpd.conf', snmp)

    def test_image_consumers_run_without_provisioning_and_keep_the_v1_binding(self) -> None:
        """Keep the signed catalog stable when removing provisioning services."""
        with tempfile.TemporaryDirectory() as temporary:
            value = fixture(Path(temporary))
            self.assertEqual(
                hashlib.sha256(credential_config.encoded(value)).hexdigest(),
                '551907efdc6416c0aa2de95ffd39ee01ed69fe8bf66ed81d93e7ab6780622bf6',
            )
            files = config.render(value)
            units = ''.join(body for name, body in files.items() if 'systemd/system/' in name)
            for retired in (
                'lanrith-credentials',
                'lanrith-credential-',
                'lanrith-radius-runtime',
                'lanrith-routing-credentials',
                'lanrith-policy-reader-setup',
                'snmp-runtime prepare',
            ):
                self.assertNotIn(retired, units)
            self.assertIn(
                'LoadCredential=password:/usr/lib/lanrith/credentials/native/alloy-password', units
            )
            self.assertIn('-config-directory /etc/router-policy-agent/reader', units)

    def test_missing_and_malformed_inputs_are_rejected(self) -> None:
        """Missing and malformed inputs are rejected."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = fixture(root)
            for change in ('missing', 'malformed', 'inline'):
                candidate = copy.deepcopy(value)
                if change == 'missing':
                    candidate['credentials'].pop('ingest')
                elif change == 'malformed':
                    (root / 'vpn_bgp').write_bytes(b'bad\nrouter bgp 42')
                else:
                    candidate['credentials']['ingest'] = {'value': 'must-not-appear-in-error'}
                with self.subTest(change=change), self.assertRaises(ValueError) as raised:
                    credential_image.resolve(config.normalize(candidate), {})
                self.assertNotIn('must-not-appear', str(raised.exception))
                (root / 'vpn_bgp').write_bytes(b'synthetic-bgp-secret\n')

    def test_disabling_consumers_ignores_retained_secret_sources(self) -> None:
        """Ignore retained credential sources after their consumers are disabled."""
        cases = (
            (('services', 'dns', 'authoritative'), {'first_tsig', 'second_tsig'}),
            (('routing', 'bgp'), {'vpn_bgp'}),
            (('identity', 'radius'), {'radius_wired', 'radius_wireless', 'radius_upstream'}),
            (('observability', 'logs'), {'ingest'}),
            (('observability', 'snmp'), {'monitor_user'}),
        )
        for route, removed in cases:
            with self.subTest(feature=route), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                value = fixture(root)
                selected = value
                for key in route:
                    selected = selected[key]
                selected['enabled'] = False
                # These references remain configured, but no source file exists.
                for reference in removed:
                    (root / reference).unlink()
                value = config.normalize(value)
                resolved = credential_image.resolve(value, {})

                self.assertEqual(set(resolved), set(value['credentials']) - removed)
                self.assertEqual(credential_image.validate(value, {}, resolved), resolved)
                bundle = root / 'bundle'
                bundle.write_bytes(credential_image.encode(resolved))
                bundle.chmod(0o600)

                self.assertEqual(credential_image.load(bundle, value, {}), resolved)
                with self.assertRaisesRegex(ReleaseError, 'credential set'):
                    credential_image.validate(
                        value, {}, {**resolved, next(iter(removed)): b'unused-secret'}
                    )
                base = root / 'base.tar'
                base.write_bytes(b'synthetic')
                build.assembly(value, base, root / 'work', version='0.1.0', sequence=1)
                tree = root / 'work/mkosi.extra'
                catalog = json.loads((tree / 'usr/share/lanrith/credentials.json').read_bytes())

                self.assertEqual({i['reference'] for i in catalog['credentials']}, set(resolved))
                for reference in removed:
                    self.assertFalse(
                        (tree / 'usr/lib/lanrith/credentials/core' / reference).exists()
                    )
                if route == ('identity', 'radius'):
                    self.assertFalse(
                        (tree / 'etc/freeradius/3.0/sites-enabled/lanrith_mab_fallback').exists()
                    )

    def test_basic_router_ignores_all_unused_sources_and_emits_no_gate(self) -> None:
        """Basic router ignores all unused sources and emits no gate."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = minimal()
            value['credentials'] = {'unused': {'file': str(root / 'not-present')}}
            base = root / 'base.tar'
            base.write_bytes(b'synthetic')
            with patch.object(credential_image, 'private_read') as read:
                build.assembly(value, base, root / 'work', version='0.1.0', sequence=1)
                read.assert_not_called()
            tree = root / 'work/mkosi.extra'

            self.assertFalse((tree / 'usr/share/lanrith/credentials.json').exists())
            self.assertFalse((tree / 'usr/lib/lanrith/credentials').exists())
            self.assertFalse(
                (tree / 'usr/lib/systemd/system/lanrith-credential-ready.service').exists()
            )

    def test_global_dns_disable_removes_authoritative_credentials_and_boot_dependencies(
        self,
    ) -> None:
        """Global DNS disable removes authoritative credentials and boot dependencies."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = fixture(root, dns_declaration())
            value['services']['dns']['enabled'] = False
            for reference in value['credentials']:
                (root / reference).unlink()
            value = config.normalize(value)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic')
            with patch.object(credential_image, 'private_read') as read:
                build.assembly(value, base, root / 'work', version='0.1.0', sequence=1)
                read.assert_not_called()
            tree = root / 'work/mkosi.extra'

            self.assertFalse((tree / 'usr/share/lanrith/credentials.json').exists())
            self.assertFalse((tree / 'etc/bind/named.conf').exists())
            self.assertFalse(
                (tree / 'usr/lib/systemd/system/lanrith-credential-ready.service').exists()
            )
            self.assertNotIn('authoritative', service_plane.topology(value)['endpoints'])
            self.assertNotIn('named.service', runtime_plan.required_units(value))
            self.assertNotIn('unbound.service', runtime_plan.required_units(value))
            value['translation'] = {'nat64': {'enabled': True}}

            self.assertNotIn(
                'lanrith-dns64-private.service',
                runtime_plan.required_units(config.normalize(value)),
            )

    def test_source_custody_and_staged_bundle(self) -> None:
        """Preserve source custody and stage the selected credential bundle."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = fixture(root)

            selected = credential_image.resolve(value, {})
            bundle = root / 'bundle'
            bundle.write_bytes(credential_image.encode(selected))
            bundle.chmod(0o600)

            self.assertEqual(credential_image.load(bundle, value, {}), selected)
            path = root / 'ingest'
            path.chmod(0o644)

            with self.assertRaises(ValueError):
                credential_image.resolve(value, {})
            path.chmod(0o600)
            link = root / 'linked'
            link.symlink_to(path)
            value['credentials']['ingest']['file'] = str(link)

            with self.assertRaises(ValueError):
                credential_image.resolve(value, {})
            value['credentials']['ingest']['file'] = str(path)
            os.link(path, root / 'hardlink')

            with self.assertRaises(ValueError):
                credential_image.resolve(value, {})

    def test_slot_rotation_changes_identity_and_rollback_reads_old_image_without_mutation(
        self,
    ) -> None:
        """Slot rotation changes identity and rollback reads old image without mutation."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = fixture(root)

            first = credential_image.resolve(value, {})
            (root / 'ingest').write_bytes(b'synthetic-rotated-password\n')
            second = credential_image.resolve(value, {})

            self.assertNotEqual(credential_image.digest(first), credential_image.digest(second))
            self.assertNotEqual(
                config.effective_digest(
                    value,
                    {},
                    binding=config.BuildIdentityInputs(
                        credential_digest=credential_image.digest(first)
                    ),
                ),
                config.effective_digest(
                    value,
                    {},
                    binding=config.BuildIdentityInputs(
                        credential_digest=credential_image.digest(second)
                    ),
                ),
            )

            for number, supplied in enumerate((first, second)):
                tree = root / f'slot-{number}'
                config.write(value, tree)
                credential_image.install(tree, value, supplied, {})

            def slot_password(number: int) -> bytes:
                return (
                    root / f'slot-{number}/usr/lib/lanrith/credentials/native/alloy-password'
                ).read_bytes()

            self.assertEqual(slot_password(0), first['ingest'].removesuffix(b'\n'))
            self.assertEqual(slot_password(1), second['ingest'].removesuffix(b'\n'))
            self.assertEqual(slot_password(0), first['ingest'].removesuffix(b'\n'))

    def test_basic_disabled_and_unused_integrations_build_without_secret_files_or_gate(
        self,
    ) -> None:
        """Omit secret files and the credential gate for inactive integrations."""
        disabled = declaration()
        disabled['services']['dns']['authoritative']['enabled'] = False
        disabled['routing']['bgp']['enabled'] = False
        disabled['identity']['policy']['enabled'] = False
        disabled['identity']['radius']['enabled'] = False
        disabled['identity']['radius']['fallback']['enabled'] = False
        disabled['access']['rules'] = []
        for feature in ('logs', 'snmp'):
            disabled['observability'][feature]['enabled'] = False
        # The directory remains declared and enabled, but has no consumer.
        unused_directory = minimal()
        unused_directory['identity'] = {'directories': disabled['identity']['directories']}
        unused_directory['credentials'] = {
            'directory_bind': {'file': '/run/unused-directory-secret'}
        }

        static_dns = dns_declaration()
        static_dns['services']['dns']['authoritative'].pop('writers')
        pinned_bgp = routing_declaration()
        pinned_bgp['routing']['bgp']['peer_groups'].pop('vpn')
        explicit_disabled = minimal()
        explicit_disabled.update(
            {
                'services': {'dns': {'authoritative': {'enabled': False}}},
                'routing': {'bgp': {'enabled': False}},
                'identity': {'policy': {'enabled': False}, 'radius': {'enabled': False}},
                'observability': {'logs': {'enabled': False}, 'snmp': {'enabled': False}},
            }
        )
        for name, value in (
            ('basic', minimal()),
            ('disabled', disabled),
            ('explicit-disabled', explicit_disabled),
            ('unused-directory', unused_directory),
            ('static-dns', static_dns),
            ('pinned-bgp', pinned_bgp),
        ):
            with (
                self.subTest(configuration=name),
                tempfile.TemporaryDirectory() as temporary,
                patch.object(credential_image, 'private_read') as read,
            ):
                root = Path(temporary)
                base = root / 'base.tar'
                base.write_bytes(b'synthetic')
                normalized = config.normalize(value)

                self.assertEqual(credential_image.resolve(normalized, {}), {})
                build.assembly(value, base, root / 'work', version='0.1.0', sequence=1)
                read.assert_not_called()
                tree = root / 'work/mkosi.extra'
                installed = json.loads((tree / 'usr/share/lanrith/installed.json').read_bytes())

                self.assertIsNone(installed['credential_catalog_sha256'])
                self.assertFalse((tree / 'usr/lib/lanrith/credentials').exists())
                self.assertFalse(
                    any(
                        'lanrith-credential' in p.name
                        for p in (tree / 'etc/systemd/system').rglob('*')
                    )
                )
                self.assertFalse(
                    (tree / 'usr/lib/systemd/system/lanrith-credential-ready.service').exists()
                )
                self.assertTrue((tree / 'etc/unbound/unbound.conf.d/lanrith.conf').is_file())
                self.assertEqual(
                    (tree / 'etc/chrony/chrony.conf').is_file(), name != 'explicit-disabled'
                )
                self.assertTrue((tree / 'etc/kea/kea-dhcp4.conf').is_file())
                if name == 'static-dns':
                    self.assertTrue((tree / 'etc/bind/named.conf').is_file())
                if name == 'pinned-bgp':
                    self.assertTrue((tree / 'etc/frr/frr.conf').is_file())

    def test_each_used_credential_is_required_before_reading_inputs(self) -> None:
        """Each used credential is required before reading inputs."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = fixture(root)
            for reference in value['credentials']:
                candidate = copy.deepcopy(value)
                candidate['credentials'].pop(reference)
                with (
                    self.subTest(reference=reference),
                    patch.object(credential_image, 'private_read') as read,
                ):
                    with self.assertRaisesRegex(ReleaseError, 'active service'):
                        credential_image.resolve(candidate, {})
                    read.assert_not_called()

    def test_removing_a_dns_writer_removes_only_its_credential(self) -> None:
        """Removing a DNS writer removes only its credential."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value = fixture(root)
            value['services']['dns']['authoritative']['writers'].pop('second')
            (root / 'second_tsig').unlink()
            selected = credential_image.resolve(config.normalize(value), {})

            self.assertEqual(set(selected), set(value['credentials']) - {'second_tsig'})
            self.assertIn('first_tsig', selected)
            self.assertEqual(len(selected), 8)


if __name__ == '__main__':
    unittest.main()
