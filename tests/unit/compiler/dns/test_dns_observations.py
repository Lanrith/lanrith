"""Verify DNS observation configuration, accounts and admission."""

import copy
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.build import assembly as build
from lanrith.build import extensions
from lanrith.build.dns.install import account_declarations
from lanrith.compiler import render as config
from lanrith.compiler.dns import observations as generation
from lanrith.compiler.extensions import extension_observations
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.observations import dns_observations_runtime as runtime
from tests.support.extensions.extension_network import IDENTITIES, manifest
from tests.unit.compiler.extensions.test_extension_network import settings

OBSERVER = {'user': 'example-agent', 'uid': 1801, 'gid': 1801}
SELECTED = [{'service': 'dns', 'user': 'example-agent'}]


class DnsObservationAdmissionTests(unittest.TestCase):
    """Admit a DNS metadata reader while preserving the resolver and firewall policy."""

    def test_admitted_reader_keeps_core_firewall_health_and_resolver_bytes(self) -> None:
        """Admitted reader keeps core firewall health and resolver bytes."""
        value = settings()
        original = config.render(value)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            extension, output = root / 'extension', root / 'output'
            extension.mkdir()
            pin = manifest(extension, observations=SELECTED)
            config.write(value, output)
            installed = extensions.overlay(value, {'example-observer': (extension, pin)}, output)

            self.assertEqual(installed['health_units'], [])
            for name in (
                'etc/nftables.conf',
                'etc/lanrith/services.nft',
                'usr/share/lanrith/health.json',
                generation.RESOLVER,
            ):
                self.assertEqual((output / name).read_text(), original[name])
            self.assertEqual(
                json.loads((output / generation.CONFIG).read_bytes()),
                {'schema': 1, 'record_schema': 1, 'observer': OBSERVER},
            )

            files = generation.render(OBSERVER)
            service = files['etc/systemd/system/' + generation.SERVICE]

            self.assertIn('User=lanrith-dns-observer\n', service)
            self.assertFalse(any('sysusers' in name for name in files))
            self.assertIn('Group=1801\n', service)
            self.assertIn('CapabilityBoundingSet=\nAmbientCapabilities=\n', service)
            self.assertIn('PrivateNetwork=yes\n', service)
            self.assertIn('RestrictAddressFamilies=AF_UNIX\n', service)
            self.assertIn('MemoryMax=64M\nMemorySwapMax=0\n', service)
            self.assertIn('Restart=always\nRestartSec=5s\nSuccessExitStatus=1\n', service)
            self.assertIn('StartLimitIntervalSec=0\n', service)
            self.assertNotIn('example-agent', service)
            socket_unit = files['etc/systemd/system/' + generation.SOCKET]

            self.assertIn('SocketUser=unbound\nSocketGroup=unbound\nSocketMode=0600\n', socket_unit)
            resolver_unit = files[
                'etc/systemd/system/unbound.service.d/62-lanrith-observations.conf'
            ]

            self.assertNotIn('Requires=', resolver_unit)
            self.assertNotIn('BindsTo=', resolver_unit)
            self.assertEqual(
                (output / 'usr/lib/lanrith/dns-observations-runtime').stat().st_mode & 0o777, 0o755
            )

    def test_default_disabled_duplicate_and_identity_drift(self) -> None:
        """Check default and disabled settings, duplicate declarations and identity drift."""
        value = settings()

        self.assertFalse(any('dnstap' in text for text in config.render(value).values()))

        declarations = extension_observations.declarations(SELECTED, IDENTITIES)

        self.assertEqual(
            extension_observations.resolve(value, [declarations], service='dns'), OBSERVER
        )
        with self.assertRaises(ReleaseError):
            extension_observations.resolve(value, [declarations, declarations], service='dns')
        value['services']['dns']['enabled'] = False

        with self.assertRaises(ReleaseError):
            extension_observations.resolve(value, [declarations], service='dns')
        for reader in ({**OBSERVER, 'gid': True}, {**OBSERVER, 'user': 'invalid account'}):
            with self.subTest(reader=reader), self.assertRaises(ReleaseError):
                generation.render(reader)
        for kind in ('users', 'groups'):
            identities = copy.deepcopy(IDENTITIES)
            identities[kind][0]['name'] = 'lanrith-dns-observer'

            with self.assertRaises(ReleaseError):
                extensions.identity_declarations(identities)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'runtime.json'
            path.write_text(json.dumps({'schema': 1, 'record_schema': 1, 'observer': OBSERVER}))
            with patch.object(
                runtime.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=1801, pw_gid=1801)
            ):
                self.assertEqual(runtime.load(path, owner=os.getuid()), OBSERVER)

            with (
                patch.object(
                    runtime.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=1802, pw_gid=1801)
                ),
                self.assertRaises(ValueError),
            ):
                runtime.load(path, owner=os.getuid())

    def test_all_three_observation_components_are_independent(self) -> None:
        """All three observation components are independent."""
        choices = [{'service': name, 'user': 'example-agent'} for name in ('policy', 'logs', 'dns')]

        self.assertEqual(len(extension_observations.declarations(choices, IDENTITIES)), 3)
        with self.assertRaises(ReleaseError):
            extension_observations.declarations(choices + SELECTED, IDENTITIES)

    def test_owner_assembly_contains_locked_account_and_native_runtime_only(self) -> None:
        """Install the locked service account and native runtime in the owner image."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            extension = root / 'extension'
            extension.mkdir()
            pin = manifest(extension, observations=SELECTED)
            base = root / 'base.tar'
            with tarfile.open(base, 'w') as archive:
                for name, data in {
                    'etc/passwd': b'root:*:0:0:root:/root:/bin/sh\n',
                    'etc/group': b'root:x:0:\n',
                }.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
            build.assembly(
                settings(),
                base,
                root / 'assembly',
                version='0.1.0',
                sequence=9,
                integrations={'example-observer': (extension, pin)},
            )
            overlay = root / 'assembly/mkosi.extra'

            self.assertIn('lanrith-dns-observer:*:100:100:', (overlay / 'etc/passwd').read_text())
            self.assertTrue((overlay / 'usr/lib/lanrith/dns-observations-runtime').is_file())
            self.assertTrue(
                (
                    overlay
                    / 'usr/lib/lanrith/lanrith/runtime/observations/dns_observations_runtime.py'
                ).is_file()
            )
            self.assertNotIn(
                'dns-observations', (overlay / 'usr/share/lanrith/health.json').read_text()
            )
            self.assertFalse(
                any(
                    path.name in ('minimal.yaml', 'configuration.yaml')
                    for path in overlay.rglob('*')
                )
            )

    def test_collector_account_is_built_locked_without_boot_time_account_creation(self) -> None:
        """Collector account is built locked without boot time account creation."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / generation.CONFIG
            path.parent.mkdir(parents=True)
            path.write_text('{}')
            accounts = {
                'passwd': b'root:*:0:0:root:/root:/bin/sh\n'
                b'base:*:100:101::/nonexistent:/usr/sbin/nologin\n',
                'group': b'root:x:0:\nbase:x:101:\n',
            }
            identities = [
                {
                    'users': [{'name': 'example-agent', 'uid': 102, 'gid': 103}],
                    'groups': [{'name': 'example-agent', 'gid': 103}],
                }
            ]
            extensions.account_overlay(accounts, identities, root)

            self.assertIn(
                'lanrith-dns-observer:*:104:104:Lanrith integration '
                'service:/nonexistent:/usr/sbin/nologin\n',
                (root / 'etc/passwd').read_text(),
            )
            self.assertIn('lanrith-dns-observer:x:104:\n', (root / 'etc/group').read_text())
            self.assertFalse(any('sysusers' in str(item) for item in root.rglob('*')))
            accounts['group'] += b'lanrith-dns-observer:x:105:\n'

            with self.assertRaises(ReleaseError):
                account_declarations(accounts, identities, root)
