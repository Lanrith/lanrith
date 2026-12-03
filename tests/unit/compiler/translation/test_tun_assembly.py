"""Image assembly keeps one compiler selection through extension projection."""

import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.build import assembly as build
from lanrith.build import credential_image, owner_inputs
from lanrith.compiler import render as config
from lanrith.compiler.policy import policy_agent
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.boot import boot_health
from lanrith.runtime.policy import policy_runtime
from lanrith.runtime.translation import translation_runtime
from tests.support.credentials import credential_image as credential_image_module
from tests.support.extensions.extension_network import manifest
from tests.support.extensions.extension_observations import settings
from tests.support.network.intent import minimal
from tests.support.translation import nat64_runtime


class TunAssemblyTests(unittest.TestCase):
    """Check TUN image assembly with extension listeners and retained source mappings."""

    def test_extension_listeners_and_observers_preserve_tun_and_retained_sources(self) -> None:
        """Extension listeners and observers preserve TUN and retained sources."""
        value = settings()
        value['translation'] = {'nat64': {'enabled': True}}
        retained = {'fd42:1234:5678:10::84': '10.255.223.200'}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            extension = root / 'extension'
            extension.mkdir()
            pin = manifest(
                extension,
                network={
                    'listeners': [
                        {
                            'user': 'example-agent',
                            'network': 'home',
                            'address': '192.168.10.1',
                            'sources': ['192.168.10.0/24'],
                            'protocol': 'tcp',
                            'port': 8443,
                        }
                    ]
                },
                observations=[
                    {'service': service, 'user': 'example-agent'}
                    for service in ('policy', 'firewall')
                ],
            )
            base = root / 'base.tar'
            with tarfile.open(base, 'w') as archive:
                for name, data in {
                    'etc/passwd': b'root:*:0:0:root:/root:/bin/bash\n',
                    'etc/group': b'root:x:0:\n',
                }.items():
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))

            value = credential_image_module.fixture(root, value)
            build.assembly(
                value,
                base,
                root / 'image',
                version='0.1.0',
                sequence=9,
                integrations={'example-observer': (extension, pin)},
                retained_allocations=retained,
            )
            output = root / 'image/mkosi.extra'
            firewall = (output / 'etc/nftables.conf').read_text()

            self.assertIn('tcp dport 8443', firewall)
            self.assertIn('jump tp_identity', firewall)
            self.assertIn('10.255.223.200', firewall)
            self.assertNotIn('chain n64_first', firewall)

            runtime = json.loads(
                (output / 'etc/router-policy-agent/runtime/runtime.json').read_text()
            )

            self.assertEqual(runtime['backend'], 'tun')
            self.assertEqual(runtime['observer']['user'], 'example-agent')
            self.assertEqual((output / 'usr/lib/lanrith-build/policy-backend').read_text(), 'tun\n')
            for relative in (
                'usr/lib/lanrith/lanrith/config.py',
                'usr/lib/lanrith/lanrith/tun_policy.py',
                'etc/router-policy-agent/nat64-runtime/runtime.json',
                'usr/lib/lanrith/lanrith/nat64_runtime.py',
                'usr/lib/lanrith/lanrith/nat64_packets.py',
                'usr/lib/lanrith/lanrith/nat64_allocations.py',
            ):
                self.assertFalse((output / relative).exists(), relative)
            self.assertFalse(any(path.suffix in ('.yaml', '.yml') for path in output.rglob('*')))

            installed = json.loads((output / 'usr/share/lanrith/installed.json').read_text())
            health = json.loads((output / 'usr/share/lanrith/health.json').read_text())

            self.assertIs(health['native_translation'], expr2=True)

            expected = config.effective_digest(
                value,
                {'example-observer': pin},
                binding=config.BuildIdentityInputs(
                    retained_allocations=retained,
                    access_backend='tun',
                    credential_digest=credential_image.digest(
                        credential_image.resolve(
                            config.normalize(value), {'example-observer': (extension, pin)}
                        )
                    ),
                ),
            )

            self.assertEqual(installed['configuration_sha256'], expected)
            self.assertEqual(
                (output / 'usr/share/lanrith/configuration.sha256').read_text().strip(), expected
            )

    def test_backend_changes_build_identity_without_mutating_owner_intent(self) -> None:
        """Backend changes build identity without mutating owner intent."""
        value = settings()
        before = json.dumps(value, sort_keys=True)
        integrations = {'example-observer': 'a' * 64}
        default_render = config.rendered_digest(value)
        default_build = config.effective_digest(value, integrations)

        self.assertEqual(default_render, config.rendered_digest(value, access_backend='tun'))
        self.assertNotEqual(default_render, config.rendered_digest(value, access_backend='legacy'))
        with self.assertRaises(ReleaseError):
            config.rendered_digest(value, access_backend='unknown')

        def build_digest(backend: str) -> str:
            return config.effective_digest(
                value, integrations, binding=config.BuildIdentityInputs(access_backend=backend)
            )

        self.assertEqual(default_build, build_digest('tun'))
        self.assertNotEqual(default_build, build_digest('legacy'))
        with self.assertRaises(ReleaseError):
            build_digest('unknown')

        self.assertEqual(json.dumps(value, sort_keys=True), before)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'output'
            digest = config.write(value, output, access_backend='tun')

            self.assertEqual(
                (output / 'usr/share/lanrith/configuration.sha256').read_text().strip(), digest
            )
            self.assertEqual(digest, config.rendered_digest(value, access_backend='tun'))

    def test_assembly_refuses_legacy_before_creating_an_image(self) -> None:
        """Reject the legacy backend before creating the image."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / 'image'
            (root / 'base.tar').write_bytes(b'synthetic assembly input')

            with self.assertRaisesRegex(ReleaseError, 'supported TUN'):
                build.assembly(
                    settings(),
                    root / 'base.tar',
                    output,
                    version='0.1.0',
                    sequence=9,
                    access_backend='legacy',
                )
            self.assertFalse(output.exists())

    def test_empty_access_and_shorthand_share_normal_build_and_admission_identity(self) -> None:
        """Bind empty and shorthand access policies to the same build and admission identity."""
        for access in ({}, {'internet': ['home']}, {'rules': []}):
            with self.subTest(access=access), tempfile.TemporaryDirectory() as temporary:
                raw = minimal()
                raw['access'] = access

                value = config.normalize(raw)
                before = json.dumps(value, sort_keys=True)
                options, records = owner_inputs.load(Path(temporary), value)

                self.assertEqual(options, {})
                self.assertEqual(records, {})
                self.assertEqual(
                    config.render(value, **options), config.render(value, access_backend='tun')
                )
                self.assertEqual(json.dumps(value, sort_keys=True), before)
        contract = policy_agent.runtime_contract(config.normalize(settings()))

        self.assertEqual(contract['backend'], 'tun')
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'runtime.json'
            for mutation in ({'backend': 'legacy'}, {'backend': None}, {'guard_interfaces': []}):
                path.write_text(json.dumps({**contract, **mutation}))
                path.chmod(0o600)

                with self.assertRaises(policy_runtime.PolicyRuntimeError):
                    policy_runtime.load_contract(path, owner=os.getuid())

    def test_native_boot_probes_do_not_require_legacy_allocation_supervisor(self) -> None:
        """Native boot probes do not require legacy allocation supervisor."""
        value = settings()
        value['translation'] = {'nat64': {'enabled': True}}

        files = config.render(config.normalize(value), access_backend='tun')
        plan = json.loads(files['usr/share/lanrith/health.json'])

        def read(path: Path, _maximum: int) -> bytes:
            return files[str(path).lstrip('/')].encode()

        with (
            patch.object(boot_health, 'read', side_effect=read),
            patch.object(boot_health, 'command', return_value='active'),
            patch.object(boot_health, 'check_interface'),
            patch.object(boot_health, 'check_dns'),
            patch.object(translation_runtime, 'status') as native,
            patch.object(nat64_runtime, 'status') as legacy,
        ):
            boot_health.check(plan)

            self.assertEqual(
                [call.args[0]['interface'] for call in native.call_args_list],
                ['nat64', 'nat64-internal'],
            )
            legacy.assert_not_called()
            for invalid in (False, 1, 'native'):
                with self.subTest(invalid=invalid), self.assertRaises(ReleaseError):
                    boot_health.check({**plan, 'native_translation': invalid})


if __name__ == '__main__':
    unittest.main()
