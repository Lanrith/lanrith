"""Exercise installed code after removing the compiler input and dependencies."""

import copy
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.build import assembly as build
from lanrith.build.finalize_image import remove_obsolete_helpers, remove_vpp_hugepage_default
from lanrith.compiler import render as config
from lanrith.compiler import runtime_plan
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.boot import boot_health
from lanrith.runtime.credentials import credential_operation
from lanrith.runtime.policy import policy_runtime
from tests.native.translation.nat64_native import declaration as nat64_declaration
from tests.support.network.intent import minimal
from tests.support.policy.policy_agent import declaration

ROOT = Path(__file__).resolve().parents[3]


class CompiledRuntimeTests(unittest.TestCase):
    """Exercise the generated runtime and the checks applied to the final device tree."""

    def test_finalizer_removes_only_vpp_page_allocation(self) -> None:
        """Finalizer removes only VPP page allocation."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            conf = root / 'etc/sysctl.d/80-vpp.conf'
            conf.parent.mkdir(parents=True)
            keep = '# Package settings\nvm.hugetlb_shm_group=0\n'
            conf.write_text('vm.nr_hugepages=' + str(1024) + '\n-vm/nr_hugepages = 8\n' + keep)
            remove_vpp_hugepage_default(root)

            self.assertEqual(conf.read_text(), keep)

    def test_obsolete_helpers_are_removed_without_following_links_or_removing_credential_state(
        self,
    ) -> None:
        """Obsolete helpers are removed without following links or removing credential state."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = root / 'usr/lib/lanrith'
            library.mkdir(parents=True)
            retained = root / 'retained-state'
            retained.write_text('synthetic protected state')
            (library / 'bind-runtime').symlink_to(retained)
            (library / 'bind_runtime.py').write_text('obsolete helper')
            (library / 'current-runtime.py').write_text('retained activation engine')
            remove_obsolete_helpers(root)

            self.assertEqual(retained.read_text(), 'synthetic protected state')
            self.assertFalse((library / 'bind-runtime').exists())
            self.assertFalse((library / 'bind_runtime.py').exists())
            self.assertTrue((library / 'current-runtime.py').is_file())
            remove_obsolete_helpers(root)
            (library / 'bind-runtime').mkdir()

            with self.assertRaises(ValueError):
                remove_obsolete_helpers(root)

    def test_policy_runtime_uses_only_private_compiled_json_and_systemd_credentials(self) -> None:
        """Policy runtime uses only private compiled JSON and systemd credentials."""
        value = declaration()
        value['networks']['home']['vlan'] = 1
        selected = '/var/lib/private-owner/directory-bind'
        value['runtime'] = {'credentials': {'directory_bind': selected}}

        files = config.render(value)
        raw = files['etc/router-policy-agent/runtime/runtime.json']
        contract = json.loads(raw)

        self.assertEqual(contract['schema_version'], 1)
        self.assertNotIn('access', raw)
        self.assertNotIn('groups', raw)
        self.assertNotIn('networks', raw)
        self.assertNotIn(selected, raw)
        bootstrap = 'lanrith-policy-bootstrap.service'

        catalog = json.loads(files['usr/share/lanrith/credentials.json'])

        self.assertIn(bootstrap, catalog['units'])  # v1 cross-slot journal spelling
        with patch.object(credential_operation, 'control') as control:
            credential_operation.activate(SimpleNamespace(catalog=catalog))
        for call in control.call_args_list:
            self.assertIn('lanrith-policy-reader-setup.service', call.args[1])
            self.assertNotIn(bootstrap, call.args[1])
        self.assertNotIn('LoadCredential=', files['usr/lib/systemd/system/' + bootstrap])
        self.assertNotIn('StateDirectory=', files['usr/lib/systemd/system/' + bootstrap])
        self.assertIn(
            '/var/lib/lanrith/policy-agent :0700 :root :root',
            files['usr/lib/tmpfiles.d/76-router-policy-enrollment.conf'],
        )
        self.assertNotIn(
            'etc/systemd/system/' + bootstrap + '.d/50-lanrith-credentials.conf', files
        )
        self.assertIn(
            'lanrith-policy-reader-setup.service',
            files['usr/lib/systemd/system/lanrith-policy-reader.service'],
        )
        unit = files['usr/lib/systemd/system/lanrith-policy-reader-setup.service']

        self.assertIn('LoadCredential=directory_bind:' + selected, unit)
        self.assertNotIn('Password=', unit)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'runtime.json'
            path.write_text(raw)
            path.chmod(0o600)

            self.assertEqual(policy_runtime.load_contract(path, owner=os.getuid()), contract)
            path.write_text(raw + '\n')
            path.chmod(0o644)

            with self.assertRaises(ValueError):
                policy_runtime.load_contract(path, owner=os.getuid())

    def test_native_translation_uses_compiled_manifests_without_allocation_supervision(
        self,
    ) -> None:
        """Native translation uses compiled manifests without allocation supervision."""
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'output'
            config.write(nat64_declaration(), output)

            self.assertFalse((output / 'etc/router-policy-agent/nat64-runtime').exists())
            for name in ('nat64', 'nat64-internal'):
                manifest = output / 'usr/share/lanrith' / f'{name}.json'
                value = json.loads(manifest.read_bytes())

                self.assertEqual(value['interface'], name)
                self.assertNotIn('networks', value)

                unit = (output / 'usr/lib/systemd/system' / f'lanrith-{name}.service').read_text()

                self.assertIn('ExecStart=/usr/lib/lanrith/tayga-internal --nodetach', unit)
                self.assertNotIn('tests.support.translation.nat64_runtime', unit)
            self.assertFalse(any(path.suffix in ('.yaml', '.yml') for path in output.rglob('*')))

    def test_root_and_initrd_run_without_source_yaml_or_compiler(self) -> None:
        """Run root and initrd commands without the compiler or source YAML."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'owner.yaml'
            source.write_bytes((ROOT / 'examples/minimal.yaml').read_bytes())
            value = config.load(source)
            source.unlink()
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            workspace = root / 'work'
            build.assembly(value, base, workspace, version='0.1.0', sequence=12)
            for tree in (workspace / 'mkosi.extra', workspace / 'mkosi.images/initrd/mkosi.extra'):
                library = tree / 'usr/lib/lanrith'
                package = library / 'lanrith'

                self.assertFalse((tree / 'usr/share/lanrith/resolved.json').exists())
                self.assertFalse(
                    any(path.suffix in ('.yaml', '.yml') for path in package.rglob('*'))
                )
                for module in (
                    'config',
                    'intent',
                    'runtime_plan',
                    'hardware_config',
                    'cli',
                    'build',
                    'discovery',
                    'logs',
                    'radius',
                ):
                    self.assertFalse((package / (module + '.py')).exists())
                # -I -S removes the checkout, site-packages and PYTHONPATH. Every
                # installed module must import with only the standard library.
                program = """
import importlib, json, pathlib, sys

sys.path.insert(0, sys.argv[1])
for path in pathlib.Path(sys.argv[1], 'lanrith').rglob('*.py'):
    name = '.'.join(path.relative_to(sys.argv[1]).with_suffix('').parts)
    importlib.import_module(name.removesuffix('.__init__'))
assert not any(name == 'yaml' or name.startswith('yaml.') for name in sys.modules)
assert not any(
    name in sys.modules
    for name in ('lanrith.compiler.render', 'lanrith.compiler.intent', 'lanrith.build.assembly')
)
from lanrith.runtime.boot import boot_health

plan = json.loads(sys.argv[2])
boot_health.validate(plan)
"""

                result = subprocess.run(
                    [
                        sys.executable,
                        '-I',
                        '-S',
                        '-c',
                        program,
                        str(library),
                        json.dumps(runtime_plan.health(value)),
                    ],
                    check=False,
                    cwd=root,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )

                self.assertEqual(result.returncode, 0, result.stderr)
            manifest = json.loads(
                (workspace / 'mkosi.extra/usr/share/lanrith/administration.json').read_bytes()
            )

            self.assertNotIn('authorized_keys', manifest)
            self.assertNotIn('networks', manifest)

    def test_final_tree_gate_rejects_inputs_and_dormant_compiler_imports(self) -> None:
        """Final tree gate rejects inputs and dormant compiler imports."""
        spec = importlib.util.spec_from_file_location(
            'runtime_boundary', ROOT / 'scripts/checks/runtime_boundary.py'
        )
        boundary = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(boundary)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-test-input')
            build.assembly(
                config.normalize(minimal()), base, root / 'work', version='0.1.0', sequence=12
            )
            tree = root / 'work/mkosi.extra'
            boundary.check(tree)
            for name, data in (
                ('usr/share/lanrith/resolved.json', '{}'),
                ('usr/share/lanrith/hardware-facts.json', '{}'),
                ('etc/lanrith/translation-allocations.json', '{}'),
                ('etc/lanrith/config.yaml', 'schema: 1'),
                ('usr/lib/lanrith/owner.yaml', 'schema: 1'),
                ('usr/lib/lanrith-build/policy-baseline.json', '{}'),
                ('usr/lib/lanrith/lanrith/config.py', 'pass'),
                ('usr/lib/lanrith/lanrith/tun_policy.py', 'pass'),
                ('usr/lib/lanrith/lanrith/owner_inputs.py', 'pass'),
                ('usr/lib/lanrith/lanrith/discovery.py', 'pass'),
                ('usr/lib/lanrith/lanrith/logs.py', 'pass'),
                ('usr/lib/lanrith/lanrith/radius.py', 'pass'),
                ('usr/lib/lanrith/config.py', 'pass'),
                ('usr/lib/lanrith/credential_config.py', 'pass'),
                ('usr/lib/lanrith/yaml.py', 'pass'),
                ('usr/lib/python3/dist-packages/yaml', 'fixture'),
                ('usr/bin/ruff', 'fixture'),
                ('usr/lib/lanrith/helper.py', 'def dormant():\n    import yaml\n'),
                ('usr/lib/lanrith/lanrith/other.py', 'def dormant():\n    import yaml\n'),
                ('usr/lib/lanrith/lanrith/other.py', 'def dormant():\n    from . import config\n'),
            ):
                path = tree / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(data)

                with self.subTest(name=name, data=data), self.assertRaises(ValueError):
                    boundary.check(tree)
                # mkosi exposes the script at /work/finalize. No sibling source
                # file is mounted there: the emitted hook must be self-contained.
                remapped = root / 'remapped-finalize'
                remapped.write_bytes((root / 'work/mkosi.finalize').read_bytes())
                result = subprocess.run(
                    [sys.executable, '-I', '-S', str(remapped)],
                    check=False,
                    env={'BUILDROOT': str(tree)},
                    capture_output=True,
                    text=True,
                    timeout=10,
                )

                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(
                    'configuration' in result.stderr or 'compiler' in result.stderr, result.stderr
                )
                self.assertNotIn('FileNotFoundError', result.stderr)

                path.unlink()
                if path.parent == tree / 'usr/lib/lanrith-build':
                    path.parent.rmdir()
                boundary.check(tree)

    def test_custom_gateway_addresses_are_compiled_once(self) -> None:
        """Custom gateway addresses are compiled once."""
        value = minimal()
        value['networks']['home']['ipv4'] = {
            'subnet': '192.168.10.0/24',
            'address': '192.168.10.11',
        }
        value['networks']['home']['ipv6'] = {'subnet_id': 16, 'ra': False, 'gua': False}
        value['networks']['home']['additional_subnets'] = ['fd42:1234:5678:ffff::60/124']

        files = config.render(value)
        plan = json.loads(files['usr/share/lanrith/health.json'])

        self.assertEqual(
            plan['interfaces'],
            [
                {
                    'name': 'lan',
                    'addresses': [
                        '192.168.10.11/24',
                        'fd42:1234:5678:10::1/64',
                        'fd42:1234:5678:ffff::61/124',
                    ],
                }
            ],
        )

    def test_inactive_service_or_missing_gateway_fails_acceptance(self) -> None:
        """Inactive service or missing gateway fails acceptance."""
        plan = runtime_plan.health(config.normalize(minimal()))

        def check_missing_dependency(missing: str) -> None:
            with self.subTest(missing=missing):

                def command(args: Sequence[str | Path], timeout: float) -> str:
                    self.assertGreater(timeout, 0)
                    if args[0] == 'systemctl':
                        return 'inactive' if missing == 'service' else 'active'
                    return '[]'

                with patch.object(boot_health, 'command', command), self.assertRaises(ReleaseError):
                    boot_health.check(plan)

        for missing in ('service', 'gateway'):
            check_missing_dependency(missing)

    def test_invalid_boot_contract_does_not_invoke_tools(self) -> None:
        """Invalid boot contract does not invoke tools."""
        plan = runtime_plan.health(config.normalize(minimal()))
        for key, bad in (
            ('units', ['--help'] * 3),
            ('units', plan['units'] + plan['units']),
            ('probes', ['unknown']),
            ('schema', 1),
            ('interfaces', []),
        ):
            selected = copy.deepcopy(plan)
            selected[key] = bad
            with self.subTest(key=key, bad=bad), patch.object(boot_health, 'command') as command:
                with self.assertRaises(ReleaseError):
                    boot_health.check(selected)
                command.assert_not_called()

    def test_serial_cooldown_expires_without_extending_a_blocked_deadline(self) -> None:
        """Expire the serial cooldown without extending it on a blocked attempt."""
        path = ROOT / 'lanrith/runtime/host_access/verify_serial_passphrase.py'
        loader = importlib.machinery.SourceFileLoader('serial_verifier', str(path))
        module = importlib.util.module_from_spec(
            importlib.util.spec_from_loader(loader.name, loader)
        )
        loader.exec_module(module)
        serial = {'cooldown': {'attempts': 2, 'seconds': 5}, 'tty': 'ttyS1'}
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(module, 'STATE_DIR', Path(directory)),
            patch.object(
                module, 'verify', side_effect=lambda token, _stored: token == b'good'
            ) as verify,
            patch.object(module.time, 'monotonic_ns') as clock,
            patch.object(module.os, 'fstat') as fstat,
        ):
            fstat.return_value.st_uid = 0
            fstat.return_value.st_mode = 0o40700
            clock.return_value = 0

            self.assertFalse(module.check_cooldown(serial, b'bad', 'fixture'))
            clock.return_value = 1_000_000_000

            self.assertFalse(module.check_cooldown(serial, b'bad', 'fixture'))
            self.assertEqual((Path(directory) / 'ttyS1').read_text(), '2 6000000000\n')
            clock.return_value = 5_999_999_999

            self.assertFalse(module.check_cooldown(serial, b'good', 'fixture'))
            self.assertEqual(verify.call_count, 2)
            clock.return_value += 1

            self.assertTrue(module.check_cooldown(serial, b'good', 'fixture'))
            self.assertFalse((Path(directory) / 'ttyS1').exists())

    def test_serial_helpers_consume_only_the_generated_admin_contract(self) -> None:
        """Read serial administration settings from the generated contract."""
        value = config.normalize(minimal())
        value['administration']['username'] = 'operator'
        value['administration']['serial'] = {'enabled': True, 'tty': 'ttyS1', 'timeout_seconds': 45}
        data = runtime_plan.render(value)['usr/share/lanrith/administration.json']

        def read(path: Path, *_args: object, **_kwargs: object) -> str:
            self.assertEqual(str(path), '/usr/share/lanrith/administration.json')
            return data

        for name in ('verify-serial-passphrase', 'serial-idle-watchdog'):
            path = ROOT / 'lanrith/runtime/host_access' / (name.replace('-', '_') + '.py')
            loader = importlib.machinery.SourceFileLoader('compiled_serial_helper', str(path))
            spec = importlib.util.spec_from_loader(loader.name, loader)
            module = importlib.util.module_from_spec(spec)
            with (
                patch.dict(sys.modules, {loader.name: module}),
                patch.object(Path, 'read_text', read),
            ):
                loader.exec_module(module)
                if name == 'verify-serial-passphrase':
                    environment = {
                        'PAM_TYPE': 'auth',
                        'PAM_SERVICE': 'login',
                        'PAM_USER': 'operator',
                        'PAM_TTY': 'ttyS1',
                    }
                    for service in ('login', 'sudo', 'sudo-i'):
                        self.assertTrue(
                            module.permitted_context({**environment, 'PAM_SERVICE': service})
                        )
                    for service in ('su', 'sshd', 'sudo-other'):
                        self.assertFalse(
                            module.permitted_context({**environment, 'PAM_SERVICE': service})
                        )
                    for tty in ('ttyS0', 'tty1', 'tty2', 'tty6', '/dev/pts/0'):
                        self.assertFalse(module.permitted_context({**environment, 'PAM_TTY': tty}))
                    self.assertFalse(
                        module.permitted_context({**environment, 'PAM_RHOST': 'remote'})
                    )
                    self.assertFalse(module.permitted_context({**environment, 'PAM_USER': 'admin'}))
                else:
                    policy = module.configure()

                    self.assertEqual(policy.unit, 'serial-getty@ttyS1.service')
                    self.assertEqual(policy.timeout_seconds, 45)
