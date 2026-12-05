"""Observation admission cannot grant mutation or optional boot authority."""

import copy
import json
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.build import extensions
from lanrith.build.extension_observations import install as install_observations
from lanrith.compiler import render as config
from lanrith.compiler.extensions import extension_observations
from lanrith.compiler.policy import policy_agent
from lanrith.contracts.release.release import ReleaseError
from tests.support.extensions.extension_network import IDENTITIES, manifest
from tests.support.extensions.extension_observations import OBSERVER, settings
from tests.support.policy import profile_fixture

OBSERVER_UID = 1801


SELECTED = [{'service': 'policy', 'user': 'example-agent'}]


class ObservationAdmissionTests(unittest.TestCase):
    """Generate core observation wiring for an admitted extension reader."""

    def test_admitted_owned_reader_generates_core_wiring_without_new_unit_or_health_exception(
        self,
    ) -> None:
        """Connect the admitted reader to the core without broadening its unit or health policy."""
        value = settings()
        original = config.render(value)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            extension, output = root / 'extension', root / 'output'
            extension.mkdir()
            pin = manifest(extension, observations=SELECTED)
            config.write(value, output)
            result = extensions.overlay(value, {'example-observer': (extension, pin)}, output)
            contract = json.loads(
                (output / 'etc/router-policy-agent/runtime/runtime.json').read_bytes()
            )

            self.assertEqual(contract['observer'], OBSERVER)

            helper = (output / 'usr/lib/systemd/system/lanrith-policy-helper.service').read_text()

            self.assertIn('ExecStart=/usr/bin/router-policy-helper ', helper)
            self.assertNotIn('SupplementaryGroups=', helper)
            self.assertIn('Type=notify\nNotifyAccess=main\nTimeoutStartSec=200s\n', helper)
            self.assertIn('CapabilityBoundingSet=CAP_NET_ADMIN\n', helper)
            self.assertNotIn('CAP_CHOWN', helper)
            self.assertIn('Wants=lanrith-policy-helper-observations.socket', helper)
            socket_unit = (
                output / 'usr/lib/systemd/system/lanrith-policy-helper-observations.socket'
            )
            self.assertIn('FileDescriptorName=observations', socket_unit.read_text())
            self.assertIn('SocketGroup=1801', socket_unit.read_text())
            self.assertEqual(result['health_units'], [])
            self.assertEqual(
                (output / 'etc/nftables.conf').read_text(), original['etc/nftables.conf']
            )
            self.assertEqual(
                (output / 'usr/share/lanrith/health.json').read_text(),
                original['usr/share/lanrith/health.json'],
            )
            self.assertEqual(
                stat.S_IMODE(
                    (output / 'etc/router-policy-agent/runtime/runtime.json').stat().st_mode
                ),
                0o600,
            )
            self.assertEqual(list(output.rglob('*observations*.socket')), [socket_unit])

    def test_empty_declaration_preserves_core_bytes(self) -> None:
        """Empty declaration preserves core bytes."""
        value = settings()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config.write(value, root / 'output')
            before = {
                str(path.relative_to(root / 'output')): path.read_bytes()
                for path in (root / 'output').rglob('*')
                if path.is_file()
            }
            install_observations(value, [], root / 'output')

            self.assertEqual(
                before,
                {
                    str(path.relative_to(root / 'output')): path.read_bytes()
                    for path in (root / 'output').rglob('*')
                    if path.is_file()
                },
            )

    def test_malformed_shared_undeclared_and_disabled_readers_are_rejected(self) -> None:
        """Malformed shared undeclared and disabled readers are rejected."""
        for selection in (
            {},
            None,
            SELECTED * 2,
            [{'service': 'policy', 'user': 'root'}],
            [{'service': 'status', 'user': 'example-agent'}],
            [{'service': 'policy', 'user': []}],
            [{'service': 'policy', 'user': 'example-agent', 'socket': '/outside/any'}],
        ):
            with self.subTest(selection=selection), self.assertRaises(ReleaseError):
                extension_observations.declarations(selection, IDENTITIES)
        identities = copy.deepcopy(IDENTITIES)
        identities['groups'] = []

        with self.assertRaises(ReleaseError):
            extension_observations.declarations(SELECTED, identities)

        selected = extension_observations.declarations(SELECTED, IDENTITIES)

        with self.assertRaises(ReleaseError):
            extension_observations.resolve({}, [selected])
        with self.assertRaises(ReleaseError):
            extension_observations.resolve(settings(), [selected, selected])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            pin = manifest(root, observations=[{'service': 'policy', 'user': 'root'}])

            with self.assertRaises(ReleaseError):
                extensions.admit(root, pin)

    def test_compiler_rejects_unbounded_or_substituted_observer_contracts(self) -> None:
        """Compilation rejects unbounded or substituted observer contracts."""
        contract = policy_agent.runtime_contract(settings())
        for observer in (
            None,
            {},
            {**OBSERVER, 'uid': True},
            {**OBSERVER, 'uid': 0},
            {**OBSERVER, 'gid': 60000},
            {**OBSERVER, 'user': 'bad\nname'},
            {**OBSERVER, 'socket': '/outside/any'},
        ):
            with self.subTest(observer=observer), self.assertRaises(ReleaseError):
                policy_agent.validate_runtime_contract({**contract, 'observer': observer})

    def test_runtime_identity_drift_disables_only_optional_fields(self) -> None:
        """Disable only the optional fields when the runtime identity differs."""
        contract = {**policy_agent.runtime_contract(settings()), 'observer': OBSERVER}

        reader = SimpleNamespace(pw_uid=1701, pw_gid=1701)
        operator = SimpleNamespace(pw_uid=1702, pw_gid=1702)

        def check_observer_account(account: SimpleNamespace | None) -> None:
            def lookup(name: str) -> SimpleNamespace:
                if name == 'router-policy-reader':
                    return reader
                if name == 'router-policy-operator':
                    return operator
                if account is None:
                    raise KeyError(name)
                return account

            with (
                self.subTest(account=account),
                patch.object(profile_fixture.pwd, 'getpwnam', side_effect=lookup),
                patch.object(profile_fixture, 'atomic') as atomic,
            ):
                profile_fixture.publish_runtime(
                    contract, {'floor_sha256': 'a' * 64, 'profile_sha256': 'b' * 64}, 'c' * 64
                )
                helper = atomic.call_args_list[0].args[1]

                self.assertEqual(
                    'observer_uid' in helper, account is not None and account.pw_uid == OBSERVER_UID
                )
                self.assertEqual(helper['reader_uid'], 1701)
                self.assertEqual(helper['operator_uid'], 1702)

        for account in (
            SimpleNamespace(pw_uid=1801, pw_gid=1801),
            SimpleNamespace(pw_uid=1802, pw_gid=1801),
            None,
        ):
            check_observer_account(account)

    def test_supervisor_owns_optional_socket_and_preserves_required_descriptors(self) -> None:
        """Give the helper its required sockets when the optional endpoint cannot be created."""
        observed = policy_agent.render(settings(), observer=OBSERVER)
        prefix = 'usr/lib/systemd/system/'
        helper = observed[prefix + 'lanrith-policy-helper.service']
        optional = 'lanrith-policy-helper-observations.socket'
        endpoint = '/run/lanrith-policy-observations/observations.sock'
        required = {'lanrith-policy-helper-requests.socket', 'lanrith-policy-helper-status.socket'}
        dependencies = {
            value
            for line in helper.splitlines()
            if line.startswith('Requires=')
            for value in line.removeprefix('Requires=').split()
        }

        self.assertTrue(required <= dependencies)
        self.assertNotIn(optional, dependencies)
        self.assertIn('After=' + optional, helper)
        socket = observed[prefix + optional]
        for directive in (
            'ListenStream=' + endpoint,
            'ConditionPathIsSymbolicLink=!' + endpoint,
            'Service=lanrith-policy-helper.service',
            'SocketMode=0660',
            'DirectoryMode=0755',
            'RemoveOnStop=yes',
        ):
            self.assertIn(directive, socket.splitlines())

        ordinary = policy_agent.render(settings())
        self.assertNotIn(prefix + optional, ordinary)
        self.assertNotIn(optional, ordinary[prefix + 'lanrith-policy-helper.service'])


if __name__ == '__main__':
    unittest.main()
