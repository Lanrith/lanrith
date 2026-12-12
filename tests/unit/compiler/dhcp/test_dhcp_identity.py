"""DHCP lease identities agree across native configuration and policy admission."""

import copy
import json
import unittest

from lanrith.compiler import render as config
from lanrith.compiler.dhcp import subnets
from lanrith.compiler.policy import policy_agent
from lanrith.contracts.release.release import ReleaseError
from tests.support.radius.declarations import declaration


class DhcpIdentityTests(unittest.TestCase):
    """Keep Kea subnet identities stable as explicit and default IDs are combined."""

    def scopes(self, value: dict) -> list:
        """Read the rendered Kea IPv4 subnet declarations."""
        return json.loads(config.render(value)['etc/kea/kea-dhcp4.conf'])['Dhcp4']['subnet4']

    def test_control_directory_matches_packaged_kea(self) -> None:
        """Both control consumers need Kea's exact directory mode and a private umask."""
        for directory in (True, False):
            for metrics in (True, False):
                value = declaration()
                if not directory:
                    value['identity']['radius'] = {'enabled': False}
                if metrics:
                    value['observability'] = {
                        'metrics': {'enabled': True, 'clients': [{'network': 'home'}]}
                    }

                with self.subTest(directory=directory, metrics=metrics):
                    files = config.render(value)
                    daemon = json.loads(files['etc/kea/kea-dhcp4.conf'])['Dhcp4']
                    unit = 'etc/systemd/system/kea-dhcp4-server.service.d/60-lanrith-control.conf'

                    self.assertEqual('control-socket' in daemon, directory or metrics)
                    self.assertEqual(unit in files, directory or metrics)
                    if unit in files:
                        self.assertIn(
                            'RuntimeDirectory=kea\nRuntimeDirectoryMode=0750\n', files[unit]
                        )
                        self.assertIn('UMask=0077\n', files[unit])

    def test_defaults_keep_existing_numbers_and_are_part_of_the_normalized_identity(self) -> None:
        """Defaults keep existing numbers and are part of the normalized identity."""
        value = config.normalize(declaration())

        self.assertEqual(subnets.dhcp4_ids(value), {'home': 1, 'devices': 2})
        self.assertEqual([scope['id'] for scope in self.scopes(value)], [1, 2])
        self.assertEqual(value, config.normalize(value))
        # Hosted owner snapshots sort keys. An already normalized lease
        # identity must survive that serialization without being renumbered.
        reordered = json.loads(json.dumps(value, sort_keys=True))

        self.assertEqual(subnets.dhcp4_ids(config.normalize(reordered)), {'devices': 2, 'home': 1})
        self.assertEqual(
            config.effective_digest(value, {}),
            config.effective_digest(config.normalize(reordered), {}),
        )

    def test_explicit_numbers_survive_network_order_and_name_changes(self) -> None:
        """Explicit numbers survive network order and name changes."""
        value = declaration()
        value['networks']['home']['dhcp4']['id'] = 1024
        value['networks']['devices']['dhcp4']['id'] = 79

        normalized = config.normalize(value)
        for selected in (
            normalized,
            {**normalized, 'networks': dict(reversed(list(normalized['networks'].items())))},
        ):
            scopes = {scope['subnet']: scope['id'] for scope in self.scopes(selected)}

            self.assertEqual(scopes, {'192.168.10.0/24': 1024, '192.168.22.0/24': 79})
            self.assertEqual(
                policy_agent.runtime_contract(selected)['binding_collector']['subnet_id'], 79
            )
        changed = copy.deepcopy(normalized)
        changed['networks']['home']['name'] = 'renamed-home'

        self.assertEqual(subnets.dhcp4_ids(config.normalize(changed))['home'], 1024)

    def test_implicit_numbers_skip_all_explicit_reservations(self) -> None:
        """Allocate implicit subnet IDs around all explicitly reserved IDs."""
        value = declaration()
        value['networks']['devices']['dhcp4']['id'] = 1

        normalized = config.normalize(value)

        self.assertEqual(subnets.dhcp4_ids(normalized), {'home': 2, 'devices': 1})
        self.assertEqual(
            policy_agent.runtime_contract(normalized)['binding_collector']['subnet_id'], 1
        )

    def test_native_bounds_and_duplicate_ids_fail_before_render(self) -> None:
        """Native bounds and duplicate IDS fail before render."""
        for identifier in (0, -1, True, '79', 1.0, None, [], 4294967295, 4294967296):
            with self.subTest(identifier=identifier), self.assertRaises(ReleaseError):
                value = declaration()
                value['networks']['devices']['dhcp4']['id'] = identifier
                config.normalize(value)
        value = declaration()
        for network in value['networks'].values():
            network['dhcp4']['id'] = 1024
        with self.assertRaisesRegex(ReleaseError, 'duplicate DHCPv4'):
            config.normalize(value)

    def test_highest_supported_id_is_preserved_in_native_and_policy_output(self) -> None:
        """Highest supported id is preserved in native and policy output."""
        value = declaration()
        value['networks']['devices']['dhcp4']['id'] = 4294967294

        normalized = config.normalize(value)

        self.assertEqual(self.scopes(normalized)[1]['id'], 4294967294)
        self.assertEqual(
            policy_agent.runtime_contract(normalized)['binding_collector']['subnet_id'], 4294967294
        )

    def test_compiled_collector_accepts_pinned_ids_and_rejects_the_reserved_global_id(self) -> None:
        """Compiled collector accepts pinned IDS and rejects the reserved global id."""
        value = declaration()
        value['networks']['devices']['dhcp4']['id'] = 4294967294

        contract = policy_agent.runtime_contract(config.normalize(value))
        policy_agent.validate_runtime_contract(contract)
        contract['binding_collector']['subnet_id'] = 4294967295

        with self.assertRaises(ReleaseError):
            policy_agent.validate_runtime_contract(contract)

    def test_disabled_scopes_do_not_reserve_or_reject_an_active_identity(self) -> None:
        """Disabled scopes do not reserve or reject an active identity."""
        value = declaration()
        value['identity']['radius'] = {'enabled': False}
        value['networks']['devices']['dhcp4'] = {'enabled': False, 'id': 1}

        normalized = config.normalize(value)

        self.assertEqual(subnets.dhcp4_ids(normalized), {'home': 1})

    def test_changed_subnet_id_changes_configuration_identity_without_changing_access(self) -> None:
        """Changed subnet id changes configuration identity without changing access."""
        value = config.normalize(declaration())
        changed = copy.deepcopy(value)
        changed['networks']['devices']['dhcp4']['id'] = 79

        changed = config.normalize(changed)

        self.assertNotEqual(
            config.effective_digest(value, {}), config.effective_digest(changed, {})
        )
        self.assertEqual(
            config.render(value)['etc/nftables.conf'], config.render(changed)['etc/nftables.conf']
        )


if __name__ == '__main__':
    unittest.main()
