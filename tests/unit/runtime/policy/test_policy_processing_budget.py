"""Processing budgets follow selected native components, without new authority."""

import copy
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.compiler import render as config
from lanrith.compiler.policy import policy_agent
from tests.support.policy import profile_fixture
from tests.support.policy.policy_agent import declaration


class ProcessingBudgetTests(unittest.TestCase):
    """Derive processing budgets from the selected native components."""

    def test_native_translation_selection_changes_only_supported_processing_budget(self) -> None:
        """Native translation selection changes only supported processing budget."""
        accounts = {
            'router-policy-reader': SimpleNamespace(pw_uid=1701),
            'router-policy-operator': SimpleNamespace(pw_uid=1702),
        }
        ordinary = None
        for nat64, nat46 in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(nat64=nat64, nat46=nat46):
                value = declaration()
                value['translation'] = {
                    'nat64': {'enabled': nat64},
                    'nat46': {
                        'enabled': nat46,
                        'mappings': {
                            'service': {'ipv4': '10.255.200.2', 'ipv6': 'fd42:1234:5678:10::80'}
                        },
                    },
                }

                contract = policy_agent.runtime_contract(config.normalize(value))
                before = copy.deepcopy(contract)
                with (
                    patch.object(profile_fixture.pwd, 'getpwnam', side_effect=accounts.__getitem__),
                    patch.object(profile_fixture, 'atomic') as publish,
                ):
                    profile_fixture.publish_runtime(
                        contract, {'floor_sha256': 'a' * 64, 'profile_sha256': 'b' * 64}, 'c' * 64
                    )

                self.assertEqual(contract, before)
                helper = publish.call_args_list[0].args[1]

                self.assertEqual(
                    helper.pop('request_timeout_ms'), 10000 if nat64 or nat46 else 5000
                )
                if ordinary is None:
                    ordinary = helper
                self.assertEqual(helper, ordinary)
                self.assertEqual(publish.call_count, 2)


if __name__ == '__main__':
    unittest.main()
