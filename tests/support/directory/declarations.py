"""Synthetic directory declarations shared by unit and qualification tests."""

from tests.support.policy.policy_agent import declaration


def fixture() -> dict:
    """Declare a directory integration with a metrics client on its home network."""
    value = declaration()
    value['networks']['home']['vlan'] = 1
    value['observability'] = {'metrics': {'enabled': True, 'clients': [{'network': 'home'}]}}
    return value
