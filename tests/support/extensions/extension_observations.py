"""Synthetic extensions declarations shared by unit and qualification tests."""

from lanrith.compiler import render as config
from tests.support.policy.policy_agent import declaration

OBSERVER = {'user': 'example-agent', 'uid': 1801, 'gid': 1801}


def settings() -> dict:
    """Normalize the image configuration with its selected observer extension."""
    value = declaration()
    value['networks']['home']['vlan'] = 1
    value['extensions'] = ['example-observer']
    return config.normalize(value)
