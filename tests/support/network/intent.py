"""Build a minimal synthetic network declaration."""

from pathlib import Path

from lanrith.compiler import render as config

ROOT = Path(__file__).resolve().parents[3]


def minimal() -> dict:
    """Read the minimal example as a fresh configuration for each test."""
    value = config.load(ROOT / 'examples/minimal.yaml')
    for key in ('addressing', 'services'):
        value.pop(key, None)
    value['services'] = {'ntp': {'enabled': True, 'upstreams': ['192.0.2.123']}}
    value['networks'] = {
        'home': {
            'interface': 'lan',
            'ipv4': '192.168.10.0/24',
            'dhcp4': {'pools': ['192.168.10.100-192.168.10.150']},
        }
    }
    value['addressing'] = {'ula_prefix': 'fd42:1234:5678::/48'}
    return value
