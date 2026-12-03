"""Synthetic metrics declarations shared by unit and qualification tests."""

from tests.support.network.intent import minimal


def fixture() -> dict:
    """Declare a metrics endpoint available to the home network."""
    value = minimal()
    value['services'] = {
        'dns': {'enabled': False},
        'ntp': {'enabled': False, 'upstreams': ['192.0.2.123']},
    }
    value['observability'] = {'metrics': {'enabled': True, 'clients': [{'network': 'home'}]}}
    return value
