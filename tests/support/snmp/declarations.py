"""Synthetic snmp declarations shared by unit and qualification tests."""

from tests.support.network.intent import minimal


def fixture() -> dict:
    """Declare an SNMP monitor and its admitted client networks."""
    value = minimal()
    value['services'] = {'dns': {'enabled': False}, 'ntp': {'enabled': False}}
    value['networks']['home']['ipv6'] = {'subnet_id': 16, 'ra': False, 'gua': False}
    value['observability'] = {
        'snmp': {
            'enabled': True,
            'username': 'synthetic-monitor',
            'credential': 'monitor_user',
            'clients': [{'network': 'home', 'addresses': 'fd42:1234:5678:10::50/128'}],
        }
    }
    return value
