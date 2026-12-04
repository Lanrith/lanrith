"""Construct the synthetic multi-service credential catalog."""

from tests.support.dns.authoritative import declaration as dns_declaration
from tests.support.radius.declarations import declaration as radius_declaration
from tests.support.routing.declarations import declaration as routing_declaration


def declaration() -> dict:
    """Declare the native services and credential references covered by the catalog tests."""
    value = radius_declaration()
    value['services'] = dns_declaration()['services']
    route = routing_declaration()
    value['groups'].update(route['groups'])
    value['routing'] = route['routing']
    value['observability'] = {
        'logs': {
            'enabled': True,
            'endpoint': 'https://192.168.10.31/otlp',
            'tls_server_name': 'logs.example.test',
            'username': 'synthetic-router',
            'credential': 'ingest',
        },
        'snmp': {
            'enabled': True,
            'username': 'synthetic-monitor',
            'credential': 'monitor_user',
            'clients': [{'network': 'home', 'addresses': 'fd42:1234:5678:10::50'}],
        },
    }
    return value
