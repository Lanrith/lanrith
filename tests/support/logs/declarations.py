"""Synthetic logs declarations shared by unit and qualification tests."""

from tests.support.policy.policy_agent import declaration as policy_declaration


def declaration() -> dict:
    """Declare authenticated log export for the policy-enabled test configuration."""
    value = policy_declaration()
    value['networks']['home']['vlan'] = 1
    value['observability'] = {
        'logs': {
            'enabled': True,
            'endpoint': 'https://[fd42:1234:5678:10::31]/otlp',
            'tls_server_name': 'logs.example.test',
            'username': 'synthetic-router',
            'credential': 'log_ingest',
        }
    }
    return value
