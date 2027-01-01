"""Prepare a private, offline migration review from compiled owner intent."""

import json

from lanrith.compiler import intent
from lanrith.compiler.radius import scopes
from lanrith.contracts.release.release import require


def projection(value: dict) -> dict:
    """Describe the configured NAS choices, network services and ordinary rule order."""
    policies = scopes.resolve(value)
    names = {network for scope in policies.values() for network in scope['networks']}
    configured = value.get('services', {})
    services = {}
    for name in sorted(names):
        network = value['networks'][name]
        services[name] = {
            service: bool(configured.get(service, {}).get('enabled') and network.get(service))
            for service in ['dhcp4', 'dns', 'ntp']
        }
    return {'scopes': policies, 'services': services, 'access': intent.access(value)}


def template(value: dict, files: dict) -> dict:
    """Make missing historical inputs and operator observations explicit."""
    config = json.loads(files.get('etc/router-policy-agent/agent-v1.json', '{}'))
    require(config.get('mode') == 'shadow', 'A preview requires the selected shadow revision.')
    admission = projection(value)
    return {
        'schema': 1,
        'config': config,
        'admission': admission,
        'inventory': {
            'previous_image': None,
            'legacy_ldap_placement': None,
            'delegation_rules': None,
            'previously_ignored_groups': None,
            'implicit_restrictions': None,
            'scopes': [
                {
                    'name': name,
                    'before_placement': None,
                    'before_rejection': None,
                    'before_unknown_account': None,
                    'before_disabled_account': None,
                    'before_invalid_assignment': None,
                    'before_outage': None,
                    'before_ordinary_access': None,
                    'supplies_selector': None,
                    'has_cache_proof': None,
                    'distinguishes_rejection_causes': None,
                }
                for name in admission['scopes']
            ],
        },
        'now': None,
        'directory_started_ms': None,
        'records': None,
        'bindings': None,
        'cases': None,
    }
