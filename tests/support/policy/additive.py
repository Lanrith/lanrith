"""Synthetic owner declarations for the Rust component boundary."""

import json

from lanrith.compiler import render
from lanrith.compiler.policy import admission_review
from tests.support.radius.declarations import declaration, scoped


def site() -> dict:
    """Select an isolated Authentik profile and independently scoped local proxy."""
    value = scoped()
    identity = value['identity']
    identity['directories'] = declaration()['identity']['directories']
    identity['directories']['directory'].update(
        url='ldaps://ldap.example.test',
        addresses=['192.168.10.30'],
        bind_dn='cn=policy-reader,ou=users,dc=example,dc=test',
    )
    identity['additive'] = {
        'schema': 1,
        'generation': 1,
        'mode': 'shadow',
        'directory': 'directory',
        'provider': 'authentik',
        'issuer': 'lab',
        'qualification': 'visibility-lab',
        'mapping': {
            'devices': {
                'scope': 'subtree',
                'class': 'user',
                'dn': 'ou=users,dc=example,dc=test',
            },
            'groups': {
                'scope': 'subtree',
                'class': 'group',
                'dn': 'ou=groups,dc=example,dc=test',
            },
            'id': 'uid',
            'enrollment': {'name': 'lanrithEnrollment', 'value': 'mab'},
            'key': 'macAddress',
            'mac': 'macAddress',
            'active': 'ak-active',
            'members': 'member',
            'backlinks': 'memberOf',
            'policy': 'lanrithPolicy',
        },
    }
    return value


def preview(config: dict) -> dict:
    """Build a synthetic prior-site inventory and one newly reachable camera flow."""
    topology = config['installation']['topology']
    networks = {n['link']['network']: n for n in topology['networks']}
    endpoints = []
    for name, address, mac in [
        ('home', '192.168.10.100', '02:00:00:00:00:10'),
        ('devices', '192.168.22.110', '02:00:00:00:00:22'),
    ]:
        network = networks[name]
        endpoints.append(
            {
                'address': address,
                'location': {
                    'network': {
                        'mac': mac,
                        'link': network['link'],
                        'prefix': network['prefixes'][0],
                    }
                },
            }
        )
    devices = '02:00:00:00:00:22'
    rule = {
        'id': 'camera',
        'direction': 'to_device',
        'protocol': 'tcp',
        'ports': [443],
        'peer': {'network': 'home'},
        'reason': 'monitor',
    }
    inventory = {
        'previous_image': 'a' * 64,
        'legacy_ldap_placement': ['lab'],
        'delegation_rules': ['prior-camera'],
        'previously_ignored_groups': ['camera'],
        'implicit_restrictions': ['enrolled devices'],
        'scopes': [
            {
                'name': p['attachment'],
                'before_unknown_account': 'reject',
                'before_disabled_account': 'reject',
                'before_invalid_assignment': 'reject',
                'before_outage': 'refuse',
                'before_placement': 'legacy',
                'before_ordinary_access': 'local services and owner rules',
                'before_rejection': 'reject',
                'supplies_selector': True,
                'has_cache_proof': True,
                'distinguishes_rejection_causes': True,
            }
            for p in topology['ports']
        ],
    }
    records = {
        'devices': [{'id': 'device', 'key': devices, 'mac': devices, 'active': True}],
        'groups': [
            {
                'id': 'group',
                'members': ['device'],
                'document': {'policy': json.dumps({'schema_version': 3, 'rules': [rule]})},
            }
        ],
    }
    return {
        'schema': 1,
        'inventory': inventory,
        'admission': admission_review.projection(render.normalize(site())),
        'config': config,
        'now': {'utc_ms': 100000, 'boot_ms': 100000},
        'directory_started_ms': 99000,
        'records': records,
        'bindings': [
            {
                'device_key': devices,
                'mac': devices,
                'admission_id': 'synthetic',
                'nas': 'wired-switch',
                'nas_epoch': 'first',
                'session': 'one',
                'attachment': 'camera',
                'generation': 1,
                'endpoint': endpoints[1],
                'observations': [{'observed_ms': 99000, 'valid_until_ms': 150000}] * 4,
            }
        ],
        'cases': [
            {
                'name': 'new-access',
                'flow': {
                    'source': endpoints[0],
                    'destination': endpoints[1],
                    'transport': {'tcp': {'source': 30001, 'destination': 443}},
                },
                'previously_allowed': False,
                'independent': ['unmatched'],
                'translations': [],
                'path_verified': True,
            }
        ],
    }


def enforce(value: dict, plan: dict, digest: str) -> None:
    """Apply only an explicit approval bound to a previous image and owner."""
    value['identity']['additive'].update(
        mode='enforce',
        migration={
            'previous_image': plan['inventory']['previous_image'],
            'approved_owner_revision': plan['config']['installation']['owner_revision'],
            'preview_sha256': digest,
            'preview': plan,
        },
    )
