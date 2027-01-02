"""Compile the versioned Rust reader, attachment and migration contracts."""

import hashlib
import ipaddress
import json
import re

from lanrith.compiler import intent
from lanrith.compiler.directory import directory_config
from lanrith.compiler.firewall import additive as firewall
from lanrith.compiler.firewall import firewall as ruleset
from lanrith.compiler.network import live, uplink
from lanrith.compiler.policy import additive_units, admission_review
from lanrith.compiler.radius import scopes
from lanrith.compiler.translation import translation, tun_policy
from lanrith.compiler.validation import integer, text
from lanrith.contracts.release.release import HEX, canonical, require

REQUIRED = {
    'schema',
    'directory',
    'mode',
    'provider',
    'issuer',
    'qualification',
    'mapping',
    'generation',
}
FIELDS = REQUIRED | {
    'capacity',
    'page_size',
    'nas_interval_ms',
    'timing',
    'migration',
    'nat64_sources',
}
TIMERS = {
    'directory_ms',
    'accounting_ms',
    'lifetime_ms',
    'withdrawal_ms',
    'read_ms',
    'source_lag_ms',
    'installation_ms',
    'clock_error_ms',
    'renewal_margin_ms',
    'timer_error_ms',
}
MAX_IDENTIFIER = 256
MAX_PREVIEW = 32 * 1024 * 1024
SHADOW_RULES = 'usr/lib/lanrith-build/additive-shadow.nft'


def _name(value: str) -> str:
    candidate = text(value, MAX_IDENTIFIER)
    require(
        candidate.strip() == candidate and len(candidate.encode()) <= MAX_IDENTIFIER,
        'Invalid policy identifier.',
    )
    return candidate


def _attribute(value: str) -> None:
    require(
        re.fullmatch('[a-zA-Z][a-zA-Z0-9-]{0,99}', text(value, 100)),
        'Expected a literal LDAP attribute or object class.',
    )


def _mapping(settings: dict, directory: dict) -> None:
    mapping = settings['mapping']
    attributes = {'id', 'key', 'mac', 'active', 'members', 'policy'}
    required = attributes | {'devices', 'groups', 'enrollment'}
    intent.fields(mapping, required | {'backlinks'}, required)
    for key in ('devices', 'groups'):
        base = mapping[key]
        shape = {'dn', 'scope', 'class'}
        intent.fields(base, shape, shape)
        dn = _name(base['dn']).casefold()
        suffix = directory['base_dn'].casefold()
        require(
            (dn == suffix or dn.endswith(',' + suffix)) and base['scope'] in ('one', 'subtree'),
            'LDAP search exceeds its selected base or scope.',
        )
        _attribute(base['class'])
    enrollment = mapping['enrollment']
    intent.fields(enrollment, {'name', 'value'}, {'name', 'value'})
    _attribute(enrollment['name'])
    _name(enrollment['value'])
    for field in attributes | ({'backlinks'} & mapping.keys()):
        _attribute(mapping[field])
    require(
        mapping['id'].casefold() not in ('dn', 'cn')
        and mapping['members'].casefold() != mapping['policy'].casefold(),
        'The directory requires stable identities and separate policy and membership fields.',
    )
    provider = settings['provider']
    require(
        provider in ('authentik', 'microsoft_ad', 'samba_ad'), 'Unsupported directory provider.'
    )
    if provider != 'authentik':
        require(
            mapping['id'].casefold() == 'objectguid'
            and mapping['active'].casefold() == 'useraccountcontrol'
            and 'backlinks' in mapping,
            'AD requires account controls, object GUIDs and backlinks.',
        )


def _reader(settings: dict, directory: dict) -> dict:
    require(
        not {'mapping', 'search_mode'}.intersection(directory),
        'Migrate legacy directory options explicitly to the versioned reader.',
    )
    _mapping(settings, directory)
    endpoint = directory_config.endpoint(directory)
    require(len(endpoint['addresses']) == 1, 'Pin one authoritative replica per policy revision.')
    address = endpoint['addresses'][0]
    host = '[' + address + ']' if ':' in address else address
    timing = settings.get('timing', {})
    return {
        'schema': 1,
        'issuer': _name(settings['issuer']),
        'provider': settings['provider'],
        'endpoint': f'{host}:{endpoint["port"]}',
        'server_name': endpoint['host'],
        'transport': 'ldaps' if endpoint['mode'] == 'ldaps' else 'start_tls',
        'bind_dn': _name(directory['bind_dn']),
        'mapping': settings['mapping'],
        'page_size': settings.get('page_size', 0),
        'timeout_ms': timing.get('read_ms', 10000),
        'replica_lag_ms': timing.get('source_lag_ms', 2000),
        'qualification': _name(settings['qualification']),
    }


def validate(value: dict) -> None:
    """Require an explicit selection independent of the existing policy and proxy."""
    identity = value.get('identity', {})
    settings = identity.get('additive', {})
    intent.fields(settings, FIELDS)
    mode = settings.get('mode', 'disabled')
    require(mode in ('disabled', 'shadow', 'enforce'), 'Unknown policy mode.')
    if mode == 'disabled':
        intent.fields(settings, {'mode', 'schema'})
        integer(settings.get('schema', 1), 1, 1)
        return

    intent.fields(settings, FIELDS, REQUIRED)
    integer(settings['schema'], 1, 1)
    integer(settings['generation'], 1, 2**63 - 1)
    integer(settings.get('capacity', 16384), 1, 16384)
    integer(settings.get('page_size', 0), 0, 1000)
    integer(settings.get('nas_interval_ms', 60000), 1000, 86400000)
    timing = settings.get('timing', {})
    intent.fields(timing, TIMERS)
    for timeout in timing.values():
        integer(timeout, 0, 86400000)
    radius = identity.get('radius', {})
    require(
        not identity.get('policy', {}).get('enabled')
        and radius.get('enabled')
        and 'scopes' in radius['admission'],
        'Select scoped admission and explicitly retire the previous policy configuration.',
    )
    require(
        (mode == 'enforce') == ('migration' in settings),
        'Only enforcement requires a reviewed shadow preview.',
    )
    directory_config.require_enabled(identity.get('directories', {}), settings['directory'])
    _reader(settings, identity['directories'][settings['directory']])
    translation.policy_sources(value)


def _topology(value: dict, generation: int) -> dict:
    networks = []
    for name, network in sorted(value['networks'].items()):
        if (
            'namespace' in network
            or not network.get('forwarding', True)
            or network.get('role') == 'management'
            or (not network.get('addresses') and 'gua_subnet_id' not in network)
        ):
            continue
        parent = value['hardware']['interfaces'][network['interface']]['name']
        networks.append(
            {
                'link': {
                    'network': name,
                    'interface': network['name'],
                    'parent': parent,
                    'routing_domain': 0,
                    'incarnation': generation,
                    'vlan': network.get('vlan', 0),
                },
                'prefixes': sorted(
                    {str(ipaddress.ip_interface(a).network) for a in network.get('addresses', [])}
                ),
                **({'subnet_id': network['gua_subnet_id']} if 'gua_subnet_id' in network else {}),
            }
        )
    names = {n['link']['network'] for n in networks}
    ports = []
    for name, scope in scopes.resolve(value).items():
        require(
            names.issuperset(scope['networks']), 'Admission scope has no verifiable routed network.'
        )
        ports.append(
            {'nas_id': scope['nas'], 'attachment': name, 'networks': sorted(scope['networks'])}
        )
    return {'schema': 1, 'generation': generation, 'networks': networks, 'ports': ports}


def _migration(value: dict, settings: dict, install: dict, files: dict) -> None:
    migration = settings['migration']
    required = {'preview', 'preview_sha256', 'approved_owner_revision', 'previous_image'}
    intent.fields(migration, required, required)
    for key in required - {'preview'}:
        require(HEX.fullmatch(text(migration[key])), 'Invalid migration digest.')
    preview = migration['preview']
    require(
        isinstance(preview, dict)
        and preview.get('config') == {'schema': 1, 'mode': 'shadow', 'installation': install}
        and preview.get('admission') == admission_review.projection(value)
        and migration['approved_owner_revision'] == install['owner_revision']
        and preview.get('inventory', {}).get('previous_image') == migration['previous_image'],
        'Migration approval must match this exact shadow revision and previous image.',
    )
    raw = canonical(preview)
    require(len(raw) <= MAX_PREVIEW, 'Migration preview exceeds the offline checker limit.')
    files['usr/lib/lanrith-build/additive-preview.json'] = raw.decode()
    install['migration'] = {key: migration[key] for key in required - {'preview'}}


def _additional_peers(value: dict, topology: dict, sources: list[str]) -> list:
    """Expose individual peers on secondary on-link subnets, never a new attachment."""
    if not sources:
        return []
    gateways = {}
    local = set()
    for network in topology['networks']:
        name = network['link']['network']
        for address in intent.gateway_addresses(value['networks'][name]):
            gateway = ipaddress.ip_interface(address)
            local.add(gateway.ip)
            gateways[name, gateway.network] = gateway
    peers = []
    for source in sources:
        host = ipaddress.ip_address(source)
        matches = [(name, prefix) for name, prefix in gateways if host in prefix]
        require(
            len(matches) == 1 and host not in local,
            'Each policy NAT64 source needs one forwarding LAN and a non-router address.',
        )
        name, prefix = matches[0]
        if prefix in map(
            ipaddress.ip_network, value['networks'][name].get('additional_subnets', [])
        ):
            peers.append({'network': name, 'gateway': str(gateways[name, prefix]), 'host': source})
    return peers


def _translators(value: dict, retained: dict | None, sources: list[str]) -> list:
    result = []
    for manifest in translation.manifests(value, retained):
        name = manifest['interface']
        pairs = [(entry['ipv4'], entry['ipv6']) for entry in manifest['mappings'].values()]
        if name == 'nat64-internal':
            allocations = manifest['source_allocations']
            reserved = allocations['reserved']
            require(
                reserved.keys() >= set(sources),
                'Each policy NAT64 source needs a reserved private alias.',
            )
            pairs.extend(
                (reserved[host], host) for host in allocations['active'].keys() | set(sources)
            )
        result.append(
            {
                'interface': name,
                'config': manifest['config'],
                'config_sha256': manifest['config_sha256'],
                'routes': manifest['routes'],
                'mappings': [
                    {
                        'kind': manifest['component'],
                        'interface': name,
                        'prefix': manifest['prefix'],
                        'ipv4': v4,
                        'ipv6': v6,
                    }
                    for v4, v6 in sorted(pairs)
                ],
                'dynamic_pool': manifest['component'] == 'nat64',
            }
        )
    return result


def render(value: dict, rules: str, backend: str, retained: dict | None = None) -> dict:
    """Render an inert contract unless the site has selected shadow or enforcement."""
    if value.get('identity', {}).get('additive', {}).get('mode') not in ('shadow', 'enforce'):
        return {}
    require(backend == 'tun', 'The additive fallback needs the supported TUN access compiler.')
    identity = value['identity']
    settings = identity['additive']
    directory = identity['directories'][settings['directory']]
    reader = _reader(settings, directory)
    interfaces = tun_policy.guard_interfaces(value)
    sources = translation.policy_sources(value)
    translators = _translators(value, retained, sources)
    mappings = [row for component in translators for row in component['mappings']]
    extension = firewall.extension(interfaces, mappings)
    topology = _topology(value, settings['generation'])
    peers = _additional_peers(value, topology, sources)
    installation = {
        'issuer': reader['issuer'],
        'directory_authority': hashlib.sha256(
            json.dumps(reader, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
        ).hexdigest(),
        'topology': topology,
        'timing': settings.get('timing', {}),
        'nas_interval_ms': settings.get('nas_interval_ms', 60000),
        'capacity': settings.get('capacity', 16384),
    }
    # Fingerprint the exact proposed enforce program during review.
    # Only the offline image validation namespace ever loads this copy.
    if settings['mode'] == 'shadow':
        projected = value | {'identity': identity | {'additive': settings | {'mode': 'enforce'}}}
        rules = ruleset.render(projected, access_backend=backend, retained_allocations=retained)

    provider = live.manifest(value)
    revision = canonical(
        [
            rules,
            extension,
            installation,
            identity['radius'],
            directory['ca_file'],
            translators,
            provider,
            *([peers] if peers else []),
        ]
    )
    installation['owner_revision'] = hashlib.sha256(revision).hexdigest()
    facts = {
        'schema': 1,
        'interfaces': interfaces,
        'translators': translators,
        **({'additional_peers': peers} if peers else {}),
        'topology': topology,
        'wan': uplink.links(value).logical,
        'provider': provider,
        'withdrawal_ms': installation['timing'].get('withdrawal_ms', 2000),
        'subnets': {
            str(network['dhcp4']['id']): name
            for name, network in value['networks'].items()
            if 'dhcp4' in network and value['services'].get('dhcp4', {}).get('enabled')
        },
        'gateway': value['uplink'].get('gateways', []),
        'wan_addresses': value['uplink'].get('addresses', []),
        'local': [
            address
            for network in value['networks'].values()
            for address in network.get('addresses', [])
        ],
        'ca_file': '/usr/share/lanrith/' + directory['ca_file'],
        'owner_revision': installation['owner_revision'],
    }
    files = additive_units.render(value, settings['mode'], directory)
    if settings['mode'] == 'enforce':
        _migration(value, settings, installation, files)
    else:
        files[SHADOW_RULES] = rules
    config = {'schema': 1, 'mode': settings['mode'], 'installation': installation}
    files.update(
        {
            'etc/router-policy-agent/agent-v1.json': canonical(config).decode(),
            'etc/router-policy-agent/reader-v1.json': canonical(reader).decode(),
            'usr/share/lanrith/policy-evidence-v1.json': canonical(facts).decode(),
            'usr/share/lanrith/policy-v3.nft': extension,
        }
    )
    return files
