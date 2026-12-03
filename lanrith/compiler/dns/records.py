"""Resolve authoritative zone records and validate update grants."""

import ipaddress as ip

from lanrith.compiler import intent
from lanrith.compiler.credentials import bindings
from lanrith.compiler.network import selectors
from lanrith.compiler.validation import MAX_DNS_NAME_LENGTH, domain, enabled
from lanrith.contracts.release.release import require

MAX_ZONES = 64


def zone_owner(label: str, zone: str) -> str:
    """Return an absolute lowercase owner for a relative label or the apex."""
    if label == '@':
        return zone.lower() + '.'
    domain(label)
    require(
        not label.endswith('.') and len(label + '.' + zone) <= MAX_DNS_NAME_LENGTH,
        'Zone records must use relative in-zone labels.',
    )
    return (label + '.' + zone + '.').lower()


def _record_answer(value: dict, kind: str, entry: str | dict) -> str:
    if kind == 'CNAME':
        domain(entry)
        require(entry.endswith('.'), 'CNAME target must be absolute.')
        return entry

    family = 4 if kind == 'A' else 6
    if not isinstance(entry, dict):
        return str(intent.address(entry, family))

    intent.fields(entry, {'alias', 'network'})
    require(len(entry) == 1, 'Ambiguous DNS address reference.')
    if 'alias' in entry:
        maps = intent.translations(value).get('nat46', {}).get('mappings', {})
        require(
            isinstance(entry['alias'], str) and entry['alias'] in maps,
            'DNS references unknown alias or disabled NAT46.',
        )
        return maps[entry['alias']]['ipv' + str(family)]

    network = entry['network']
    require(
        isinstance(network, str) and network in value['networks'],
        'DNS references an unknown network.',
    )
    addresses = [
        address.ip
        for raw in value['networks'][network]['addresses']
        if (address := ip.ip_interface(raw)).version == family
    ]
    require(len(addresses) == 1, 'DNS network reference needs one unambiguous address.')
    return str(addresses[0])


def _resolve_zone(value: dict, zone: str, settings: dict) -> dict:
    domain(zone)
    intent.fields(
        settings,
        {
            'persistent',
            'records',
            'records_from',
            'fixed_records',
            'managed_rrsets',
            'discovery_delegation',
        },
    )
    intent.boolean(settings.get('persistent', False))
    records = settings.get('records', {})
    require(isinstance(records, dict), 'Invalid DNS records.')
    resolved = {}
    for label, rr in records.items():
        zone_owner(label, zone)
        intent.fields(rr, {'A', 'AAAA', 'CNAME'})
        require(
            rr and not ('CNAME' in rr and (len(rr) != 1 or label == '@')),
            'CNAME conflicts with address records or zone apex authority.',
        )
        resolved[label] = {kind: _record_answer(value, kind, entry) for kind, entry in rr.items()}
    for source in intent.sequence(settings.get('records_from', []), 64):
        intent.fields(source, {'bgp_peers', 'suffix'}, {'bgp_peers', 'suffix'})
        domain(source['suffix'])
        bgp = value.get('routing', {}).get('bgp', {})
        require(
            enabled(bgp) and source['bgp_peers'] in bgp.get('peer_groups', {}),
            'DNS references disabled or unknown BGP peers.',
        )
        for name, target in bgp['peer_groups'][source['bgp_peers']].get('peers', {}).items():
            label = name + '.' + source['suffix']
            require(
                label not in resolved, 'Generated DNS record conflicts with an explicit record.'
            )
            resolved[label] = {
                'AAAA' if isinstance(intent.address(target), ip.IPv6Address) else 'A': target
            }
    return resolved


def _validate_grant(grant: dict, zone: str) -> None:
    intent.fields(grant, {'name', 'subtree', 'types'}, {'types'})
    require(('name' in grant) != ('subtree' in grant), 'DNS grant requires one name or subtree.')
    owner = grant.get('name', grant.get('subtree'))
    if owner != '@':
        domain(owner)
        require(
            not owner.endswith('.') and len(owner + '.' + zone) <= MAX_DNS_NAME_LENGTH,
            'DNS grant requires an in-zone relative owner.',
        )
    kinds = intent.sequence(grant['types'], 16, 1)
    require(
        all(
            kind
            in (
                'A',
                'AAAA',
                'CAA',
                'CNAME',
                'HTTPS',
                'MX',
                'NAPTR',
                'NS',
                'PTR',
                'SRV',
                'SVCB',
                'TLSA',
                'TXT',
            )
            for kind in kinds
        )
        and len(set(kinds)) == len(kinds),
        'Invalid or duplicate DNS grant type.',
    )


def _validate_writer(value: dict, writer: dict, zones: dict, *, active: bool) -> None:
    intent.fields(
        writer,
        {'zone', 'sources', 'key_name', 'credential', 'zone_transfer', 'grants'},
        {'zone', 'sources', 'key_name', 'credential'},
    )
    require(writer['zone'] in zones, 'DNS writer references an undeclared zone.')
    grants = writer.get('grants', [])
    require(isinstance(grants, list), 'DNS writer grants must be a list.')
    require(
        not active or 'grants' not in writer or grants or writer.get('zone_transfer') is True,
        'DNS writer needs grants or transfer access.',
    )
    for grant in grants:
        _validate_grant(grant, writer['zone'])
    selectors.endpoints(value, writer['sources'])
    domain(writer['key_name'])
    require(not writer['key_name'].endswith('..'), 'Invalid DNS writer key name.')
    bindings.validate_reference(writer['credential'])
    intent.boolean(writer.get('zone_transfer', False))


def dns_records(value: dict) -> dict:
    """Resolve address references once, sharing aliases with packet translation."""
    dns = value['services']['dns']
    authoritative = dns.get('authoritative', {})
    intent.fields(authoritative, {'enabled', 'primary_zone', 'writers', 'direct_readers', 'zones'})
    active = enabled(authoritative) and dns['enabled']
    if active:
        domain(authoritative.get('primary_zone'))
    zones = authoritative.get('zones', {})
    require(isinstance(zones, dict) and len(zones) <= MAX_ZONES, 'Invalid authoritative zones.')
    if active:
        require(authoritative['primary_zone'] in zones, 'Primary zone is not declared.')

    result = {zone: _resolve_zone(value, zone, settings) for zone, settings in zones.items()}
    for writer in intent.named(authoritative.get('writers', {}), 64).values():
        _validate_writer(value, writer, zones, active=active)
    return result
