"""Compile controlled LAN discovery, authoritative views and publication paths."""

from __future__ import annotations

import ipaddress as ip
import re
from typing import TYPE_CHECKING

from lanrith.compiler import intent
from lanrith.compiler.credentials import bindings
from lanrith.compiler.dns import authoritative, dns64
from lanrith.compiler.firewall.sets import values
from lanrith.compiler.network import selectors
from lanrith.compiler.routing import routing
from lanrith.compiler.translation import translation
from lanrith.compiler.validation import domain, enabled, integer
from lanrith.contracts.release.release import ReleaseError, canonical, require

if TYPE_CHECKING:
    from collections.abc import Collection, Iterable


MAX_DNS_LABEL = 63
MAX_DNS_WIRE_NAME = 255
MAX_LOCAL_CLIENTS = 64
MAX_SOURCE_PREFIXES = 128
MAX_REVERSE_PREFIXES_PER_VIEW = 8
MAX_DNS_VIEWS = 12
MAX_LINK_FAMILIES = 12
MAX_BROWSE_WATCHES = 512

COLLECTOR = 'discovery-bridge-collector'
PUBLISHER = 'discovery-bridge-publisher'
DNS_USER = 'discovery-bridge-dns'
NATIVE_SOCKET = '/run/discovery-bridge-native/query.sock'


def validate(value: dict) -> None:
    """Validate Avahi clients, discovery domains, publishers and views."""
    discovery = value['services'].get('discovery', {})
    clients = discovery.get('local_clients', {})
    require(
        isinstance(clients, dict)
        and len(clients) <= MAX_LOCAL_CLIENTS
        and all(
            isinstance(name, str)
            and bindings.ACCOUNT.fullmatch(name)
            and name
            not in ('root', 'avahi', 'discovery-bridge-collector', 'discovery-bridge-publisher')
            and role in ('status', 'browse', 'publish')
            for name, role in clients.items()
        ),
        'Local Avahi clients require distinct Unix accounts and a status, browse or publish role.',
    )
    scoped = 'sharing' in discovery
    if scoped:
        require(
            'configuration' not in discovery, 'Sharing requires the built-in discovery service.'
        )
        integer(discovery.get('revision', 1), 1, (1 << 64) - 1)
    else:
        require(
            'workload_readers' not in discovery and 'revision' not in discovery,
            'Readers and policy revisions need explicit sharing.',
        )

    if 'configuration' not in discovery:
        intent.fields(
            discovery,
            {
                'enabled',
                'domain',
                'alias_prefix',
                'networks',
                'additional_sources',
                'browse',
                'external_publishers',
                'sharing',
                'workload_readers',
                'revision',
                'exclude',
                'views',
                'default_view',
                'direct_readers',
                'local_clients',
            },
        )
        if enabled(discovery):
            require(
                value['services']['dns']['enabled'],
                'Discovery DNS requires the generated DNS service.',
            )
            domain(discovery.get('domain'))
            require(
                isinstance(discovery.get('alias_prefix'), str)
                and re.fullmatch(r'[a-z][a-z0-9-]{0,7}', discovery['alias_prefix']),
                'Invalid discovery alias prefix.',
            )
            for key in intent.sequence(discovery.get('networks'), 64, 1):
                selectors.selected_network(value, key)
        for source in intent.sequence(discovery.get('additional_sources', []), 64):
            resolved = selectors.endpoints(value, source)
            require(
                all(
                    set(item) == {'network', 'addresses'}
                    and item['network'] in discovery.get('networks', [])
                    for item in resolved
                ),
                'Discovery additional sources require explicit selected LAN attachments.',
            )
        for browse in intent.sequence(discovery.get('browse', []), 64):
            require(
                isinstance(browse, str)
                and re.fullmatch(r'_[a-zA-Z0-9_-]{1,62}\._(?:tcp|udp)', browse),
                'Invalid discovery browse type.',
            )
        for prefix in intent.sequence(discovery.get('exclude', []), 64):
            intent.network(prefix)
        views = intent.named(discovery.get('views', {}), 64)
        require(
            all(key in discovery.get('networks', []) for key in views.values())
            and (
                'default_view' not in discovery
                or discovery['default_view'] in (views or discovery.get('networks', []))
            ),
            'Invalid discovery views.',
        )
        _validate_peers(value, discovery)


def _validate_peers(value: dict, settings: dict) -> None:
    scoped = 'sharing' in settings
    fields = {'network', 'clients', 'addresses'}
    if scoped:
        fields.add('fingerprint')
    for publisher in intent.named(
        settings.get('external_publishers', {}), 1 if scoped else 64
    ).values():
        intent.fields(publisher, fields, fields)
        selectors.selected_network(value, publisher['network'])
        selectors.endpoints(value, publisher['clients'])
        selectors.endpoints(value, publisher['addresses'])
    if not scoped:
        return

    fields = {'network', 'clients', 'fingerprint'}
    for reader in intent.named(settings.get('workload_readers', {}), 1).values():
        intent.fields(reader, fields, fields)
        selectors.selected_network(value, reader['network'])
        selectors.endpoints(value, reader['clients'])

    paths = _grants(settings)
    _peers(value, paths)
    require(
        not settings.get('direct_readers') or any(r['to'] == 'dns' for r in paths),
        'Direct readers require a discovery DNS grant.',
    )


def _filters(rule: dict) -> dict:
    hosts_only = intent.boolean(rule.get('hosts_only', False))
    if 'services' in rule:
        require(not hosts_only, 'Conflicting discovery filters.')
        for name in intent.sequence(rule['services'], 128, 1):
            require(
                isinstance(name, str) and re.fullmatch(r'_[a-zA-Z0-9_-]{1,62}\._(?:tcp|udp)', name),
                'Invalid service filter.',
            )

    for name in intent.sequence(rule.get('deny', []), 128):
        require(isinstance(name, str) and '\\' not in name, 'Invalid discovery exclusion.')
        labels = name.removesuffix('.').split('.')
        if labels[-1].lower() != 'local':
            labels.append('local')
        lengths = [len(label.encode()) for label in labels]
        require(
            all(1 <= size <= MAX_DNS_LABEL for size in lengths)
            and sum(lengths) + len(labels) < MAX_DNS_WIRE_NAME,
            'Invalid discovery exclusion.',
        )
    for port in intent.sequence(rule.get('deny_ports', []), 128):
        integer(port, 1, 65535)

    families = intent.sequence(rule.get('endpoints', ['v4', 'v6']), 2, 1)
    require(
        all(family in ('v4', 'v6') for family in families) and len(families) == len(set(families)),
        'Invalid endpoint families.',
    )
    result = {**rule, 'endpoints': families}
    if 'deny' in rule:
        result['deny'] = [name.removesuffix('.') for name in rule['deny']]
    if 'deny_addresses' in rule:
        result['deny_addresses'] = [
            str(intent.network(address)) for address in intent.sequence(rule['deny_addresses'], 128)
        ]
    return result


def _grants(settings: dict) -> list[dict]:
    networks = set(settings.get('networks', []))
    readers = set(settings.get('workload_readers', {}))
    producers = set(settings.get('external_publishers', {}))
    require(
        len(networks | readers | producers | {'dns'})
        == len(settings.get('networks', [])) + len(readers) + len(producers) + 1,
        'Discovery identities must be distinct.',
    )
    paths = set()
    result = []
    for rule in intent.sequence(settings['sharing'], 512):
        intent.fields(
            rule,
            {
                'from',
                'to',
                'services',
                'endpoints',
                'deny',
                'deny_ports',
                'deny_addresses',
                'hosts_only',
            },
            {'from', 'to'},
        )
        source, destination = rule['from'], rule['to']
        require(
            isinstance(source, str)
            and isinstance(destination, str)
            and source in networks | producers
            and destination in networks | readers | {'dns'}
            and source != destination
            and (source, destination) not in paths,
            'Invalid discovery path.',
        )
        paths.add((source, destination))
        if source in producers:
            require(
                destination != 'dns' and 'services' in rule, 'Require explicit producer services.'
            )
        if destination == 'dns':
            require(
                not settings.get('views') or source in settings['views'].values(),
                'Missing discovery zone.',
            )
        result.append(_filters(rule))
    return result


def _peers(value: dict, paths: list[dict]) -> list[dict]:
    settings = value['services']['discovery']
    result = []
    for field, writer, port in (
        ('workload_readers', False, 9443),
        ('external_publishers', True, 9444),
    ):
        for name, peer in settings.get(field, {}).items():
            require(
                isinstance(peer['fingerprint'], str)
                and re.fullmatch('[a-fA-F0-9]{64}', peer['fingerprint']),
                'Missing discovery peer fingerprint.',
            )
            require(
                any(rule['from' if writer else 'to'] == name for rule in paths),
                'Discovery peer needs an explicit grant.',
            )

            resolved = _listener(value, peer)
            host = ip.ip_address(resolved['host'])
            address = f'[{host}]:{port}' if host.version == intent.IPV6 else f'{host}:{port}'
            result.append(
                {
                    'scope': name,
                    'writer': writer,
                    'listen': address,
                    'clients': resolved['clients'],
                    'fingerprint': peer['fingerprint'].lower(),
                    'tls': {
                        key: f'/etc/discovery-bridge/tls/{key}.pem'
                        for key in ('ca', 'certificate', 'key')
                    },
                }
            )

    require(
        len({p['fingerprint'] for p in result}) == len(result),
        'Reader and producer credentials must differ.',
    )
    return result


def _scoped_manifest(value: dict, sources: dict, excluded: list, browse: list[str]) -> dict:
    settings = value['services']['discovery']
    dns = dns_manifest(value) if dns_active(value) else None
    zones = {item['source']: item for item in dns['links']} if dns else {}
    links = []
    for key, network in selected(value):
        interface = network['name']
        link = {
            'id': key,
            'interface': interface,
            'prefixes': sources[interface],
            'families': sorted({f'v{ip.ip_network(n).version}' for n in sources[interface]}),
            'exclude': [str(n) for n in excluded],
        }
        if interface in zones:
            view = zones[interface]
            link.update(
                zone=view['host_domain'], reverse=[reverse_zone(p) for p in view['prefixes']]
            )
        links.append(link)

    producer = _publisher(value)
    prefixes = [ip.ip_network(prefix) for group in sources.values() for prefix in group]
    if producer:
        require(
            0 < len(producer['sources']) <= MAX_SOURCE_PREFIXES,
            'A discovery producer requires between 1 and 128 source prefixes.',
        )
        prefixes.extend(ip.ip_network(prefix) for prefix in producer['sources'])
    require(
        all(network.prefixlen > 0 for network in prefixes)
        and not any(a.overlaps(b) for i, a in enumerate(prefixes) for b in prefixes[i + 1 :]),
        'Discovery requires distinct native and producer prefixes.',
    )

    manifest = {
        'revision': settings.get('revision', 1),
        'links': links,
        'browse': browse,
        'sharing': _grants(settings),
        'workloads': list(settings.get('workload_readers', {})),
        'producers': [{'id': producer['name'], 'prefixes': producer['sources']}]
        if producer
        else [],
    }
    if manifest['workloads'] or producer:
        manifest['peers'] = '/etc/discovery-bridge/peers.json'
    if dns:
        bindings = []
        for listener in dns['listeners']:
            host = ip.ip_address(listener['host'])
            bindings.append(f'[{host}]:53' if host.version == intent.IPV6 else f'{host}:53')

        manifest['dns'] = [
            {
                'id': 'dns',
                'listen': bindings[0],
                'also_listen': bindings[1:],
                'clients': dns['clients'],
                'ns': dns['nameservers'][0],
            }
        ]
    return manifest


def _prefix_key(value: str) -> tuple[int, int, int]:
    network = ip.ip_network(value)
    return network.version, int(network.network_address), network.prefixlen


def active(value: dict) -> bool:
    """Check whether the owner enabled service discovery."""
    return value['services'].get('discovery', {}).get('enabled', False)


def dns_active(value: dict) -> bool:
    """Serve discovery DNS only for explicitly granted sources in scoped mode."""
    if not active(value):
        return False
    settings = value['services']['discovery']
    return 'sharing' not in settings or any(rule['to'] == 'dns' for rule in _grants(settings))


def _native_prefixes(network: dict, *, additional: bool = True) -> list:
    result = [str(ip.ip_interface(address).network) for address in network['addresses']]
    if additional:
        result += network.get('additional_subnets', [])
    return list(dict.fromkeys(result))


def _additional(value: dict, key: str) -> list[intent.IPNetwork]:
    return [
        ip.ip_network(prefix)
        for selector in value['services']['discovery'].get('additional_sources', [])
        for item in selectors.endpoints(value, selector)
        if item.get('network') == key
        for prefix in item['addresses']
    ]


def _survivors(
    prefix: intent.IPNetwork, excluded: Iterable[intent.IPNetwork]
) -> list[intent.IPNetwork]:
    remaining = [prefix]
    for cut in excluded:
        if not prefix.overlaps(cut):
            continue
        remaining = [
            part
            for item in remaining
            if not item.subnet_of(cut)
            for part in (item.address_exclude(cut) if cut.subnet_of(item) else [item])
        ]
    return remaining


def _outermost(prefixes: Iterable[intent.IPNetwork]) -> list[intent.IPNetwork]:
    roots = []
    for prefix in sorted(
        set(prefixes), key=lambda p: (p.version, p.prefixlen, int(p.network_address))
    ):
        if not any(prefix.subnet_of(other) for other in roots if prefix.version == other.version):
            roots.append(prefix)
    return roots


def _source_ranges(
    value: dict, key: str, excluded: Collection[intent.IPNetwork]
) -> tuple[list[intent.IPNetwork], list[intent.IPNetwork]]:
    configured = [
        ip.ip_network(raw) for raw in _native_prefixes(value['networks'][key], additional=False)
    ]
    additional = _additional(value, key)
    declared = []
    for prefix in dict.fromkeys(configured + additional):
        if _survivors(prefix, excluded):
            declared.append(prefix)
        elif prefix in additional:
            covers = ', '.join(str(item) for item in excluded if prefix.overlaps(item))
            message = (
                f'Discovery additional source {prefix} on {key} is wholly excluded by {covers}.'
            )
            raise ReleaseError(message)
    # IPv4 network and broadcast checks use the original subnet boundaries.
    # Native query selection and the firewall use their surviving CIDRs.
    require(declared, f'Discovery link {key} has no surviving source prefix.')
    effective = [part for prefix in _outermost(declared) for part in _survivors(prefix, excluded)]
    require(
        len(declared) <= MAX_SOURCE_PREFIXES and len(effective) <= MAX_SOURCE_PREFIXES,
        f'Discovery link {key} exceeds 128 effective source prefixes.',
    )
    return declared, effective


def _exclusions(value: dict) -> list:
    return [ip.ip_network(raw) for raw in _forbidden(value, _publisher(value))]


def _view_prefixes(value: dict, key: str) -> list:
    # These DNS delegations contain only source-qualified records from the collector.
    # Keep a containing delegation when an interior address is excluded.
    declared, _ = _source_ranges(value, key, _exclusions(value))
    aligned = []
    for prefix in _outermost(declared):
        width = 8 if prefix.version == intent.IPV4 else 4
        extra_bits = -prefix.prefixlen % width
        require(
            len(aligned) + (1 << extra_bits) <= MAX_REVERSE_PREFIXES_PER_VIEW,
            f'Discovery DNS view {key} exceeds eight source reverse prefixes.',
        )
        aligned.extend(prefix.subnets(prefixlen_diff=extra_bits))
    return [str(prefix) for prefix in aligned]


def selected(value: dict) -> list:
    """Pair each participating network name with its configuration."""
    settings = value['services']['discovery']
    return [(key, value['networks'][key]) for key in settings['networks']]


def views(value: dict) -> tuple:
    """Return the configured browse views and the default view."""
    settings = value['services']['discovery']
    configured = settings.get('views') or {key: key for key in settings['networks']}
    default = settings.get('default_view', next(iter(configured)))
    if 'sharing' in settings:
        granted = {r['from'] for r in _grants(settings) if r['to'] == 'dns'}
        configured = {name: source for name, source in configured.items() if source in granted}
    return configured, default


def _publisher(value: dict) -> dict | None:
    publishers = value['services']['discovery'].get('external_publishers', {})
    require(
        len(publishers) <= 1,
        'The admitted discovery bridge supports one explicitly named external publisher.',
    )
    if not publishers:
        return None
    name, settings = next(iter(publishers.items()))
    sources = sorted(
        {str(prefix) for prefix in selectors.prefixes(value, settings['addresses'])},
        key=_prefix_key,
    )
    return {'name': name, 'sources': sources, **_listener(value, settings)}


def _listener(value: dict, settings: dict) -> dict:
    clients = sorted(
        {str(prefix) for prefix in selectors.prefixes(value, settings['clients'])},
        key=_prefix_key,
    )
    families = {ip.ip_network(prefix).version for prefix in clients}
    require(len(families) == 1, 'A discovery peer needs one client address family.')
    family = next(iter(families))
    network = value['networks'][settings['network']]
    reachable = [ip.ip_interface(address).network for address in network['addresses']]
    reachable += [ip.ip_network(prefix) for prefix in network.get('additional_subnets', [])]
    reachable += [
        ip.ip_network(prefix) for prefix in routing.routed_sources(value, settings['network'])
    ]
    require(
        all(
            any(
                ip.ip_network(client).version == scope.version
                and ip.ip_network(client).subnet_of(scope)
                for scope in reachable
            )
            for client in clients
        ),
        'Discovery peer clients must use their declared attachment or an admitted routed source.',
    )
    hosts = [
        str(ip.ip_interface(address).ip)
        for address in network['addresses']
        if ip.ip_interface(address).version == family
    ]
    require(hosts, 'A discovery peer needs a gateway address in its client family.')
    return {
        'network': settings['network'],
        'interface': network['name'],
        'host': hosts[0],
        'clients': clients,
    }


def _forbidden(value: dict, publisher: dict | None) -> list:
    settings = value['services']['discovery']
    selected_keys = set(settings['networks'])
    result = list(settings.get('exclude', []))
    for key, network in value['networks'].items():
        if key not in selected_keys and network.get('forwarding', True):
            result += _native_prefixes(network)
    for reader in settings.get('workload_readers', {}).values():
        result.extend(str(prefix) for prefix in selectors.prefixes(value, reader['clients']))
    if publisher:
        result += publisher['clients']
    for component in intent.translations(value).values():
        result += [component['prefix'], component['pool']]
    return list(dict.fromkeys(str(ip.ip_network(prefix)) for prefix in result))


def _translators(value: dict, retained_allocations: dict | None) -> dict | None:
    components = {
        item['interface']: item for item in translation.manifests(value, retained_allocations)
    }
    if 'nat46' not in components or 'nat64-internal' not in components:
        return None
    nat46, nat64 = components['nat46'], components['nat64-internal']
    return {
        'nat64_prefix': nat64['prefix'],
        'nat46_pool': nat46['pool'],
        'reserved': [nat46['ipv4']],
        'ip': ['/usr/sbin/ip'],
        'systemctl': ['/usr/bin/systemctl'],
        'nat46': {
            'interface': nat46['interface'],
            'unit': nat46['unit'],
            'config': nat46['config'],
            'binary': '/usr/lib/lanrith/tayga-internal',
            'ipv4': nat46['ipv4'],
            'ipv6': nat46['ipv6'],
            'prefix': nat46['prefix'],
            'data_directory': '/var/lib/tayga-nat46',
        },
        'nat64': {
            'interface': nat64['interface'],
            'unit': nat64['unit'],
            'config': nat64['config'],
            'binary': '/usr/lib/lanrith/tayga-internal',
            'ipv4': nat64['ipv4'],
            'ipv6': nat64['ipv6'],
            'prefix': nat64['prefix'],
            'data_directory': nat64['state_directory'],
            'dynamic_pool': nat64['pool'],
        },
    }


def router_manifest(value: dict, retained_allocations: dict | None = None) -> dict:
    """Describe the network attachments and policy for the discovery service."""
    settings = value['services']['discovery']
    publisher = _publisher(value)
    excluded = _exclusions(value)
    require(len(excluded) <= MAX_SOURCE_PREFIXES, 'Discovery supports up to 128 excluded prefixes.')
    sources = {
        network['name']: [str(p) for p in _source_ranges(value, key, excluded)[0]]
        for key, network in selected(value)
    }
    browse = sorted({kind.lower() for kind in settings.get('browse', [])})
    pairs = sum(
        len({ip.ip_network(prefix).version for prefix in prefixes}) for prefixes in sources.values()
    )
    require(
        pairs <= MAX_LINK_FAMILIES, 'Discovery supports up to 12 selected interface/family pairs.'
    )
    require(
        pairs * (1 + len(browse)) <= MAX_BROWSE_WATCHES,
        'Discovery configured browse watches exceed the 512 permanent browser budget.',
    )
    if 'sharing' in settings:
        return _scoped_manifest(value, sources, excluded, browse)

    manifest = {
        'enabled': True,
        'interfaces': [
            {
                'interface': network['name'],
                'source': network['name'],
                'families': sorted(
                    {ip.ip_network(prefix).version for prefix in sources[network['name']]}
                ),
            }
            for _, network in selected(value)
        ],
        'sources': sources,
        'forbidden': [str(prefix) for prefix in excluded],
        'alias_prefix': settings['alias_prefix'],
        'state': '/var/lib/discovery-bridge/identities.db',
        'bus_socket': '/run/dbus/system_bus_socket',
        'publisher_socket': '/run/discovery-bridge/publisher.sock',
        'producer_user': COLLECTOR,
        'bootstrap': [{'name': kind + '.local.', 'type': 'PTR'} for kind in browse],
    }
    configured_views, _ = views(value)
    manifest['native'] = {
        'socket': NATIVE_SOCKET,
        'user': DNS_USER,
        'sources': [value['networks'][key]['name'] for key in configured_views.values()],
    }
    if publisher:
        manifest['sources'][publisher['name']] = publisher['sources']
        manifest['gateway'] = {
            'host': publisher['host'],
            'port': 9443,
            'clients': publisher['clients'],
        }
        manifest['publication'] = {
            'host': publisher['host'],
            'port': 9444,
            'clients': publisher['clients'],
            'source': publisher['name'],
        }
    translators = _translators(value, retained_allocations)
    if translators:
        manifest['translators'] = translators
    return manifest


def direct_clients(value: dict) -> list[dict]:
    """Resolve the network scopes of the declared discovery readers."""
    readers = intent.sequence(value['services']['discovery'].get('direct_readers', []), 64)
    return authoritative.qualified_clients(value, readers)


def dns_manifest(value: dict) -> dict:
    """Describe the DNS listeners and views served by discovery."""
    settings = value['services']['discovery']
    configured_views, default = views(value)
    domain = settings['domain'].rstrip('.') + '.'
    # The pinned DNS frontend reserves local. for mDNS and arpa. for reverse mappings.
    require(
        not ('.' + domain.lower()).endswith(('.local.', '.arpa.')),
        'Discovery DNS requires a forward domain outside local. and arpa.',
    )
    require(
        len(configured_views) <= MAX_DNS_VIEWS
        and len(set(configured_views.values())) == len(configured_views),
        'Discovery DNS supports up to 12 views with a distinct collected link for each.',
    )
    if 'sharing' in settings:
        for label in (*configured_views, 'discovery-proxy'):
            child = label + '.' + domain
            require(
                '_' not in child and len(child) + 1 <= MAX_DNS_WIRE_NAME,
                'Invalid scoped discovery zone.',
            )
        require(
            'discovery-proxy' not in configured_views,
            'Discovery nameserver must be outside the delegated zones.',
        )
    links = []
    for name, key in configured_views.items():
        links.append(
            {
                'source': value['networks'][key]['name'],
                'service_domain': name + '.' + domain,
                'host_domain': name + '.' + domain,
                'prefixes': _view_prefixes(value, key),
            }
        )
    reverse_scopes = [ip.ip_network(raw) for link in links for raw in link['prefixes']]
    require(
        not any(
            a.overlaps(b) for i, a in enumerate(reverse_scopes) for b in reverse_scopes[i + 1 :]
        ),
        'Discovery DNS views require distinct source reverse delegations.',
    )
    clients = {str(ip.ip_network(address)) for address in intent.service_addresses(value, 'dns')}
    clients.update(address for client in direct_clients(value) for address in client['addresses'])
    require(
        len(clients) <= MAX_SOURCE_PREFIXES, 'Discovery DNS supports up to 128 client prefixes.'
    )
    return {
        'schema': 1,
        'enabled': True,
        'listeners': [
            {'host': address, 'port': 53}
            for address in intent.service_addresses(value, 'discovery')
        ],
        'clients': sorted(clients, key=_prefix_key),
        'native_socket': NATIVE_SOCKET,
        'collector_user': COLLECTOR,
        'nameservers': ['discovery-proxy.' + domain],
        'mailbox': 'hostmaster.' + '.'.join(domain.split('.')[1:]),
        'default_source': value['networks'][configured_views[default]]['name']
        if default in configured_views
        else None,
        'links': links,
    }


def reverse_zone(prefix: str) -> str:
    """Derive the reverse DNS zone for an aligned prefix."""
    network = ip.ip_network(prefix)
    width = 8 if network.version == intent.IPV4 else 4
    require(
        network.prefixlen % width == 0,
        'Discovery DNS views require octet- or nibble-aligned network prefixes.',
    )
    labels = network.network_address.reverse_pointer.rstrip('.').split('.')
    keep = network.prefixlen // width
    return '.'.join(labels[(4 if network.version == intent.IPV4 else 32) - keep :]) + '.'


def browse_records(domain: str, view_names: Collection[str], default: str) -> dict:
    """Build the DNS-SD records that advertise the configured browse domains."""
    domains = [name + '.' + domain for name in view_names]
    records = {'b._dns-sd._udp': domains}
    if default in view_names:
        records['db._dns-sd._udp'] = [default + '.' + domain]
    records['lb._dns-sd._udp'] = domains
    return records


def resolver_budget(value: dict, *, private: bool = False) -> list:
    """Derive resolver timeout settings from the discovery query budget."""
    # Both DNS64 instances can perform a native AAAA lookup followed by A.
    # The outer budget covers four native windows, with slack at the three boundaries.
    cold_ms = 6000
    margin_ms = 2000
    direct_ms = cold_ms + margin_ms
    chained = dns64.private_active(value) and not private
    upstream_ms = 4 * cold_ms + 3 * margin_ms if chained else direct_ms
    reply_ms = 2 * direct_ms if private else upstream_ms
    # Unbound may shorten the TCP deadline after a fast metadata reply unless
    # this RTT floor matches the 376ms unknown-server threshold.
    return [
        '  infra-cache-min-rtt: 376',
        f'  tcp-auth-query-timeout: {upstream_ms}',
        f'  discard-timeout: {reply_ms}',
    ]


def _browse_zones(value: dict, domain: str, configured_views: dict, default: str) -> list[str]:
    lines = []
    parents = {domain}
    dns = value['services']['dns']
    if dns.get('domain'):
        parents.add(dns['domain'].rstrip('.') + '.')
    authority = dns.get('authoritative', {})
    if authority.get('enabled') and authority.get('primary_zone'):
        parents.add(authority['primary_zone'].rstrip('.') + '.')
    for parent in sorted(parents):
        for owner, names in browse_records(domain, configured_views, default).items():
            name = owner + '.' + parent
            lines.append('  local-zone: "' + name + '" static')
            lines += ['  local-data: "' + name + ' 10 IN PTR ' + target + '"' for target in names]
    return lines


def resolver_configuration(value: dict, *, private: bool = False) -> str:
    """Generate the resolver configuration for the selected discovery views."""
    chained = dns64.private_active(value) and not private
    settings = value['services']['discovery']
    configured_views, default = views(value)
    if not configured_views:
        return ''

    domain = settings['domain'].rstrip('.') + '.'
    lines = ['server:', *resolver_budget(value, private=private)]
    if private:
        lines.append('  qname-minimisation: no')
    else:
        lines.extend(_browse_zones(value, domain, configured_views, default))

    zones = []
    for name, key in configured_views.items():
        child = name + '.' + domain
        zones.append(child)
        if chained:
            lines.append(f'  private-domain: "{child}"')
        for prefix in _view_prefixes(value, key):
            reverse = reverse_zone(prefix)
            zones.append(reverse)
    targets = intent.service_addresses(value, 'discovery')
    for zone in zones:
        lines += [f'  local-zone: "{zone}" transparent', f'  domain-insecure: "{zone}"']
    kind = 'stub' if private else 'forward'
    if chained:
        loop = '::1' if value['uplink'].get('ipv4') == 'disabled' else '127.0.0.1'
        targets = [f'{loop}@{dns64.PORT}']
    for zone in zones:
        lines += [
            kind + '-zone:',
            f'  name: "{zone}"',
            *(f'  {kind}-addr: {target}' for target in targets),
            f'  {kind}-first: no',
            f'  {kind}-tcp-upstream: yes',
        ]
        if private:
            lines.append('  stub-prime: no')
    return '\n'.join(lines) + '\n'


def avahi_bus_policy(value: dict) -> str:
    """Generate D-Bus permissions for the users that interact with Avahi."""
    # Debian includes /etc/dbus-1/system.d after both packages' policies.
    # Restrict method calls at each level with an inherited Avahi grant.
    destination = 'send_destination="org.freedesktop.Avahi" send_type="method_call"'
    deny = f'    <deny {destination}/>'
    lines = [
        '<busconfig>',
        '  <policy context="default">',
        deny,
        '  </policy>',
        '  <policy group="netdev">',
        deny,
        '  </policy>',
    ]
    methods = {
        'status': (),
        'browse': ('Server2.RecordBrowserPrepare', 'RecordBrowser.Start', 'RecordBrowser.Free'),
        'publish': (
            'Server.EntryGroupNew',
            'EntryGroup.AddRecord',
            'EntryGroup.Commit',
            'EntryGroup.Reset',
            'EntryGroup.Free',
        ),
    }
    clients = {
        'root': 'status',
        COLLECTOR: 'browse',
        PUBLISHER: 'publish',
        **value['services']['discovery'].get('local_clients', {}),
    }
    if 'sharing' in value['services']['discovery']:
        methods['browse'] += ('Server.RecordBrowserNew', 'Server.GetVersionString')
        methods['publish'] += ('Server.GetVersionString', 'EntryGroup.GetState')
    for user, role in sorted(clients.items()):
        lines += [f'  <policy user="{user}">', deny]
        for method in ('Server.GetState', *methods[role]):
            interface, member = method.split('.')
            lines.append(
                f'    <allow {destination} send_interface="org.freedesktop.Avahi.{interface}" '
                f'send_member="{member}"/>'
            )
        lines.append('  </policy>')
    return '\n'.join([*lines, '</busconfig>', ''])


def avahi_configuration(value: dict) -> str:
    """Bind Avahi to the interfaces selected for discovery."""
    interfaces = ','.join(network['name'] for _, network in selected(value))
    return (
        '[server]\nuse-ipv4=yes\nuse-ipv6=yes\nenable-dbus=yes\n'
        'ratelimit-interval-usec=1000000\nratelimit-burst=1000\n'
        'entries-per-entry-group-max=4096\nallow-interfaces=' + interfaces + '\n'
        '[wide-area]\nenable-wide-area=no\n[publish]\npublish-addresses=no\n'
        'publish-hinfo=no\npublish-workstation=no\npublish-domain=no\n'
        '[reflector]\nenable-reflector=no\n'
    )


def firewall_rules(value: dict, direction: str) -> list:
    """Return exact local mDNS and external publication admission rules."""
    result = []
    if not active(value):
        return result
    excluded = _exclusions(value)
    for key, network in selected(value):
        _, effective = _source_ranges(value, key, excluded)
        interface = network['name']
        for family, spelling, multicast, ttl in (
            (4, 'ip', '224.0.0.251', 'ttl'),
            (6, 'ip6', 'ff02::fb', 'hoplimit'),
        ):
            sources = [str(prefix) for prefix in effective if prefix.version == family]
            local = [
                str(ip.ip_interface(address).ip)
                for address in intent.gateway_addresses(network)
                if any(
                    ip.ip_interface(address).ip in prefix
                    for prefix in effective
                    if prefix.version == family
                )
            ]
            if not sources:
                continue
            if family == intent.IPV6:
                link_local = [
                    str(prefix) for prefix in _survivors(ip.ip_network('fe80::/10'), excluded)
                ]
                require(
                    len(link_local) <= MAX_SOURCE_PREFIXES,
                    f'Discovery link {key} exceeds 128 IPv6 link-local source prefixes.',
                )
                sources.extend(link_local)
                local.extend(link_local)
            require(local, f'Discovery link {key} needs a surviving IPv{family} local address.')
            if direction == 'input':
                result.append(
                    f'  iifname "{interface}" {spelling} saddr {values(sources)} '
                    f'{spelling} daddr {values([multicast, *local])} {spelling} {ttl} 255 '
                    'udp dport 5353 accept'
                )
                if family == intent.IPV4:
                    result.append(
                        f'  iifname "{interface}" ip daddr 224.0.0.0/4 ip ttl 1 '
                        'ip protocol igmp accept'
                    )
            else:
                result.append(
                    f'  meta skuid {{ "{COLLECTOR}", "avahi" }} oifname "{interface}" '
                    f'{spelling} saddr {values(local)} {spelling} daddr '
                    f'{values([multicast, *sources])} {spelling} {ttl} 255 udp sport 5353 accept'
                )
                # The publisher's raw UDP socket emits multicast announcements and goodbyes.
                link_sources = [
                    str(ip.ip_interface(a).ip)
                    for a in intent.gateway_addresses(network)
                    if ip.ip_interface(a).version == family
                ]
                if family == intent.IPV6:
                    link_sources.append('fe80::/10')
                result.append(
                    f'  meta skuid "{PUBLISHER}" oifname "{interface}" fib saddr type local '
                    f'{spelling} saddr {values(link_sources)} '
                    f'{spelling} daddr {multicast} {spelling} {ttl} 255 '
                    'udp sport 5353 udp dport 5353 accept'
                )
    if direction == 'input':
        result.extend(_listener_rules(value))
    return result


def _listener_rules(value: dict) -> list:
    result = []
    publisher = _publisher(value)
    settings = value['services']['discovery']
    if 'sharing' in settings:
        for peer in _peers(value, _grants(settings)):
            host, port = peer['listen'].rsplit(':', 1)
            host = host.strip('[]')
            spelling = 'ip' if ip.ip_address(host).version == intent.IPV4 else 'ip6'
            field = 'external_publishers' if peer['writer'] else 'workload_readers'
            key = settings[field][peer['scope']]['network']
            interface = value['networks'][key]['name']
            result.append(
                f'  iifname "{interface}" {spelling} saddr {values(peer["clients"])} '
                f'{spelling} daddr {host} tcp dport {port} accept'
            )
        return result
    if publisher:
        family = ip.ip_address(publisher['host']).version
        spelling = 'ip' if family == intent.IPV4 else 'ip6'
        result.append(
            f'  iifname "{publisher["interface"]}" {spelling} saddr {values(publisher["clients"])} '
            f'{spelling} daddr {publisher["host"]} tcp dport {{ 9443, 9444 }} accept'
        )
    return result


def render(value: dict, retained_allocations: dict | None = None) -> dict:
    """Generate the configuration, policy and units needed for discovery."""
    if not active(value):
        return {}
    router = router_manifest(value, retained_allocations)
    interfaces = ' '.join(
        '--interface=' + network['name'] + ':routable' for _, network in selected(value)
    )
    collector_after = ['avahi-daemon.service', 'nftables.service', 'systemd-networkd.service']
    if router.get('translators'):
        collector_after += [router['translators'][name]['unit'] for name in ('nat46', 'nat64')]
    collector = (
        '[Unit]\nRequires=avahi-daemon.service nftables.service systemd-networkd.service\n'
        'After=' + ' '.join(collector_after) + '\nBindsTo=nftables.service\n'
        '[Service]\nExecStartPre=/usr/lib/systemd/systemd-networkd-wait-online '
        + interfaces
        + ' --timeout=90\n'
    )
    files = {
        'etc/discovery-bridge/router.json': canonical(router).decode(),
        'etc/avahi/avahi-daemon.conf': avahi_configuration(value),
        'etc/dbus-1/system.d/lanrith-avahi.conf': avahi_bus_policy(value),
        # Type=dbus orders Avahi against the socket, not the bus daemon.
        # Keep the bus alive until Avahi and its ordered consumers have stopped.
        'etc/systemd/system/avahi-daemon.service.d/60-lanrith.conf': (
            '[Unit]\nRequires=dbus.service\nAfter=dbus.service\n'
        ),
        'etc/systemd/system/discovery-bridge-collector.service.d/60-lanrith.conf': collector,
        'etc/systemd/system/discovery-bridge-publisher.service.d/60-lanrith.conf': (
            '[Unit]\nRequires=avahi-daemon.service nftables.service systemd-networkd.service\n'
            'After=avahi-daemon.service nftables.service systemd-networkd.service\n'
            'BindsTo=nftables.service\n'
        ),
    }
    if router.get('translators', {}).get('nat46'):
        files['usr/lib/tmpfiles.d/80-lanrith-discovery.conf'] = (
            'd /var/lib/tayga-nat46 0750 root root -\n'
        )
    if 'peers' in router:
        peers = _peers(value, router['sharing'])
        files['etc/discovery-bridge/peers.json'] = canonical(peers).decode()

    if dns_active(value):
        dns = router if 'sharing' in router else dns_manifest(value)
        clients = dns['dns'][0]['clients'] if 'sharing' in router else dns['clients']
        files['etc/discovery-bridge/dns.json'] = canonical(dns).decode()
        files['etc/unbound/unbound.conf.d/61-lanrith-discovery.conf'] = resolver_configuration(
            value
        )
        files['etc/systemd/system/discovery-bridge-dns.service.d/60-lanrith.conf'] = (
            '[Unit]\nRequires=lanrith-services.service discovery-bridge-collector.service\n'
            'After=lanrith-services.service discovery-bridge-collector.service\n'
            'BindsTo=lanrith-services.service nftables.service\n[Service]\n'
            'NetworkNamespacePath=/run/netns/lanrith-services\nIPAddressDeny=any\n'
            + ''.join('IPAddressAllow=' + prefix + '\n' for prefix in clients)
        )
    return files
