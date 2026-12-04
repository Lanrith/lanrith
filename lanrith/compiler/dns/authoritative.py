"""Generate authoritative zones, source-and-key admission and durable seeds."""

import hashlib
import ipaddress as ip

from lanrith.compiler import intent
from lanrith.compiler.credentials import bindings as runtime_bindings
from lanrith.compiler.discovery import discovery
from lanrith.compiler.dns import authoritative_migration
from lanrith.compiler.dns.records import dns_records, zone_owner
from lanrith.compiler.network import selectors
from lanrith.compiler.routing import routing
from lanrith.compiler.snmp import snmp
from lanrith.compiler.validation import MAX_DNS_NAME_LENGTH
from lanrith.contracts.release.release import canonical, require


def settings(value: dict) -> dict:
    """Read the authoritative DNS declaration."""
    return value['services']['dns'].get('authoritative', {})


def active(value: dict) -> bool:
    """Check whether both DNS and its authoritative service are enabled."""
    return value['services']['dns']['enabled'] and settings(value).get('enabled', False)


def writers(value: dict) -> dict:
    """Return the declared update writers when authoritative DNS is active."""
    return settings(value).get('writers', {}) if active(value) else {}


def attached_sources(value: dict, source: str | dict | list) -> list:
    """Resolve the attachment and check that it owns each client address."""
    result = []
    for selector in selectors.endpoints(value, source):
        require(
            set(selector) == {'network', 'addresses'} and selector['network'] in value['networks'],
            'DNS authority access needs explicit addresses and an attachment network.',
        )
        require(
            value['networks'][selector['network']].get('forwarding', True),
            'DNS authority clients cannot attach through management.',
        )
        network = value['networks'][selector['network']]
        owned = [
            ip.ip_interface(a).network
            for a in network['addresses']
            + network.get('additional_subnets', [])
            + network.get('routed_prefixes', [])
            + routing.routed_sources(value, selector['network'])
        ]
        require(
            all(
                any(
                    ip.ip_network(a).version == prefix.version
                    and ip.ip_network(a).subnet_of(prefix)
                    for prefix in owned
                )
                for a in selector['addresses']
            ),
            'DNS authority client is outside its attachment.',
        )
        result.append(selector)
    return result


def qualified_clients(value: dict, sources: list[str | dict | list]) -> list[dict]:
    """Resolve client sources into interface-scoped address ranges."""
    clients = [item for source in sources for item in attached_sources(value, source)]
    # A DNS server sees the source address after host ingress filtering. Overlapping
    # permissions on different interfaces would erase the reader or writer's attachment.
    attachments = {}
    for client in clients:
        scopes = attachments.setdefault(client['network'], [])
        scopes.extend(ip.ip_network(address) for address in client['addresses'])
    local = intent.service_networks(value)
    for network, scopes in attachments.items():
        others = [
            prefix
            for other, prefixes in attachments.items()
            if other != network
            for prefix in prefixes
        ]
        require(
            not any(
                a.overlaps(b) for a in scopes for b in others + local if a.version == b.version
            ),
            'DNS authority clients must have unambiguous external attachments.',
        )
    return clients


def direct_clients(value: dict) -> list:
    """Collect direct query and update clients of the authoritative server."""
    readers = intent.sequence(settings(value).get('direct_readers', []), 64)
    return qualified_clients(
        value, [*readers, *(writer['sources'] for writer in writers(value).values())]
    )


def validate(value: dict) -> None:
    """Validate zone declarations and the access policy for an active authority."""
    resolved = dns_records(value)
    if not active(value):
        return
    configuration = settings(value)
    zones = configuration['zones']
    normalized = [z.lower().rstrip('.') for z in zones]
    require(
        len(set(normalized)) == len(zones) and all(not z.endswith('.') for z in zones),
        'Authoritative zones must be distinct relative DNS names.',
    )
    blocked = [
        name.lower().rstrip('.') for name in value['services']['dns'].get('blocked_domains', [])
    ]
    require(
        not any(
            zone == name or zone.endswith('.' + name) for zone in normalized for name in blocked
        ),
        'An authoritative zone cannot override a blocked domain.',
    )
    direct_clients(value)
    keys = set()
    for writer in writers(value).values():
        require(
            zones[writer['zone']].get('persistent', False),
            'Dynamic DNS writers require a persistent zone.',
        )
        key = writer['key_name'].lower().rstrip('.')
        require(key not in keys, 'DNS writer key names must be unique.')
        keys.add(key)
    for zone, records in resolved.items():
        for label in records:
            zone_owner(label, zone)
        require(
            len({label.lower() for label in records}) == len(records),
            'DNS record labels must be unique ignoring case.',
        )
    records = zone_records(value)
    fixed_addresses(value, records)
    authoritative_migration.managed_rrsets(zones, records)


def service_records(value: dict) -> dict:
    """Generate records for the router's managed services."""
    records = {}
    for name, feature in (
        ('ns1', 'authoritative'),
        ('dns', 'dns'),
        ('ntp', 'ntp'),
        ('metrics', 'metrics'),
    ):
        if feature == 'ntp' and not value['services']['ntp']['enabled']:
            continue
        if feature == 'metrics' and not value.get('observability', {}).get('metrics', {}).get(
            'enabled'
        ):
            continue
        addresses = intent.service_addresses(value, feature)
        records[name] = {'A': addresses[0], 'AAAA': addresses[1]}

    if snmp.active(value):
        records['snmp'] = {'AAAA': snmp.listener(value)}
    return records


def zone_records(value: dict) -> dict:
    """Merge declared zone records with generated service records."""
    records = dns_records(value)
    primary = settings(value)['primary_zone']
    services = service_records(value)
    require(
        not services.keys() & {label.lower() for label in records[primary]},
        'Configured DNS record conflicts with a generated service record.',
    )
    records[primary].update(services)
    for zone, entry in settings(value)['zones'].items():
        if 'discovery_delegation' in entry:
            add_delegation(value, zone, entry, records[zone])
    return records


def fixed_addresses(value: dict, records: dict) -> dict:
    """Resolve fixed address owners once, using the same data as the zone seed."""
    configuration = settings(value)
    result = {}
    for zone, entry in configuration['zones'].items():
        selected = entry.get('fixed_records', [])
        require(
            isinstance(selected, list),
            'Fixed DNS records must be a list of relative address owners.',
        )
        by_owner = {label.lower(): rr for label, rr in records[zone].items()}
        labels = set()
        for label in selected:
            zone_owner(label, zone)
            owner = label.lower()
            require(
                owner in by_owner and owner not in labels and set(by_owner[owner]) <= {'A', 'AAAA'},
                'Fixed DNS records must name distinct address owners in the zone seed.',
            )
            labels.add(owner)
        if zone == configuration['primary_zone']:
            labels.update(service_records(value))
        children = tuple(
            '.' + other.lower() + '.'
            for other in configuration['zones']
            if other.lower().endswith('.' + zone.lower())
        )
        for label in sorted(labels):
            name = zone_owner(label, zone)
            require(
                not ('.' + name).endswith(children),
                'A fixed DNS address must belong to its most specific authoritative zone.',
            )
            if entry.get('persistent'):
                result.setdefault(zone, {})[name] = by_owner[label]
    return result


def add_delegation(value: dict, zone: str, entry: dict, records: dict) -> None:
    """Add the declared delegation and its associated publication records."""
    service = value['services'].get('discovery', {})
    require(
        discovery.active(value)
        and 'configuration' not in service
        and service['domain'].rstrip('.').lower() == zone.lower()
        and not entry.get('persistent'),
        'Discovery delegation needs the matching immutable parent and built-in discovery service.',
    )
    publication = entry['discovery_delegation']
    intent.fields(publication, {'views', 'publish_browse'}, {'views'})
    selected = intent.sequence(publication['views'], 64, 1)
    views, default = discovery.views(value)
    require(
        all(isinstance(v, str) and v in views for v in selected)
        and len(set(selected)) == len(selected),
        'Discovery delegation requires distinct declared views.',
    )
    manifest = discovery.dns_manifest(value)
    ns = manifest['nameservers'][0]
    suffix = '.' + zone.lower() + '.'
    require(
        ns.lower().endswith(suffix) and len(ns) <= MAX_DNS_NAME_LENGTH + 1,
        'Discovery nameserver must fit inside its published parent.',
    )
    target = ns.lower().removesuffix(suffix)
    owners = {name.lower(): name for name in records}
    subzones = [
        name.lower()
        for name in settings(value)['zones']
        if name.lower().endswith('.' + zone.lower())
    ]

    def within(name: str, origin: str) -> bool:
        return name == origin or name.endswith('.' + origin)

    for view in selected:
        cut = view + '.' + zone.lower()
        require(
            len(cut) <= MAX_DNS_NAME_LENGTH
            and not any(within(name, cut) for name in subzones)
            and not any(within(name, view) for name in [*owners, target]),
            'Discovery delegation conflicts with an authoritative zone or parent record.',
        )
        records[view] = {'NS': ns}
    target_name = owners.get(target, target)
    addresses = {'A': [], 'AAAA': []}
    for listener in manifest['listeners']:
        address = listener['host']
        addresses['AAAA' if ':' in address else 'A'].append(address)
    require(
        all(
            answer in addresses.get(kind, [])
            for kind, answer in records.get(target_name, {}).items()
        ),
        'Discovery nameserver record conflicts with its listener addresses.',
    )
    require(
        not any(within(ns.lower().rstrip('.'), child) for child in subzones),
        'Discovery nameserver is below another authoritative zone.',
    )
    records[target_name] = addresses
    if intent.boolean(publication.get('publish_browse', False)):
        for name, targets in discovery.browse_records(zone + '.', selected, default).items():
            owner = name + '.' + zone.lower()
            require(
                len(owner) <= MAX_DNS_NAME_LENGTH
                and name not in owners
                and not any(within(owner, child) for child in subzones),
                'Discovery browse publication conflicts with an authoritative zone or parent '
                'record.',
            )
            records[name] = {'PTR': targets}


def zone_text(value: dict, zone: str, records: dict) -> str:
    """Format a BIND zone from its origin and record data."""
    primary = settings(value)['primary_zone']
    # A content-derived serial changes immutable zones when intent changes.
    # Existing persistent zones retain their own serials and journals.
    serial = int.from_bytes(hashlib.sha256(canonical(records)).digest()[:4], 'big') or 1
    text = (
        f'$ORIGIN {zone}.\n$TTL 300\n'
        f'@ IN SOA ns1.{primary}. hostmaster.{primary}. ({serial} 3600 600 1209600 300)\n'
        f'@ IN NS ns1.{primary}.\n'
    )
    for label, rr in sorted(records.items()):
        for kind, answer in sorted(rr.items()):
            for item in answer if isinstance(answer, list) else [answer]:
                text += f'{label} IN {kind} {item}\n'
    return text


def _server_options(value: dict, *, has_state: bool) -> list[str]:
    endpoints = intent.service_addresses(value, 'authoritative')
    query_sources = sorted(
        {a for client in direct_clients(value) for a in client['addresses']}
        | set(intent.service_addresses(value, 'dns'))
    )
    directory = '/var/cache/bind' if has_state else '/run/named'
    return [
        'options {',
        f' directory "{directory}";',
        ' pid-file "/run/named/named.pid";',
        ' recursion no;',
        ' dnssec-validation no;',
        ' notify no;',
        ' empty-zones-enable no;',
        ' allow-transfer { none; };',
        ' listen-on { ' + endpoints[0] + '; };',
        ' listen-on-v6 { ' + ' '.join(a + ';' for a in endpoints[1:]) + ' };',
        ' allow-query { ' + ' '.join(a + ';' for a in query_sources) + ' };',
        ' version none;',
        ' hostname none;',
        ' server-id none;',
        '};',
        'controls {};',
    ]


def _delegation_cuts(zones: dict) -> dict[str, list[str]]:
    cuts = {}
    persistent = {z for z, e in zones.items() if e.get('persistent')}
    for child in zones:
        parents = [z for z in zones if child.lower().endswith('.' + z.lower())]
        if parents:
            parent = max(parents, key=len)
            if parent in persistent:
                cuts.setdefault(parent, []).append(child.lower() + '.')
    return cuts


def _publisher_grants(zone: str, publishers: list[dict]) -> list[str]:
    lines = []
    for writer in publishers:
        key = writer['key_name']
        if 'grants' not in writer:
            lines.append(f'  grant "{key}" zonesub ANY;')
        for grant in writer.get('grants', []):
            rule = 'name' if 'name' in grant else 'subdomain'
            owner = grant.get('name', grant.get('subtree'))
            name = zone + '.' if owner == '@' else owner + '.' + zone + '.'
            lines.append(f'  grant "{key}" {rule} {name} ' + ' '.join(grant['types']) + ';')
    return lines


def _writer_acls(value: dict, lines: list[str]) -> dict[str, str]:
    if writers(value):
        lines.append('include "/run/lanrith-dns/keys.conf";')
    credentials = {}
    for index, writer in enumerate(writers(value).values()):
        addresses = [a for s in attached_sources(value, writer['sources']) for a in s['addresses']]
        # BIND nested ACL negative matches continue in the outer list. This
        # conjunction admits a writer only with its own source AND TSIG key.
        lines.append(
            f'acl "writer-{index}" {{ !{{ !{{ '
            + ' '.join(a + ';' for a in addresses)
            + f' }}; any; }}; key "{writer["key_name"]}"; }};'
        )
        credentials[writer['key_name']] = writer['credential']
    return credentials


def render(value: dict) -> dict[str, str]:
    """Generate BIND configuration, zones and update policies for authoritative DNS."""
    if not active(value):
        return {}

    configuration = settings(value)
    has_state = any(zone.get('persistent') for zone in configuration['zones'].values())
    lines = _server_options(value, has_state=has_state)

    credentials = _writer_acls(value, lines)
    seeds = []
    files = {}
    records = zone_records(value)
    plan = authoritative_migration.managed_rrsets(configuration['zones'], records)
    fixed = fixed_addresses(value, records)
    cuts = _delegation_cuts(configuration['zones'])

    if writers(value):
        # A signed publisher must pass its own source ACL before any zone
        # can evaluate its update-policy. Unsigned readers use allow-query.
        match = [f'"writer-{i}";' for i in range(len(writers(value)))]
        match += [f'!key "{key}";' for key in credentials]
        lines += ['view "authority" {', ' match-clients { ' + ' '.join(match) + ' any; };']
    for zone, entry in configuration['zones'].items():
        seed = 'usr/share/lanrith/zones/db.' + zone
        files[seed] = zone_text(value, zone, records[zone])
        persistent = entry.get('persistent', False)
        target = '/var/cache/bind/db.' + zone if persistent else '/' + seed
        if persistent:
            seeds.append({'source': '/' + seed, 'target': target})
        publishers = [
            w
            for w in writers(value).values()
            if w['zone'] == zone and ('grants' not in w or w['grants'])
        ]
        transfers = [
            f'"writer-{i}";'
            for i, w in enumerate(writers(value).values())
            if w['zone'] == zone and w.get('zone_transfer', False)
        ]
        lines += [f'zone "{zone}" {{ type primary; file "{target}";']
        if publishers:
            lines.append(' update-policy {')
            lines.extend(
                authoritative_migration.publisher_denials(
                    zone, plan.get(zone, []), fixed.get(zone, {}), cuts.get(zone, [])
                )
            )
            lines.extend(_publisher_grants(zone, publishers))
            lines.append(' };')
        else:
            lines.append(' allow-update { none; };')
        lines += [
            ' allow-transfer { ' + (' '.join(transfers) if transfers else 'none;') + ' };',
            '};',
        ]
    if writers(value):
        lines.append('};')
    if plan or fixed or cuts:
        files.update(
            authoritative_migration.render(plan, fixed, cuts, configuration['primary_zone'])
        )
    files['etc/bind/named.conf'] = '\n'.join(lines) + '\n'
    files['usr/share/lanrith/authoritative.json'] = canonical(
        {'schema': 1, 'seeds': seeds, 'credentials': credentials}
    ).decode()
    files['usr/lib/systemd/system/lanrith-dns-state.service'] = (
        '[Unit]\nDescription=Prepare authoritative DNS state without replacing journals\n'
        'Before=named.service\nAfter=var.mount\nRequiresMountsFor=/var/cache/bind\n'
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nGroup=bind\nUMask=0027\n'
        'RuntimeDirectory=lanrith-dns\nRuntimeDirectoryMode=0750\n'
        'ProtectSystem=strict\nReadWritePaths=/var/cache/bind\nProtectHome=yes\nPrivateTmp=yes\n'
        'NoNewPrivileges=yes\nRestrictAddressFamilies=AF_UNIX\n'
        + ''.join(
            f'LoadCredential={name}:{runtime_bindings.credential_path(value, name)}\n'
            for name in sorted(set(credentials.values()))
        )
        + 'ExecStart=/usr/bin/python3 /usr/lib/lanrith/lanrith/dns_runtime.py\n'
    )
    files['etc/systemd/system/named.service.d/60-lanrith-services.conf'] = (
        '[Unit]\nRequires=lanrith-services.service lanrith-dns-state.service\n'
        'After=lanrith-services.service lanrith-dns-state.service\n'
        'BindsTo=lanrith-services.service nftables.service lanrith-dns-state.service\n'
        # The command channel is intentionally disabled by controls {} above.
        # Use named's native signals instead of the package's rndc commands.
        '[Service]\nExecStop=\nExecReload=\nExecReload=/usr/bin/kill -HUP $MAINPID\n'
        'KillSignal=SIGTERM\nNetworkNamespacePath=/run/netns/' + intent.SERVICE_NAMESPACE + '\n'
        'User=bind\nGroup=bind\nNoNewPrivileges=yes\n'
        'CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n'
        'ProtectSystem=strict\nProtectHome=yes\nReadWritePaths=/run/named\n'
        + ('ReadWritePaths=/var/cache/bind\n' if has_state else '')
    )
    return files


def resolver_path(value: dict) -> tuple:
    """Select the source and destination addresses for authoritative queries."""
    # Select a locally usable stub transport under the resolver's upstream-family policy.
    ipv4_only = (
        value['uplink'].get('ipv6') == 'disabled' and value['uplink'].get('ipv4') != 'disabled'
    )
    index = 0 if ipv4_only else 1
    return intent.service_addresses(value, 'dns')[index], intent.service_addresses(
        value, 'authoritative'
    )[index]


def resolver_zones(value: dict) -> tuple:
    """Build Unbound server directives and stub zones for authoritative data."""
    if not active(value):
        return '', ''
    _, target = resolver_path(value)
    server = ''.join(
        f'  local-zone: "{zone}." transparent\n  domain-insecure: "{zone}."\n'
        for zone in settings(value)['zones']
    )
    stubs = ''.join(
        f'stub-zone:\n  name: "{zone}."\n  stub-addr: {target}\n  stub-first: no\n'
        for zone in settings(value)['zones']
    )
    return server, stubs
