"""Read current routing and attachment facts without sending discovery probes."""

import hashlib
import ipaddress as ip
import json
import pwd
import stat
import subprocess
import time
from pathlib import Path

from lanrith.runtime.policy import provider

MAX_OBSERVATION_BYTES = 8 * 1024 * 1024
MAX_PATHS = 4096
IPV4 = 4
FAMILIES = (IPV4, 6)
UNROUTABLE = (
    '0.0.0.0/8',
    '127.0.0.0/8',
    '169.254.0.0/16',
    '224.0.0.0/3',
    '::/128',
    '::1/128',
    '::ffff:0:0/96',
    'fe80::/10',
    'ff00::/8',
)


def now() -> dict:
    """Pair trusted wall-time evidence with a suspend-aware local observation."""
    return {
        'boot_ms': time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000,
        'utc_ms': time.time_ns() // 1_000_000,
    }


def _read(value: bytes) -> list:
    if len(value) > MAX_OBSERVATION_BYTES:
        raise ValueError
    rows = json.loads(value)
    if not isinstance(rows, list):
        raise TypeError
    return rows


def interfaces() -> dict:
    """Read ifindices, current status, VLAN identities and address state together."""
    raw = subprocess.run(
        ['/usr/bin/ip', '-j', '-d', 'address', 'show'],
        capture_output=True,
        timeout=0.25,
        check=True,
    )
    return {row['ifname']: row for row in _read(raw.stdout)}


def neighbours() -> list:
    """Read exact neighbour confirmations without refreshing their lifetimes."""
    raw = subprocess.run(
        ['/usr/bin/ip', '-j', '-s', 'neigh', 'show'], capture_output=True, timeout=0.25, check=True
    )
    return _read(raw.stdout)


def routes() -> dict:
    """Read both address families. Never promote a route from a failed query."""
    ipv4 = subprocess.run(
        ['/usr/bin/ip', '-j', '-4', 'route', 'show', 'table', 'main'],
        capture_output=True,
        timeout=0.25,
        check=True,
    )
    ipv6 = subprocess.run(
        ['/usr/bin/ip', '-j', '-6', 'route', 'show', 'table', 'main'],
        capture_output=True,
        timeout=0.25,
        check=True,
    )
    return {IPV4: _read(ipv4.stdout), 6: _read(ipv6.stdout)}


def _up(row: dict) -> bool:
    return (
        {'UP', 'LOWER_UP'}.issubset(row.get('flags', []))
        and row.get('link_type') == 'ether'
        and 'master' not in row
    )


def verified(topology: dict, links: dict) -> list:
    """Check a VLAN against its live parent and rule out unqualified routing domains."""
    names = []
    for network in topology['networks']:
        link = network['link']
        child = links.get(link['interface'], {})
        parent = links.get(link['parent'], {})
        if not _up(child) or not _up(parent) or link['routing_domain']:
            continue
        if link['interface'] != link['parent']:
            info = child.get('linkinfo', {})
            if (
                info.get('info_kind') != 'vlan'
                or info.get('info_data', {}).get('id') != link['vlan']
                or child.get('link') != link['parent']
            ):
                continue
        elif link['vlan']:
            continue
        names.append(link['network'])
    return names


def _usable(row: dict) -> set:
    return {
        ip.ip_address(entry['local'])
        for entry in row.get('addr_info', [])
        if not any(entry.get(k) for k in ('tentative', 'dadfailed', 'deprecated'))
        and entry.get('valid_life_time', 1)
    }


def _available(config: dict, name: str, row: dict) -> bool:
    if name == config['wan'] and config.get('provider', {}).get('pppoe'):
        return (
            {'UP', 'LOWER_UP'}.issubset(row.get('flags', []))
            and row.get('link_type') == 'ppp'
            and 'master' not in row
        )
    return _up(row)


def _external(config: dict, links: dict, family: int, table: list) -> bool:
    wan = config['wan']
    interface = links.get(wan, {})
    if not _available(config, wan, interface) or wan not in config['interfaces']:
        return False
    assigned = _usable(interface)
    defaults = [row for row in table if row['dst'] == 'default']
    if len(defaults) != 1:
        return False
    route = defaults[0]
    return (
        route.get('dev') == wan
        and route.get('type', 'unicast') == 'unicast'
        and provider.external(config, family, assigned, route)
        and not route.get('flags')
        and 'nexthops' not in route
    )


def difference(network: ip.IPv4Network | ip.IPv6Network, exclude: list) -> list:
    """Subtract whole private routes and aliases without enumerating addresses."""
    pieces = [network]
    for item in exclude:
        if item.version != network.version or not item.overlaps(network):
            continue
        updated = []
        for piece in pieces:
            if item.supernet_of(piece):
                continue
            if item.subnet_of(piece):
                updated.extend(piece.address_exclude(item))
            else:
                updated.append(piece)
        pieces = updated
        if len(pieces) > MAX_PATHS:
            raise ValueError
    return pieces


def _additional_peers(config: dict, links: dict, table: list, names: set, protected: list) -> list:
    """Prove a selected host's exact secondary network and reject intervening routes."""
    peers = config.get('additional_peers', [])
    if not peers:
        return []
    interfaces = {
        row['link']['network']: row['link']['interface'] for row in config['topology']['networks']
    }
    routes = [
        (ip.ip_network(row['dst'], strict=False), row) for row in table if row['dst'] != 'default'
    ]
    local = {
        ip.ip_address(entry['local'])
        for link in links.values()
        for entry in link.get('addr_info', [])
        if 'local' in entry
    }
    selected = []
    for peer in peers:
        gateway = ip.ip_interface(peer['gateway'])
        protected.append(gateway.network)
        if peer['network'] not in names:
            continue
        interface = interfaces[peer['network']]
        host = ip.ip_address(peer['host'])
        matching = [
            (prefix, row)
            for prefix, row in routes
            if prefix.prefixlen >= gateway.network.prefixlen and host in prefix
        ]
        if len(matching) != 1:
            continue
        prefix, route = matching[0]
        if (
            prefix == gateway.network
            and host not in local
            and gateway.ip in _usable(links[interface])
            and route.get('dev') == interface
            and route.get('type', 'unicast') == 'unicast'
            and not route.get('flags')
            and not {'via', 'gateway', 'nexthops', 'nhid', 'encap', 'from'}.intersection(route)
        ):
            selected.append(
                {'interface': interface, 'prefix': str(ip.ip_network(host)), 'class': 'routed'}
            )
    return selected


def _networks(config: dict, links: dict, tables: dict, names: set) -> tuple:
    selected = []
    protected = [ip.ip_network(item) for item in UNROUTABLE]
    protected.extend(ip.ip_interface(a).network for a in config['local'])
    for family in FAMILIES:
        protected.extend(
            ip.ip_network(route['dst'], strict=False)
            for route in tables[family]
            if route['dst'] != 'default'
        )
    selected.extend(_additional_peers(config, links, tables[6], names, protected))
    for network in config['topology']['networks']:
        name = network['link']['network']
        if name not in names:
            continue
        interface = network['link']['interface']
        assigned = _usable(links[interface])
        for prefix in map(ip.ip_network, network['prefixes']):
            direct = [row for row in tables[prefix.version] if row['dst'] == str(prefix)]
            if (
                len(direct) != 1
                or direct[0].get('dev') != interface
                or direct[0].get('gateway')
                or not any(address in prefix for address in assigned)
            ):
                continue
            narrower = [
                n
                for n in protected
                if n.version == prefix.version and n != prefix and n.subnet_of(prefix)
            ]
            selected.extend(
                {'interface': interface, 'prefix': str(piece), 'class': {'network': name}}
                for piece in difference(prefix, narrower)
            )
    return selected, protected


def _tunnel(item: dict, link: dict, tables: dict) -> bool:
    name = item['interface']
    if (
        name not in {'nat64', 'nat64-internal', 'nat46'}
        or not {'UP', 'LOWER_UP'}.issubset(link.get('flags', []))
        or link.get('linkinfo', {}).get('info_kind') != 'tun'
        or 'master' in link
    ):
        return False

    uid = pwd.getpwnam('lanrith-' + name).pw_uid
    if (Path('/sys/class/net') / name / 'owner').read_text().strip() != str(uid):
        return False
    path = Path(item['config'])
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid
        or info.st_mode & 0o022
        or info.st_size > MAX_OBSERVATION_BYTES
        or hashlib.sha256(path.read_bytes()).hexdigest() != item['config_sha256']
    ):
        return False

    for network in map(ip.ip_network, item['routes']):
        rows = [
            row
            for row in tables[network.version]
            if row['dst'] != 'default'
            and ip.ip_network(row['dst'], strict=False).subnet_of(network)
        ]
        if (
            len(rows) != 1
            or rows[0]['dev'] != name
            or rows[0].get('gateway')
            or ip.ip_network(rows[0]['dst'], strict=False) != network
        ):
            return False
    return True


def _mappings(config: dict, links: dict, tables: dict) -> tuple:
    mappings = []
    unsupported = 0
    for item in config.get('translators', []):
        link = links.get(item['interface'], {})
        try:
            valid = _tunnel(item, link, tables)
        except (KeyError, OSError, ValueError):
            valid = False
        if valid:
            mappings.extend(row | {'index': link['ifindex']} for row in item['mappings'])
        # TAYGA's opportunistic pool is not an authenticated one-to-one
        # allocation. Keep it out of additional policy, even when it routes.
        if item['dynamic_pool'] or not valid or not item['mappings']:
            unsupported += 1
    return mappings, unsupported


def projection(config: dict, links: dict, tables: dict, names: set, sampled: dict) -> dict:
    """Classify a peer only on an independently verified active path."""
    if sum(len(rows) for rows in tables.values()) > MAX_PATHS:
        raise ValueError
    config, leases, missing_provider = provider.resolved(config, links, sampled)
    topology = config['topology']
    generation = topology['generation']
    current = {
        name: {'index': links[name]['ifindex'], 'incarnation': generation}
        for name in config['interfaces']
        if name in links and _available(config, name, links[name])
    }
    selected, protected = _networks(config, links, tables, names)
    if config['wan'] in current:
        current[config['wan']]['incarnation'] = provider.incarnation(config, tables)
    reserved = [ip.ip_network(n) for n in (config.get('observation') or {}).get('pools', [])]
    for translator in config.get('translators', []):
        reserved.extend(map(ip.ip_network, translator['routes']))
        reserved.extend(ip.ip_network(row['prefix']) for row in translator['mappings'])
    protected.extend(set(reserved))
    online = False
    for family in FAMILIES:
        if not _external(config, links, family, tables[family]):
            continue
        online = True
        entire = ip.ip_network('0.0.0.0/0' if family == IPV4 else '::/0')
        for piece in difference(entire, protected):
            selected.append({'interface': config['wan'], 'prefix': str(piece), 'class': 'internet'})
    if len(selected) > MAX_PATHS:
        raise ValueError
    mappings, unsupported = _mappings(config, links, tables)
    identity = json.dumps([current, selected, online, mappings, leases], sort_keys=True).encode()
    return {
        'schema': 1,
        'topology_generation': generation,
        'generation': int.from_bytes(hashlib.sha256(identity).digest()[:8]) or 1,
        'sampled': sampled,
        'interfaces': current,
        'routes': selected,
        'mappings': mappings,
        'delegations': leases,
        'wan_online': online,
        'unsupported_paths': len(topology['networks'])
        - len(names)
        + unsupported
        + missing_provider,
    }


def boot() -> str:
    """Read the current kernel epoch from the local proc mount."""
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()
