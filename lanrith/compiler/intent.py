"""Expand concise owner intent into the shared, deterministic configuration model.

This module never reads a reference image, host hardware, or credentials. Private
migration bindings and verified hardware observations enter assembly separately.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress as ip
import re
from typing import TYPE_CHECKING

from lanrith.compiler.dhcp import subnets
from lanrith.contracts.network import wan as allocation
from lanrith.contracts.release.release import ReleaseError, require

if TYPE_CHECKING:
    from collections.abc import Collection, Sequence


NAME = re.compile(r'[a-z][a-z0-9_-]{0,47}\Z')
SERVICE_NAMESPACE = 'lanrith-services'
IPV4 = 4
IPV6 = 6
MIN_NAT64_POOL_PREFIXLEN = 16
MAX_NAT64_POOL_PREFIXLEN = 28
MAX_SUBNET_ID = (1 << 16) - 1
MAX_IPV6_PREFIX = 128
MAX_SERVICE_IPV4_PREFIXLEN = 26
MIN_NAT46_POOL_PREFIXLEN = 16
MAX_NAT46_POOL_PREFIXLEN = 29
MAX_GROUP_DEPTH = 16
MAX_ENDPOINTS = 256
IPNetwork = ip.IPv4Network | ip.IPv6Network
IPAddress = ip.IPv4Address | ip.IPv6Address

SERVICE_OFFSETS = {
    'dns': (10, 0x10),
    'authoritative': (11, 0x11),
    'discovery': (12, 0x12),
    'radius': (30, 0x30),
    'ntp': (40, 0x40),
    'metrics': (50, 0x50),
    'logs': (60, 0x60),
}


def fields(value: object, allowed: Collection[str], required: Collection[str] = ()) -> None:
    """Check that an intent mapping contains only known fields and includes the required ones."""
    require(
        isinstance(value, dict) and set(required) <= set(value) <= set(allowed),
        'Unknown, missing or invalid intent fields.',
    )


def sequence(value: list, maximum: int = 256, minimum: int = 0) -> list:
    """Validate the length of an ordered intent list."""
    require(
        isinstance(value, list) and minimum <= len(value) <= maximum,
        'Invalid or excessive intent list.',
    )
    return value


def named(value: dict, maximum: int = 256) -> dict:
    """Validate the size of a mapping and the syntax of each entry name."""
    require(
        isinstance(value, dict)
        and len(value) <= maximum
        and all(isinstance(key, str) and NAME.fullmatch(key) for key in value),
        'Invalid or excessive named intent entries.',
    )
    return value


def boolean(value: object) -> bool:
    """Read a boolean feature flag from the owner configuration."""
    if not isinstance(value, bool):
        msg = 'Feature flags must be booleans.'
        raise ReleaseError(msg)
    return value


def network(value: str, version: int | None = None, prefixlen: int | None = None) -> IPNetwork:
    """Parse an aligned allocation and check its address family and prefix length."""
    require(isinstance(value, str) and '%' not in value, 'Invalid IP prefix.')
    try:
        result = ip.ip_network(value, strict=True)
    except ValueError:
        msg = 'Invalid aligned IP prefix.'
        raise ReleaseError(msg) from None
    require(
        (version is None or result.version == version)
        and (prefixlen is None or result.prefixlen == prefixlen)
        and not (
            result.is_multicast
            or result.is_loopback
            or result.is_link_local
            or result.network_address.is_unspecified
        ),
        'Invalid IP allocation.',
    )
    return result


def address(value: str, version: int | None = None) -> IPAddress:
    """Parse a unicast address and check its address family."""
    require(isinstance(value, str) and '%' not in value, 'Invalid IP address.')
    try:
        result = ip.ip_address(value)
    except ValueError:
        msg = 'Invalid IP address.'
        raise ReleaseError(msg) from None
    require(
        (version is None or result.version == version)
        and not (result.is_multicast or result.is_loopback or result.is_unspecified),
        'Invalid unicast IP address.',
    )
    return result


def subnet(prefix: str, identifier: int, length: int = 64) -> ip.IPv6Network:
    """Select a subnet by its 16-bit identifier within an IPv6 /48."""
    prefix = network(prefix, 6, 48)
    require(
        type(identifier) is int and 0 <= identifier <= MAX_SUBNET_ID,
        'Invalid IPv6 subnet identifier.',
    )
    return ip.IPv6Network((int(prefix.network_address) | identifier << 64, length))


def disjoint(allocations: Sequence[IPNetwork]) -> None:
    """Reject overlapping allocations within either address family."""
    for index, item in enumerate(allocations):
        require(
            all(
                item.version != other.version or not item.overlaps(other)
                for other in allocations[:index]
            ),
            'Address allocations overlap.',
        )


def _validate_hardware(hardware: dict) -> None:
    require(isinstance(hardware, dict), 'Invalid hardware configuration.')
    if isinstance(hardware.get('watchdog'), str):
        hardware['watchdog'] = {'mode': hardware['watchdog']}
    for interface in named(hardware.get('interfaces', {}), 64).values():
        require(isinstance(interface, dict), 'Invalid hardware interface.')
        require(
            interface.get('owner', 'linux') in ('linux', 'vpp')
            and interface.get('state', 'up') in ('up', 'down'),
            'Invalid interface ownership or state.',
        )
        require(
            interface.get('name') not in ('lr-services', 'lr-host'),
            'Interface name is reserved for core services.',
        )
        if interface.get('owner') == 'vpp':
            require(interface.get('state') == 'down', 'Active VPP transit is not yet qualified.')
            require(
                set(interface.get('match', {})) == {'mac'},
                'VPP ownership needs an exact MAC selector.',
            )


def _prepare_addressing(value: dict) -> str:
    addressing = value.setdefault('addressing', {})
    fields(addressing, {'ula_prefix', 'services'})
    if 'ula_prefix' not in addressing:
        # Stable across recompiles, including hosts without an assembly identity yet.
        seed = value['hardware'].get('machine_id', value['hostname'])
        require(isinstance(seed, str), 'Invalid ULA identity seed.')
        identifier = int.from_bytes(hashlib.sha256(seed.encode()).digest()[:5], 'big')
        addressing['ula_prefix'] = str(ip.IPv6Network(((0xFD << 120) | (identifier << 80), 48)))
    ula = network(addressing['ula_prefix'], 6, 48)
    require(ula.subnet_of(ip.IPv6Network('fd00::/8')), 'ULA must use a locally assigned /48.')
    service_ranges = addressing.setdefault('services', {})
    fields(service_ranges, {'ipv4', 'ipv6'})
    service_ranges.setdefault('ipv4', '10.255.254.0/24')
    service_ranges.setdefault('ipv6', str(subnet(str(ula), 0xFE02)))
    pool4 = network(service_ranges['ipv4'], 4)
    pool6 = network(service_ranges['ipv6'], 6, 64)
    require(
        pool4.prefixlen <= MAX_SERVICE_IPV4_PREFIXLEN and pool4.is_private and pool6.subnet_of(ula),
        'Managed service ranges need private IPv4 capacity and a /64 under the ULA.',
    )
    return str(ula)


def _uplink_address(raw: str) -> ip.IPv4Interface | ip.IPv6Interface:
    require(isinstance(raw, str) and '%' not in raw, 'Invalid uplink address.')
    try:
        return ip.ip_interface(raw)
    except ValueError:
        msg = 'Invalid uplink address.'
        raise ReleaseError(msg) from None


def _static_uplink(uplink: dict, family: int, entry: dict) -> None:
    fields(
        entry,
        {'address', 'gateway'} | ({'downstream_prefix', 'delivery'} if family == IPV6 else set()),
        {'address'} if 'pppoe' in uplink else {'address', 'gateway'},
    )
    require(
        not any(_uplink_address(a).version == family for a in uplink.get('addresses', [])),
        'Duplicate uplink addressing syntax.',
    )
    require(_uplink_address(entry['address']).version == family, 'Uplink address family mismatch.')
    uplink.setdefault('addresses', []).append(entry['address'])
    if 'gateway' in entry:
        address(entry['gateway'], family)
        uplink.setdefault('gateways', []).append(entry['gateway'])
    uplink[f'ipv{family}'] = 'static'

    for option in ('downstream_prefix', 'delivery'):
        if option in entry:
            require(option not in uplink, 'Duplicate downstream prefix or delivery mode.')
            uplink[option] = entry[option]


def _provider_prefix(uplink: dict, raw: str) -> ip.IPv6Network:
    prefix = network(raw, 6)
    require(prefix.subnet_of(allocation.GLOBAL), 'Expected global unicast space.')
    if uplink.get('delivery', 'routed') == 'routed':
        require(
            all(
                not _uplink_address(a).network.overlaps(prefix)
                for a in uplink.get('addresses', [])
                if ':' in a
            ),
            'The routed downstream prefix overlaps the WAN link.',
        )
    return prefix


def _prepare_delegation(uplink: dict) -> None:
    dynamic = 'prefix_delegation' in uplink
    fixed = 'downstream_prefix' in uplink
    require(not (dynamic and fixed), 'Choose either a fixed or a delegated provider prefix.')
    if dynamic or fixed:
        require(uplink.get('ipv6') != 'disabled', 'GUA delegation requires an IPv6 uplink.')
    if fixed:
        _provider_prefix(uplink, uplink['downstream_prefix'])
    if dynamic:
        delegation = uplink['prefix_delegation']
        fields(delegation, {'hint', 'expected_prefix'})
        if 'expected_prefix' in delegation:
            prefix = _provider_prefix(uplink, delegation['expected_prefix'])
            delegation['expected_prefix'] = str(prefix)
            require(
                delegation.setdefault('hint', prefix.prefixlen) == prefix.prefixlen,
                'The delegation hint must match the expected prefix length.',
            )
        if 'hint' in delegation:
            hint = delegation['hint']
            require(type(hint) is int and 1 <= hint <= MAX_IPV6_PREFIX, 'Invalid delegation hint.')
    require(
        'delivery' not in uplink or (fixed and uplink['delivery'] in ('routed', 'on_link')),
        'Invalid downstream delivery mode.',
    )


def _prepare_uplink(uplink: dict) -> None:
    require(isinstance(uplink, dict), 'Invalid uplink.')
    if 'pppoe' in uplink:
        uplink.setdefault('ipv4', 'ipcp')
    sequence(uplink.get('gateways', []))
    for raw in sequence(uplink.get('addresses', [])):
        _uplink_address(raw)
    for family in (4, 6):
        entry = uplink.get(f'ipv{family}')
        if isinstance(entry, dict):
            _static_uplink(uplink, family, entry)
    _prepare_delegation(uplink)

    if 'upload_mbps' in uplink:
        require('upload_shaping' not in uplink, 'Duplicate upload shaping configuration.')
        uplink['upload_shaping'] = {'mbps': uplink.pop('upload_mbps')}
    uplink.setdefault('masquerade', True)
    for entry in sequence(uplink.get('private_services', []), 64):
        require(address(entry).is_private, 'Upstream private service must be a private IP address.')


def _prepare_services(value: dict) -> None:
    services = value.setdefault('services', {})
    require(isinstance(services, dict), 'Invalid services configuration.')
    services.setdefault('ntp', {'enabled': False})
    for feature in ('dns', 'ntp', 'dhcp4'):
        entry = services.setdefault(feature, {})
        require(isinstance(entry, dict), 'Invalid service configuration.')
        entry.setdefault(
            'enabled',
            any('dhcp4' in n for n in value.get('networks', {}).values())
            if feature == 'dhcp4'
            else True,
        )
        boolean(entry['enabled'])


def _lan_ipv6(item: dict, v6: dict, ula: str, uplink: dict) -> None:
    fields(v6, {'subnet_id', 'gua_subnet_id', 'ra', 'gua'}, {'subnet_id'})
    require('ra' not in item and 'gua_subnet_id' not in item, 'Duplicate LAN IPv6 configuration.')
    item['ra'] = boolean(v6.get('ra', True))
    local = subnet(ula, v6['subnet_id'])
    item['addresses'].append(f'{local.network_address + 1}/64')

    provider = 'downstream_prefix' in uplink or 'prefix_delegation' in uplink
    eligible = item.get('role') != 'management' and item.get('forwarding', True)
    if not boolean(v6.get('gua', provider and (eligible or 'prefix_delegation' not in uplink))):
        require('gua_subnet_id' not in v6, 'A provider subnet ID requires GUA addressing.')
        return
    require(provider, 'GUA requires a downstream prefix.')
    identifier = v6.get('gua_subnet_id', v6['subnet_id'])
    if 'prefix_delegation' in uplink:
        item['gua_subnet_id'] = identifier
    else:
        selected = allocation.subnet(network(uplink['downstream_prefix'], 6), identifier)
        require(selected is not None, 'Provider subnet ID does not fit.')
        item['addresses'].append(f'{selected.network_address + 1}/64')


def _prepare_network_addresses(item: dict, ula: str, uplink: dict) -> None:
    require('addresses' not in item, 'Do not combine shorthand and gateway addresses.')
    item['addresses'] = []
    v4 = item.pop('ipv4', None)
    if v4 is not None:
        v4 = {'subnet': v4} if isinstance(v4, str) else v4
        fields(v4, {'subnet', 'address'}, {'subnet'})
        prefix = network(v4['subnet'], 4)
        gateway = address(v4.get('address', str(prefix.network_address + 1)), 4)
        require(
            gateway in prefix and gateway not in (prefix.network_address, prefix.broadcast_address),
            'IPv4 gateway is not a usable subnet address.',
        )
        item['addresses'].append(f'{gateway}/{prefix.prefixlen}')
    v6 = item.pop('ipv6', None)
    if v6 is not None:
        _lan_ipv6(item, v6, ula, uplink)


def _prepare_network_services(item: dict, services: dict, *, management: bool) -> None:
    if management:
        require(
            not item.get('forwarding', False)
            and not item.get('ra', False)
            and not any(item.get(feature, False) for feature in ('dns', 'ntp'))
            and not item.get('dhcp4'),
            'Management networks cannot enable LAN services or forwarding.',
        )
        item.update(forwarding=False, dns=False, ntp=False, ra=False)
    for feature in ('dns', 'ntp'):
        # Global disable is authoritative; a per-network flag can further restrict it.
        enabled = boolean(item.get(feature, not management)) and services[feature]['enabled']
        item[feature] = enabled
    if boolean(item.get('ntp_intercept', False)):
        require(
            item['ntp'] and item.get('forwarding', True) and 'namespace' not in item,
            'NTP interception requires NTP access on a forwarded host LAN.',
        )


def _prepare_dhcp(item: dict, services: dict) -> None:
    dhcp = item['dhcp4']
    fields(dhcp, {'enabled', 'pool', 'pools', 'reservations', 'id'})
    enabled = boolean(dhcp.get('enabled', True)) and services['dhcp4']['enabled']
    if not enabled:
        del item['dhcp4']
    else:
        dhcp.pop('enabled', None)
        if 'pool' in dhcp:
            require('pools' not in dhcp, 'Duplicate DHCP pool syntax.')
            sequence(dhcp['pool'], 2, 2)
            dhcp['pools'] = ['-'.join(dhcp.pop('pool'))]
        subnets.validate_dhcp(dhcp, item['addresses'])


def _prepare_network(item: dict, hardware: dict, services: dict, ula: str, uplink: dict) -> None:
    require(isinstance(item, dict), 'Invalid network.')
    require(item.get('role', 'lan') in ('lan', 'management'), 'Invalid network role.')
    require(
        item.get('name') not in ('lr-services', 'lr-host')
        and item.get('namespace') != 'lanrith-services',
        'Network name or namespace conflicts with managed services.',
    )
    management = item.get('role') == 'management'
    if 'ipv4' in item or 'ipv6' in item:
        _prepare_network_addresses(item, ula, uplink)

    _prepare_network_services(item, services, management=management)
    if 'dhcp4' in item:
        _prepare_dhcp(item, services)

    for entry in sequence(item.get('additional_subnets', []), 32):
        prefix = network(entry)
        require(
            prefix.prefixlen <= (30 if prefix.version == IPV4 else 126),
            'Additional attachment subnet needs room for a gateway and clients.',
        )
        require(
            any(ip.ip_interface(a).version == prefix.version for a in item['addresses']),
            'Additional attachment needs the same address family on its network.',
        )
    require(
        item.get('interface') in hardware.get('interfaces', {})
        and hardware['interfaces'][item['interface']].get('owner', 'linux') == 'linux'
        and hardware['interfaces'][item['interface']].get('state', 'up') == 'up',
        'LAN networks require an active Linux-owned interface.',
    )


def _prepare_extensions(value: dict) -> None:
    entries = value.get('extensions', [])
    if isinstance(entries, list) and any(isinstance(entry, dict) for entry in entries):
        result = []
        seen = set()
        for entry in entries:
            fields(entry, {'id', 'enabled'}, {'id'})
            require(
                isinstance(entry['id'], str) and entry['id'] not in seen,
                'Duplicate extension identity.',
            )
            seen.add(entry['id'])
            if boolean(entry.get('enabled', True)):
                result.append(entry['id'])
        value['extensions'] = result


def prepare(value: dict) -> dict:
    """Copy owner intent and expand shorthand into an idempotent configuration."""
    fields(
        value,
        {
            'schema',
            'hostname',
            'hardware',
            'uplink',
            'networks',
            'access',
            'services',
            'administration',
            'release',
            'extensions',
            'addressing',
            'groups',
            'routing',
            'translation',
            'identity',
            'observability',
            'runtime',
            'credentials',
        },
        {'schema', 'hostname', 'hardware', 'uplink', 'networks', 'administration'},
    )
    value = copy.deepcopy(value)

    hardware = value['hardware']
    _validate_hardware(hardware)
    ula = _prepare_addressing(value)
    uplink = value['uplink']
    _prepare_uplink(uplink)
    _prepare_services(value)

    for item in named(value['networks'], 64).values():
        _prepare_network(item, hardware, value['services'], ula, uplink)
    _validate_delegated_subnets(value)

    # Keep the generated lease identity in the normalized model as well as
    # native Kea/policy output. Canonical owner snapshots can reorder mappings.
    for name, identifier in subnets.dhcp4_ids(value).items():
        value['networks'][name]['dhcp4']['id'] = identifier
    require(
        uplink.get('interface') in hardware.get('interfaces', {})
        and hardware['interfaces'][uplink['interface']].get('owner', 'linux') == 'linux'
        and hardware['interfaces'][uplink['interface']].get('state', 'up') == 'up',
        'The uplink requires an active Linux-owned interface.',
    )

    _prepare_extensions(value)
    return value


def service_subnet_id(value: dict) -> int:
    """Use the stable service ULA subnet ID when the ISP allocation has capacity."""
    service = network(value['addressing']['services']['ipv6'], 6)
    return (int(service.network_address) >> allocation.LAN_BITS) & MAX_SUBNET_ID


def expected_subnet(value: dict, lan: dict) -> ip.IPv6Network | None:
    """Resolve a known DHCPv6-PD scope without declaring a static LAN address."""
    expected = value['uplink'].get('prefix_delegation', {}).get('expected_prefix')
    if expected and 'gua_subnet_id' in lan:
        return allocation.subnet(ip.IPv6Network(expected), lan['gua_subnet_id'])
    return None


def _validate_delegated_subnets(value: dict) -> None:
    uplink = value['uplink']
    # A hint is advisory. The runtime also checks the actual lease before use.
    hint = uplink.get('prefix_delegation', {}).get('hint', 0)
    length = max(hint, allocation.GLOBAL.prefixlen)
    used = {service_subnet_id(value)}
    for lan in value['networks'].values():
        if 'gua_subnet_id' not in lan:
            continue
        identifier = lan['gua_subnet_id']
        require(
            'prefix_delegation' in uplink
            and 'namespace' not in lan
            and lan.get('role') != 'management'
            and lan.get('forwarding', True)
            and any(':' in a for a in lan.get('addresses', [])),
            'Delegated addressing requires DHCPv6-PD and an IPv6 host LAN.',
        )
        require(allocation.fits(length, identifier), 'Delegated subnet ID does not fit.')
        require(identifier not in used, 'Conflicting delegated subnet IDs.')
        used.add(identifier)


def service_networks(value: dict) -> list:
    """Return all managed service ranges, including the mirrored provider subnet."""
    ranges = value['addressing']['services']
    result = [network(ranges['ipv4'], 4), network(ranges['ipv6'], 6)]
    if prefix := value['uplink'].get('downstream_prefix'):
        identifier = service_subnet_id(value)
        if mirror := allocation.subnet(network(prefix, 6), identifier):
            result.append(mirror)
    return result


def service_addresses(value: dict, feature: str) -> list[str]:
    """Apply the service offset to each of the configured address ranges."""
    offset4, offset6 = SERVICE_OFFSETS[feature]
    return [
        str(pool.network_address + (offset4 if pool.version == IPV4 else offset6))
        for pool in service_networks(value)
    ]


def gateway_addresses(network: dict) -> list[str]:
    """Return the primary and additional on-link gateway addresses."""
    return network['addresses'] + [
        str(ip.ip_network(prefix).network_address + 1) + '/' + str(ip.ip_network(prefix).prefixlen)
        for prefix in network.get('additional_subnets', [])
    ]


def uplink_nat(value: dict) -> list:
    """Collect IPv4 source ranges that require translation on the uplink."""
    uplink, networks = value['uplink'], value['networks']
    if uplink.get('ipv4', 'dhcp') == 'disabled' or (
        'masquerade' in uplink and not uplink['masquerade']
    ):
        return []
    selected = networks if uplink.get('masquerade') else value['access'].get('internet', [])
    addresses = [
        str(ip.ip_interface(address).ip)
        for address in uplink.get('addresses', [])
        if isinstance(ip.ip_interface(address), ip.IPv4Interface)
    ]
    result = []
    for key in selected:
        network = networks[key]
        if not network.get('forwarding', True):
            continue
        sources = [
            str(ip.ip_interface(address).network)
            for address in network['addresses']
            if isinstance(ip.ip_interface(address), ip.IPv4Interface)
        ]
        sources += [
            prefix
            for prefix in network.get('routed_prefixes', []) + network.get('additional_subnets', [])
            if isinstance(ip.ip_network(prefix), ip.IPv4Network)
        ]
        if sources:
            result.append(
                {
                    'interface': network['name'],
                    'sources': list(dict.fromkeys(sources)),
                    'addresses': addresses.copy(),
                }
            )
    return result


def translations(value: dict) -> dict:
    """Return independent translator manifests; no manifest grants permission."""
    declarations = value.get('translation', {})
    fields(declarations, {'nat64', 'nat46'})
    result = {}
    ula = value['addressing']['ula_prefix']
    for name, settings in declarations.items():
        fields(
            settings,
            {'enabled', 'internet_pool', 'private_pool', 'retained_allocations'}
            if name == 'nat64'
            else {'enabled', 'pool', 'mappings'},
        )
        enabled = boolean(settings.get('enabled', False))
        if name == 'nat64':
            for label, default, interface, prefix, endpoint in (
                (
                    'internet_pool',
                    '10.255.224.0/20',
                    'nat64',
                    '64:ff9b::/96',
                    str(subnet(ula, 0xFD64).network_address + 1),
                ),
                (
                    'private_pool',
                    '10.255.208.0/20',
                    'nat64-internal',
                    str(subnet(ula, 0xFD65, 96)),
                    str(subnet(ula, 0xFD65).network_address + (0xFFFF << 48) + 1),
                ),
            ):
                pool = network(settings.get(label, default), 4)
                require(
                    pool.is_private
                    and MIN_NAT64_POOL_PREFIXLEN <= pool.prefixlen <= MAX_NAT64_POOL_PREFIXLEN,
                    'Invalid NAT64 source pool.',
                )
                if enabled:
                    result[interface] = {
                        'component': name,
                        'interface': interface,
                        'pool': str(pool),
                        'prefix': prefix,
                        'ipv4': str(pool.network_address + 1),
                        'ipv6': endpoint,
                        'mappings': {},
                    }
        else:
            pool = network(settings.get('pool', '10.255.200.0/24'), 4)
            require(
                pool.is_private
                and MIN_NAT46_POOL_PREFIXLEN <= pool.prefixlen <= MAX_NAT46_POOL_PREFIXLEN,
                'Invalid NAT46 alias pool.',
            )
            mappings = named(settings.get('mappings', {}))
            seen4, seen6 = set(), set()
            for entry in mappings.values():
                fields(entry, {'ipv4', 'ipv6'}, {'ipv4', 'ipv6'})
                a4, a6 = address(entry['ipv4'], 4), address(entry['ipv6'], 6)
                require(
                    a4 in pool
                    and a4
                    not in (pool.network_address, pool.network_address + 1, pool.broadcast_address)
                    and a4 not in seen4
                    and a6 not in seen6
                    and not a6.is_link_local
                    and a6.ipv4_mapped is None,
                    'Duplicate, reserved, or out-of-pool NAT46 mapping.',
                )
                seen4.add(a4)
                seen6.add(a6)
            if enabled:
                require(mappings, 'Enabled NAT46 needs explicit destination mappings.')
                result[name] = {
                    'component': name,
                    'interface': name,
                    'pool': str(pool),
                    'prefix': str(subnet(ula, 0xFD46, 96)),
                    'ipv4': str(pool.network_address + 1),
                    'ipv6': str(subnet(ula, 0xFD46).network_address + (0xFFFF << 48) + 1),
                    'mappings': copy.deepcopy(mappings),
                }
    return result


def _endpoint_addresses(selected: list | str) -> list[str]:
    entries = [selected] if isinstance(selected, str) else sequence(selected, MAX_ENDPOINTS, 1)
    addresses = []
    for raw in entries:
        require(isinstance(raw, str), 'Invalid endpoint address.')
        if '-' in raw:
            require(raw.count('-') == 1, 'Invalid endpoint address range.')
            first, last = (address(a) for a in raw.split('-'))
            require(
                first.version == last.version and first <= last,
                'Invalid endpoint address range.',
            )
            addresses.extend(str(n) for n in ip.summarize_address_range(first, last))
        else:
            try:
                require('%' not in raw, 'Scoped endpoint addresses are not supported.')
                addresses.append(str(ip.ip_network(raw)))
            except ValueError:
                msg = 'Invalid endpoint prefix.'
                raise ReleaseError(msg) from None
    require(len(addresses) <= MAX_ENDPOINTS, 'Expanded endpoint exceeds its address bound.')
    return addresses


def expand(value: dict, selected: dict | list | str, *, stack: tuple[str, ...] = ()) -> list[dict]:
    """Resolve group conjunctions without dropping interface or address scope."""
    groups = named(value.get('groups', {}))
    result = []
    for selector in selected if isinstance(selected, list) else [selected]:
        require(len(stack) <= MAX_GROUP_DEPTH, 'Access group nesting exceeds its bound.')
        if isinstance(selector, str):
            entry = (
                {'network': selector}
                if selector in value['networks'] or selector in ('uplink', 'any')
                else {'addresses': selector}
            )
        else:
            entry = selector
        fields(
            entry,
            {'network', 'interface', 'addresses', 'mac', 'group', 'translation', 'alias_target'},
        )
        special = set(entry) & {'group', 'translation', 'alias_target'}
        require(len(special) <= 1, 'Ambiguous endpoint reference.')
        scope = {k: v for k, v in entry.items() if k not in special}
        if 'group' in entry:
            key = entry['group']
            require(
                isinstance(key, str) and key in groups and key not in stack,
                'Unknown or cyclic access group.',
            )
            for child in expand(value, groups[key], stack=(*stack, key)):
                require(
                    all(k not in child or child[k] == v for k, v in scope.items()),
                    'Group qualifier conflicts with its endpoint scope.',
                )
                result.append({**child, **scope})
        elif 'translation' in entry:
            require(
                set(entry) == {'translation'},
                'Translation selectors cannot override component scope.',
            )
            components = translations(value)
            require(entry['translation'] in ('nat64', 'nat46'), 'Unknown translation component.')
            matches = [c for c in components.values() if c['component'] == entry['translation']]
            require(matches, 'Access references a disabled translation component.')
            key = 'pool' if entry['translation'] == 'nat46' else 'prefix'
            result.extend(
                {'interface': component['interface'], 'addresses': [component[key]]}
                for component in matches
            )
        elif 'alias_target' in entry:
            require('addresses' not in scope, 'An alias target already selects an address.')
            mappings = translations(value).get('nat46', {}).get('mappings', {})
            require(
                isinstance(entry['alias_target'], str) and entry['alias_target'] in mappings,
                'Unknown alias target or disabled NAT46 component.',
            )
            result.append(
                {
                    **scope,
                    'addresses': [str(ip.ip_network(mappings[entry['alias_target']]['ipv6']))],
                }
            )
        else:
            require(scope, 'Empty access selector.')
            if 'addresses' in scope:
                scope['addresses'] = _endpoint_addresses(scope['addresses'])
            result.append(scope)
        require(len(result) <= MAX_ENDPOINTS, 'Expanded group exceeds its endpoint bound.')
    return result


def access(value: dict) -> dict:
    """Expand access declarations into ordered rules with explicit protocols and endpoints."""
    declaration = value.get('access', {})
    if not {'default', 'rules'} & set(declaration):
        fields(declaration, {'internet', 'between_networks'})
        # Shorthand keeps its historical ordering; retain the original owner
        # model because its Internet list also selects IPv4 source NAT.
        rules = [
            {'action': 'allow', 'from': key, 'to': 'uplink'}
            for key in declaration.get('internet', [])
        ]
        rules += [
            {**rule, 'action': 'allow', 'ports': sorted(set(rule['ports']))}
            for rule in declaration.get('between_networks', [])
        ]
        declaration = {'default': 'deny', 'rules': rules}
    fields(declaration, {'default', 'rules', 'delegation_limits'})
    result = {'default': declaration.get('default', 'deny'), 'rules': []}
    for rule in sequence(declaration.get('rules', [])):
        require(isinstance(rule, dict), 'Invalid access rule.')
        for endpoint in ('from', 'to'):
            require(endpoint in rule, 'Missing access endpoint.')
        authorization = rule.get('authorization', 'inherit')
        require(authorization in ('owner', 'directory', 'inherit'), 'Unknown authorization mode.')
        require(
            rule.get('action') == 'allow' or 'authorization' not in rule,
            'Authorization modes apply only to allow rules.',
        )
        protocols = rule.get('protocol', 'any')
        protocols = protocols if isinstance(protocols, list) else [protocols]
        sequence(protocols, 8, 1)
        require(
            all(isinstance(p, str) for p in protocols) and len(set(protocols)) == len(protocols),
            'Invalid or duplicate protocols.',
        )
        sources, destinations = expand(value, rule['from']), expand(value, rule['to'])
        possible = {4, 6}
        for entries in (sources, destinations):
            possible &= set().union(
                *(
                    {ip.ip_network(a).version for a in entry['addresses']}
                    if 'addresses' in entry
                    else {4, 6}
                    for entry in entries
                )
            )
        if not possible and translations(value):
            # The renderer must still prove that a declared mapping supports the
            # cross-family selector. This only keeps ICMP available for that check.
            possible = ({4} if translations(value).get('nat46') else set()) | (
                {6} if translations(value).get('nat64') else set()
            )
        emitted = 0
        for protocol in protocols:
            for native in (
                ('icmp', 'icmpv6') if protocol == 'icmp' and 'family' not in rule else (protocol,)
            ):
                if (
                    protocol == 'icmp'
                    and native in ('icmp', 'icmpv6')
                    and (4 if native == 'icmp' else 6) not in possible
                ):
                    continue
                expanded = {
                    **rule,
                    'from': sources,
                    'to': destinations,
                    'protocol': native,
                    'authorization': authorization,
                }
                if emitted:
                    expanded.pop('name', None)
                result['rules'].append(expanded)
                emitted += 1
        require(emitted, 'Access rule has no supported address family.')
    return result


def tun_access_rules(value: dict) -> list[dict]:
    """Consult fresh directory grants only after all configured rules miss."""
    rules = access(value)['rules']
    policy = value.get('identity', {}).get('policy', {})
    if not policy.get('enabled') or not policy.get('networks'):
        return rules

    managed = expand(value, policy['networks'])
    routed = expand(
        value,
        [key for key, network in value['networks'].items() if network.get('forwarding', True)],
    )

    # Both compilers consume this same suffix. Limit it to routed LAN peers
    # and the transports the directory can grant. WAN access stays explicit.
    for sources, targets in ((routed, managed), (managed, routed)):
        for protocol in ('tcp', 'udp'):
            rules.append(
                {
                    'action': 'allow',
                    'authorization': 'directory',
                    'from': sources,
                    'to': targets,
                    'protocol': protocol,
                }
            )
    return rules


def validate_allocations(value: dict) -> None:
    """Check for conflicting network allocations and unreachable or reserved NAT46 targets."""
    connected = [
        ip.ip_interface(a).network for n in value['networks'].values() for a in n['addresses']
    ]
    additional = [
        network(a) for n in value['networks'].values() for a in n.get('additional_subnets', [])
    ]
    services = service_networks(value)
    components = translations(value)
    interface_names = {n['name'] for n in value['networks'].values()} | {
        n['name'] for n in value['hardware']['interfaces'].values()
    }
    require(
        not set(components) & interface_names,
        'Translator interface name conflicts with a declared attachment.',
    )
    translated = [network(c[key]) for c in components.values() for key in ('pool', 'prefix')]
    # Translator control addresses can be outside their translation prefixes.
    endpoints = [network(c['ipv6']) for c in components.values()]
    disjoint(connected + additional + services + translated + endpoints)
    for a in value['uplink'].get('addresses', []):
        wan = ip.ip_interface(a)
        for candidate in connected + additional + services + translated + endpoints:
            if candidate.version == wan.version and candidate.overlaps(wan.network):
                downstream = value['uplink'].get('downstream_prefix')
                require(
                    candidate.version == IPV6
                    and downstream
                    and candidate.subnet_of(network(downstream))
                    and wan.network == network(downstream)
                    and value['uplink'].get('delivery') == 'on_link'
                    and wan.ip not in candidate
                    and all(
                        address(g) not in candidate
                        for g in value['uplink'].get('gateways', [])
                        if address(g).version == IPV6
                    ),
                    'Internal and uplink allocations overlap.',
                )
    for component in components.values():
        for entry in component['mappings'].values():
            target = address(entry['ipv6'])
            require(
                not any(
                    target in prefix
                    for prefix in services + translated + endpoints
                    if prefix.version == IPV6
                ),
                'NAT46 cannot target generated services or another translator.',
            )
            require(
                all(
                    target != ip.ip_interface(a).ip
                    for n in value['networks'].values()
                    for a in gateway_addresses(n)
                )
                and all(
                    target != ip.ip_interface(a).ip for a in value['uplink'].get('addresses', [])
                ),
                'NAT46 cannot target a router control address.',
            )
            require(
                not any(
                    target in ip.ip_interface(a).network
                    for n in value['networks'].values()
                    if not n.get('forwarding', True)
                    for a in n['addresses']
                    if ':' in a
                ),
                'NAT46 cannot target an isolated management network.',
            )
