"""Validate live WAN and delegated prefixes without modifying network state."""

import hashlib
import ipaddress as ip
import json
import time

from lanrith.contracts.network.wan import LEASE_SECONDS, subnet
from lanrith.runtime.metrics import query
from lanrith.runtime.network import wan_runtime

IPV4 = 4
IPV6 = 6
MILLISECOND = 1000


def _dynamic(policy: dict) -> bool:
    return bool(
        policy.get('delegation')
        or policy.get('pppoe')
        or any(policy.get(f'ipv{family}') in {'dhcp', 'ra', 'ipcp'} for family in (IPV4, IPV6))
    )


def observe(config: dict, links: dict, sampled: dict) -> dict | None:
    """Corroborate networkd provenance and lease lifetime against the kernel."""
    policy = config.get('provider', {})
    if not _dynamic(policy):
        return None

    try:
        data = query.command(
            ['/usr/bin/networkctl', 'list', '--json=short'], time.monotonic() + 0.25
        )
        rows = json.loads(data)['Interfaces']
        named = [{'ifname': name, **link} for name, link in links.items()]
        confirmed = wan_runtime.confirmed(rows, named)
        # networkd lifetimes are absolute CLOCK_BOOTTIME microseconds. A
        # nondefault guard must be covered even if it exceeds the WAN lease
        # observer's ordinary ten-second safety window.
        required = max(config.get('withdrawal_ms', 2000), LEASE_SECONDS * MILLISECOND)
        extra = required - LEASE_SECONDS * MILLISECOND
        anchor = (sampled['boot_ms'] + extra) * MILLISECOND
        state = wan_runtime.snapshot(policy, confirmed, [], anchor)
        if state['ifindex'] != links[config['wan']]['ifindex']:
            return {}
    except (OSError, KeyError, TypeError, ValueError, OverflowError, AttributeError):
        return {}
    return state


def external(config: dict, family: int, assigned: set, default: dict) -> bool:
    """Require both a verified address source and the unique live default path."""
    policy = config.get('provider', {})
    current = config.get('observation') or {}
    mode = policy.get(f'ipv{family}', 'static')
    if family == IPV6 and policy.get('delegation') and not current:
        return False
    if mode == 'static':
        expected = {ip.ip_interface(address).ip for address in config['wan_addresses']}
        configured = {address for address in expected if address.version == family}
        return bool(
            configured and configured <= assigned and default.get('gateway') in config['gateway']
        )

    sources = set(map(ip.ip_address, current.get(f'ipv{family}', ())))
    if not sources or not sources <= assigned:
        return False
    if policy.get('pppoe') and mode == 'ipcp':
        return 'gateway' not in default or ip.ip_address(default['gateway']).version == family
    protocols = {'dhcp'} if family == IPV4 else {'ra', 'dhcp'}
    return (
        default.get('protocol') in protocols
        and 'gateway' in default
        and ip.ip_address(default['gateway']).version == family
        and default.get('expires', LEASE_SECONDS) >= config.get('withdrawal_ms', 2000) / MILLISECOND
    )


def resolved(config: dict, links: dict, sampled: dict) -> tuple[dict, list, int]:
    """Resolve each owner-selected /64. Never classify an entire pool as a peer."""
    state = observe(config, links, sampled)
    current = state or {}
    pools = list(map(ip.IPv6Network, current.get('pools', ())))
    delegated = current.get('delegated', {})
    leases = []
    networks = []
    for network in config['topology']['networks']:
        link = network['link']
        prefixes = list(network['prefixes'])
        if 'subnet_id' in network:
            for pool in pools:
                prefix = subnet(pool, network['subnet_id'])
                if prefix and str(prefix) in delegated.get(link['interface'], ()):
                    prefixes.append(str(prefix))
                    leases.append({'network': link['network'], 'pool': str(pool)})
        networks.append(network | {'prefixes': prefixes})

    topology = config['topology'] | {'networks': networks}
    result = config | {'topology': topology, 'observation': state}
    return result, leases, int(state == {})


def incarnation(config: dict, tables: dict) -> int:
    """Fence flows when the selected uplink address or gateway changes."""
    current = config.get('observation') or {}
    routes = [
        (family, row.get('gateway'), row.get('protocol'), row.get('prefsrc'))
        for family, table in tables.items()
        for row in table
        if row.get('dev') == config['wan'] and row.get('dst') == 'default'
    ]
    identity = json.dumps([current.get('generation'), routes, config['wan_addresses']]).encode()
    return int.from_bytes(hashlib.sha256(identity).digest()[:8]) or 1
