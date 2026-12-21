"""Reconcile networkd lease evidence with kernel links, addresses and default routes."""

from __future__ import annotations

import hashlib
import ipaddress as ip
import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING

from lanrith.contracts.network.wan import GLOBAL, LAN_BITS, LEASE_SECONDS, SCHEMA, subnet
from lanrith.runtime.metrics import query

if TYPE_CHECKING:
    from collections.abc import Iterator

MANIFEST = Path('/usr/share/lanrith/wan.json')
RUNTIME = Path('/run/lanrith-wan')
STATE = RUNTIME / 'state.json'
NETWORKD = Path('/run/systemd/network')
IPV4 = 4
IPV6 = 6
SECOND = 1_000_000
REFRESH_SECONDS = 3
MAX_POOLS = 8


def _now() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000


def _command(*argv: str) -> str:
    return query.command(argv, time.monotonic() + 2)


def _kernel_addresses(link: dict) -> set[str]:
    return {
        info['local']
        for info in link.get('addr_info', [])
        if info['scope'] == 'global'
        and not any(info.get(flag) for flag in ('tentative', 'dadfailed', 'deprecated'))
        and info.get('preferred_life_time', LEASE_SECONDS) >= LEASE_SECONDS
        and info.get('valid_life_time', LEASE_SECONDS) >= LEASE_SECONDS
    }


def confirmed(links: list[dict], kernel: list[dict]) -> dict[str, dict]:
    """Join matching, live kernel links to configured networkd addresses."""
    devices = {entry['ifname']: entry for entry in kernel}
    result = {}
    for link in links:
        device = devices.get(link['Name'])
        if (
            device is None
            or device['ifindex'] != link['Index']
            or not {'UP', 'LOWER_UP'} <= set(device['flags'])
            or link.get('CarrierState') != 'carrier'
        ):
            continue
        observed = _kernel_addresses(device)
        result[link['Name']] = {
            **link,
            'Addresses': [
                entry
                for entry in link.get('Addresses', [])
                if entry.get('ConfigState') == 'configured'
                and str(ip.ip_address(bytes(entry['Address']))) in observed
            ],
        }
    return result


def _live(entry: dict, deadline: int) -> bool:
    return all(
        entry.get(key, deadline) >= deadline
        for key in ('ValidLifetimeUSec', 'PreferredLifetimeUSec')
    )


def _wan_addresses(policy: dict, wan: dict, deadline: int) -> Iterator:
    for entry in wan.get('Addresses', []):
        address = ip.ip_address(bytes(entry['Address']))
        mode = policy[f'ipv{address.version}']
        source = entry.get('ConfigSource')
        if not _live(entry, deadline) or address.is_multicast or address.is_unspecified:
            continue
        if (
            (
                mode == 'static'
                and str(address) in policy['static']
                and (
                    source == 'static'
                    or (policy['pppoe'] and address.version == IPV4 and source == 'foreign')
                )
            )
            or (mode == 'dhcp' and source == f'DHCPv{address.version}')
            or (mode == 'ra' and source == 'NDisc')
            or (mode == 'ipcp' and wan.get('Type') == 'ppp' and source == 'foreign')
        ):
            yield ip.ip_interface((address, entry['PrefixLength']))


def _pools(policy: dict, wan: dict, deadline: int) -> list[ip.IPv6Network]:
    if not policy['delegation']:
        return []
    reserved = [ip.IPv6Network(prefix) for prefix in policy['reserved']]
    reserved.extend(
        ip.IPv6Network((bytes(a['Address']), a['PrefixLength']), strict=False)
        for a in wan.get('Addresses', [])
        if a['Family'] == socket.AF_INET6
    )
    leases = wan.get('DHCPv6Client', {}).get('Prefixes', [])
    expected = policy.get('expected_prefix')
    if expected and len(leases) != 1:
        return []

    pools = []
    for lease in leases:
        if 'PreferredLifetimeUSec' not in lease or 'ValidLifetimeUSec' not in lease:
            return []
        if not _live(lease, deadline):
            continue

        pool = ip.IPv6Network((bytes(lease['Prefix']), lease['PrefixLength']))
        # networkd's Announce switch covers the entire interface. A second
        # acceptable lease cannot make an overlapping one safe to advertise.
        if (
            not pool.subnet_of(GLOBAL)
            or (expected and str(pool) != expected)
            or len(pools) >= MAX_POOLS
            or any(pool.overlaps(p) for p in (*reserved, *pools))
        ):
            return []
        pools.append(pool)
    return sorted(pools)


def _delegated(policy: dict, links: dict, pools: list, deadline: int) -> dict:
    result = {}
    for lan in policy['lans'].values():
        if lan['id'] is None:
            continue
        link = links.get(lan['interface'], {})
        confirmed = {
            ip.IPv6Address(bytes(a['Address']))
            for a in link.get('Addresses', [])
            if a.get('ConfigSource') == 'DHCP-PD'
            and a['PrefixLength'] == LAN_BITS
            and _live(a, deadline)
        }
        prefixes = [
            str(network)
            for pool in pools
            if (network := subnet(pool, lan['id'])) and network.network_address + 1 in confirmed
        ]
        if prefixes:
            result[lan['interface']] = prefixes

    return result


def _services(policy: dict, pools: list, delegated: dict, wan6: list[str]) -> tuple[dict, dict]:
    addresses = {}
    for pool in pools:
        if network := subnet(pool, policy['service_id']):
            addresses = {
                local: str(network.network_address + offset)
                for local, offset in policy['services'].items()
            }
            return addresses, {provider: local for local, provider in addresses.items()}

    # A small delegation may provide the only globally routed address on the router.
    gateways = sorted(
        str(ip.IPv6Network(prefix).network_address + 1)
        for prefixes in delegated.values()
        for prefix in prefixes
    )
    sources = [a for a in wan6 if ip.IPv6Address(a) in GLOBAL] or gateways
    if sources:
        addresses = dict.fromkeys(policy['services'], sources[0])
    return addresses, {}


def snapshot(policy: dict, links: dict, defaults: list[int], now: int) -> dict:
    """Use only assigned addresses from a current, non-overlapping lease on the selected link."""
    deadline = now + LEASE_SECONDS * SECOND
    wan = links.get(policy['interface'], {})
    if policy['pppoe'] and wan.get('Type') != 'ppp':
        wan = {}

    addresses = list(_wan_addresses(policy, wan, deadline))
    pools = _pools(policy, wan, deadline)
    delegated = _delegated(policy, links, pools, deadline)
    wan6 = sorted(str(a.ip) for a in addresses if a.version == IPV6)
    outbound, inbound = (
        _services(policy, pools, delegated, wan6) if policy['delegation'] else ({}, {})
    )
    data = {
        'schema_version': SCHEMA,
        'interface': policy['interface'],
        'ifindex': wan.get('Index', 0),
        'ipv4': sorted(str(a.ip) for a in addresses if a.version == IPV4),
        'ipv6': wan6,
        'defaults': sorted(defaults) if wan else [],
        'pools': list(map(str, pools)),
        'delegated': delegated,
        'service_sources': outbound,
        'service_targets': inbound,
    }
    encoded = json.dumps(data, sort_keys=True, separators=(',', ':')).encode()
    generation = hashlib.sha256(encoded).hexdigest()
    return {**data, 'generation': generation, 'expires_boottime_us': deadline}


def _defaults(name: str) -> list[int]:
    defaults = []
    for family in (4, 6):
        rows = json.loads(_command('/usr/sbin/ip', '-j', f'-{family}', 'route', 'show', 'default'))
        if any(
            row.get('dev') == name
            and row.get('dst') == 'default'
            and row.get('type', 'unicast') == 'unicast'
            and 'linkdown' not in row.get('flags', [])
            and row.get('expires', LEASE_SECONDS) >= LEASE_SECONDS
            for row in rows
        ):
            defaults.append(family)
    return defaults


def observe(policy: dict) -> dict:
    """Cross-check networkd's address provenance against the current kernel view."""
    data = json.loads(_command('/usr/bin/networkctl', 'list', '--json=short'))
    kernel = json.loads(_command('/usr/sbin/ip', '-j', 'address', 'show'))
    links = confirmed(data['Interfaces'], kernel)
    return snapshot(policy, links, _defaults(policy['interface']), _now())


def _replace_set(name: str, elements: list[str]) -> list[str]:
    target = f'inet lanrith {name}'
    commands = [f'flush set {target}']
    if elements:
        commands.append(f'add element {target} {{ {", ".join(elements)} }}')
    return commands


def _replace_map(name: str, values: dict[str, str]) -> list[str]:
    target = f'inet lanrith {name}'
    commands = [f'flush map {target}']
    if values:
        entries = ', '.join(f'{key} : {value}' for key, value in sorted(values.items()))
        commands.append(f'add element {target} {{ {entries} }}')
    return commands


def transaction(policy: dict, state: dict) -> str:
    """Replace only compiler-declared, timed nftables elements in one atomic batch."""
    lines = []
    if policy['policy']:
        for family in (IPV4, IPV6):
            sources = set(state[f'ipv{family}'])
            if family == IPV6:
                sources.update(state['service_sources'].values())
            lines.extend(
                _replace_set(
                    f'wan_nat{family}', sorted(sources) if family in state['defaults'] else []
                )
            )
    if not policy['delegation']:
        return '\n'.join([*lines, ''])

    lines.extend(_replace_set('wan_pd_owned', state['pools']))
    for lan in policy['lans'].values():
        if lan['set']:
            prefixes = state['delegated'].get(lan['interface'], [])
            lines.extend(_replace_set(lan['set'], prefixes))
    if policy['services']:
        lines.extend(_replace_map('wan_pd_in', state['service_targets']))
        sources = state['service_sources'] if IPV6 in state['defaults'] else {}
        lines.extend(_replace_map('wan_pd_out', sources))

    return '\n'.join(lines) + '\n'


def advertised(policy: dict, state: dict) -> set[str]:
    """Keep default router lifetime at zero until the LAN and upstream route are usable."""
    if IPV6 not in state['defaults']:
        return set()
    return {
        key
        for key, lan in policy['lans'].items()
        if lan['advertise'] and (lan['id'] is None or lan['interface'] in state['delegated'])
    }


def _advertise(policy: dict, state: dict) -> None:
    enabled = advertised(policy, state)
    changed = False
    for key, lan in policy['lans'].items():
        if not (lan['advertise'] or lan['announce']):
            continue
        fragment = NETWORKD / f'40-{key}.network.d/70-lanrith-wan.conf'
        contents = ''
        if lan['announce'] and lan['interface'] in state['delegated']:
            contents += '[DHCPPrefixDelegation]\nAnnounce=yes\n'
        if key in enabled:
            contents += '[IPv6SendRA]\nRouterLifetimeSec=1800\n'

        if contents and (not fragment.exists() or fragment.read_text() != contents):
            temporary = fragment.with_suffix('.new')
            temporary.write_text(contents)
            temporary.replace(fragment)
            changed = True
        elif not contents and fragment.exists():
            fragment.unlink()
            changed = True
    if changed:
        _command('/usr/bin/networkctl', 'reload')


def _owned(state: dict) -> set[str]:
    return {
        *state['ipv4'],
        *state['ipv6'],
        *state['service_targets'],
        *state['service_sources'].values(),
        *(prefix for prefixes in state['delegated'].values() for prefix in prefixes),
    }


def _retire(previous: dict, state: dict) -> None:
    expired = _owned(previous)
    if previous['ifindex'] == state['ifindex']:
        expired -= _owned(state)
        for family in set(previous['defaults']) - set(state['defaults']):
            expired.update(previous[f'ipv{family}'])
            if family == IPV6:
                expired.update(previous['service_sources'].values())

    commands = []
    for address in sorted(expired):
        family = 'ipv6' if ':' in address else 'ipv4'
        # Native client prefixes appear in the original tuple. conntrack
        # accepts CIDRs only there. Exact NAT addresses can occur in either tuple.
        fields = ['--orig-src', '--orig-dst']
        if '/' not in address:
            fields.extend(['--reply-src', '--reply-dst'])
        commands.extend(f'-D -f {family} {field} {address}\n' for field in fields)

    if commands:
        # Batch deletion treats an empty match as success. Never enumerate a
        # potentially large live connection table into the observer process.
        batch = RUNTIME / 'retire.conntrack'
        batch.write_text(''.join(commands))
        _command('/usr/sbin/conntrack', '-R', str(batch))


def apply(policy: dict, previous: dict | None, state: dict) -> None:
    """Withdraw old access before publishing fresh evidence or advertising reachability."""
    if commands := transaction(policy, state):
        batch = RUNTIME / 'prefixes.nft'
        batch.write_text(commands)
        _command('/usr/sbin/nft', '-f', str(batch))

    if previous and previous['generation'] != state['generation']:
        _retire(previous, state)
    temporary = STATE.with_suffix('.new')
    temporary.write_text(json.dumps(state, sort_keys=True) + '\n')
    temporary.replace(STATE)
    _advertise(policy, state)


def withdraw(policy: dict, previous: dict | None) -> None:
    """Withdraw the publication and RA fragments even if netfilter is unavailable."""
    offline = snapshot(policy, {}, [], _now())
    try:
        apply(policy, previous, offline)
    except (OSError, ValueError):
        # The kernel entries have their own expiry. Never leave an affirmative
        # publication or a persistent networkd drop-in while waiting for it.
        STATE.unlink(missing_ok=True)
        _advertise(policy, offline)
        raise


def _notify(message: bytes) -> None:
    name = os.environ['NOTIFY_SOCKET']
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
        client.sendto(message, '\0' + name[1:] if name.startswith('@') else name)


def ready_for_online(policy: dict, state: dict) -> bool:
    """Wait only for address families the owner requires for boot."""
    if not policy['required']:
        return True
    if policy['delegation'] and (
        not state['pools']
        or any(
            lan['id'] is not None and lan['interface'] not in state['delegated']
            for lan in policy['lans'].values()
        )
    ):
        return False
    return all(
        family in state['defaults'] and (state[key] or (policy[key] == 'ra' and state['pools']))
        for family, key in ((IPV4, 'ipv4'), (IPV6, 'ipv6'))
        if policy[key] != 'disabled'
    )


def main() -> None:
    """Refresh the lease snapshot or remove all dynamic permission on service shutdown."""
    policy = json.loads(MANIFEST.read_bytes())
    previous = json.loads(STATE.read_bytes()) if STATE.exists() else None
    if sys.argv[1:] == ['clear']:
        withdraw(policy, previous)
        return
    if sys.argv[1:] != ['run'] or policy['schema'] != SCHEMA:
        raise SystemExit(2)

    ready = False
    while True:
        try:
            state = observe(policy)
        except (OSError, ValueError, KeyError, TypeError):
            state = snapshot(policy, {}, [], _now())
        apply(policy, previous, state)
        if not ready and ready_for_online(policy, state):
            _notify(b'READY=1')
            ready = True
        _notify(b'WATCHDOG=1')
        previous = state
        time.sleep(REFRESH_SECONDS)


if __name__ == '__main__':
    main()
