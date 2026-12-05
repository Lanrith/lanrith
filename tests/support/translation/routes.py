"""Verify the kernel routes observed during translation qualification."""

import ipaddress as ip
import json
import pwd
import re
from collections.abc import Iterator
from itertools import islice
from pathlib import Path

from lanrith.contracts.release.release import require
from lanrith.runtime.translation.translation_runtime import (
    address_state,
    create_link,
    existing,
    owned_route,
    run,
)
from tests.support.translation.translation_reference import command as run_reference


def forwarding_cases(manifest: dict) -> Iterator[tuple[str, str | None, str | None, str]]:
    """Enumerate local, forward and return path cases for the translation manifest."""
    name = manifest['interface']
    pool = ip.ip_network(manifest['pool'])
    prefix = ip.ip_network(manifest['prefix']).network_address
    contexts = manifest.get('route_contexts', {})
    clients = contexts.get('clients') or [(None, None)]

    def embedded(address: str) -> str:
        return str(prefix + int(ip.IPv4Address(address)))

    for control in (manifest['ipv4'], manifest['ipv6']):
        yield control, None, None, 'local'
    if name == 'nat46':
        for entry in manifest['mappings'].values():
            server = entry['ipv6']
            for interface, source in clients:
                yield entry['ipv4'], interface, source, 'forward'
                ingress = contexts.get('servers', {}).get(server)
                yield (
                    embedded(source or '192.0.2.2'),
                    ingress,
                    server if ingress else None,
                    'return',
                )
    else:
        peers = contexts.get('peers') or [(None, None)]
        targets = {
            str(pool.network_address + 2),
            str(pool.network_address + pool.num_addresses // 4),
        }
        active = manifest.get('source_allocations', {}).get('active', {})
        # Each peer needs both directions for every fixed mapping. Sample
        # other clients once per source range, then one client per later peer.
        targets = sorted(targets.union(active.values()))
        fixed = [context for context in clients if context[1] in active or context == clients[0]]
        for index, (ingress, peer) in enumerate(peers):
            destination = embedded(peer or ('192.0.0.9' if name == 'nat64' else '192.168.0.2'))
            selected = clients if index == 0 else fixed
            for interface, client in selected:
                yield destination, interface, client, 'forward'
            for target in targets:
                yield target, ingress, peer, 'return'


def effective_routes(manifest: dict) -> None:
    """Check the effective routing decisions for the manifest's local and forwarded traffic."""
    # ip -batch emits one JSON array per command and stops at its first error.
    # Stream a bounded batch at a time even for a large static mapping set.
    name = manifest['interface']
    for family in (4, 6):
        selected = (
            case for case in forwarding_cases(manifest) if ip.ip_address(case[0]).version == family
        )
        while batch := list(islice(selected, 128)):
            commands = []
            for target, interface, source, _ in batch:
                command = 'route get ' + str(ip.ip_address(target))
                if interface is not None:
                    require(
                        re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', interface)
                        and ip.ip_address(source).version == family,
                        'Invalid translator lookup context.',
                    )
                    command += ' from ' + str(ip.ip_address(source)) + ' iif ' + interface
                commands.append(command)
            result = run_reference(
                '/usr/bin/ip',
                '-' + str(family),
                '-j',
                '-batch',
                '-',
                check=False,
                data='\n'.join(commands) + '\n',
                timeout=15,
            )
            output = result.stdout.splitlines()
            for index, (target, interface, source, direction) in enumerate(batch):
                rows = json.loads(output[index]) if index < len(output) else []
                context = f' from {source} on {interface}' if interface else ''
                local = direction == 'local'
                require(
                    len(rows) == 1
                    and rows[0].get('type', 'unicast') == ('local' if local else 'unicast')
                    and rows[0].get('dev') == ('lo' if local else name),
                    f'{name} {direction} lookup for {target}{context} failed.',
                )
            result.check_returncode()


def status(manifest: dict) -> None:
    """Verify the running translator against its manifest, addresses and effective routes."""
    name = manifest['interface']
    require(
        existing(manifest, pwd.getpwnam('lanrith-' + name).pw_uid),
        'Required translator interface is absent.',
    )
    row = address_state(name)
    require('UP' in row['flags'], 'Required translator interface is down.')
    addresses = {
        entry['local'] + '/' + str(entry['prefixlen'])
        for entry in row.get('addr_info', [])
        if entry['scope'] == 'global'
    }
    require(
        addresses == set(manifest['addresses']),
        'Translator control addresses differ from their manifest.',
    )
    require(
        not any(
            entry.get('tentative') or entry.get('dadfailed') for entry in row.get('addr_info', [])
        ),
        'Translator control address is not ready.',
    )
    for prefix in manifest['routes']:
        require(owned_route(name, prefix), 'Required translator route is absent.')
    require(
        Path('/proc/sys/net/ipv4/conf', name, 'accept_local').read_text().strip() == '1',
        'Translator control-error source handling is unavailable.',
    )
    effective_routes(manifest)


def start_packet_fixture(manifest: dict) -> None:
    """Supply the packet-only VM's translator link when its PID 1 is Python."""
    name = manifest['interface']
    uid = pwd.getpwnam('lanrith-' + name).pw_uid
    if existing(manifest, uid) is not None:
        return
    create_link(manifest, uid)
    Path('/proc/sys/net/ipv4/conf', name, 'accept_local').write_text('1')
    run('ip', 'link', 'set', 'dev', name, 'up')
    for address in manifest['addresses']:
        run('ip', 'address', 'add', address, 'dev', name, *(['nodad'] if ':' in address else []))
    for prefix in manifest['routes']:
        run('ip', 'route', 'add', prefix, 'dev', name, 'proto', 'boot')
