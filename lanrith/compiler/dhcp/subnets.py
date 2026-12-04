"""Validate DHCP pools and reservations and assign stable Kea subnet IDs."""

import ipaddress as ip
import re

from lanrith.compiler import intent
from lanrith.contracts.release.release import require

MAX_SUBNET_ID = 2**32 - 2


def validate_dhcp(dhcp: dict, gateways: list[str]) -> None:
    """Check that pools and reservations belong to the gateway subnet and do not overlap."""
    if 'id' in dhcp:
        require(
            type(dhcp['id']) is int and 1 <= dhcp['id'] <= MAX_SUBNET_ID,
            'DHCPv4 subnet ID must be an integer from 1 to 4294967294.',
        )
    intent.sequence(dhcp.get('pools', []), 64, 1)

    interfaces = map(ip.ip_interface, gateways)
    ipv4 = [interface for interface in interfaces if isinstance(interface, ip.IPv4Interface)]
    require(len(ipv4) == 1, 'DHCPv4 requires one IPv4 subnet.')
    gateway = ipv4[0]

    allocated = []
    for pool in dhcp['pools']:
        require(isinstance(pool, str) and pool.count('-') == 1, 'Invalid DHCP pool.')
        first, last = (intent.address(part.strip(), 4) for part in pool.split('-'))
        require(
            first <= last
            and first in gateway.network
            and last in gateway.network
            and first != gateway.network.network_address
            and last != gateway.network.broadcast_address
            and not first <= gateway.ip <= last,
            'DHCP pool conflicts with its subnet or gateway.',
        )
        require(all(last < low or first > high for low, high in allocated), 'DHCP pools overlap.')
        allocated.append((first, last))

    identities, reserved = set(), set()
    for reservation in intent.sequence(dhcp.get('reservations', []), 256):
        intent.fields(reservation, {'mac', 'address', 'hostname'}, {'mac', 'address'})
        mac = reservation['mac']
        require(
            isinstance(mac, str)
            and re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac)
            and mac not in identities,
            'Invalid or duplicate DHCP reservation identity.',
        )
        target = intent.address(reservation['address'], 4)
        require(
            target in gateway.network
            and target
            not in (gateway.ip, gateway.network.network_address, gateway.network.broadcast_address)
            and target not in reserved
            and not any(first <= target <= last for first, last in allocated),
            'DHCP reservation conflicts with the gateway, pool, or another reservation.',
        )
        require(
            'hostname' not in reservation
            or (
                isinstance(reservation['hostname'], str)
                and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', reservation['hostname'])
            ),
            'Invalid reservation hostname.',
        )
        identities.add(mac)
        reserved.add(target)


def dhcp4_ids(value: dict) -> dict[str, int]:
    """Reserve explicit lease identities, then assign unused positive defaults."""
    selected = {
        key: network['dhcp4'] for key, network in value['networks'].items() if 'dhcp4' in network
    }
    reserved = set()
    for dhcp in selected.values():
        if 'id' in dhcp:
            identifier = dhcp['id']
            require(
                type(identifier) is int
                and 1 <= identifier <= MAX_SUBNET_ID
                and identifier not in reserved,
                'Invalid or duplicate DHCPv4 subnet ID.',
            )
            reserved.add(identifier)

    result, candidate = {}, 1
    for key, dhcp in selected.items():
        if 'id' in dhcp:
            result[key] = dhcp['id']
        else:
            while candidate in reserved:
                candidate += 1
            result[key] = candidate
            reserved.add(candidate)
    return result
