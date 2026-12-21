"""Address geometry and lifetimes shared by WAN compilation and lease observation."""

import ipaddress as ip

LAN_BITS = 64
LEASE_SECONDS = 10
SCHEMA = 1
GLOBAL = ip.IPv6Network('2000::/3')


def fits(length: int, identifier: int) -> bool:
    """Require enough available subnet bits without masking an owner's selection."""
    return (
        type(identifier) is int
        and 0 <= length <= LAN_BITS
        and 0 <= identifier < 1 << (LAN_BITS - length)
    )


def subnet(pool: ip.IPv6Network, identifier: int) -> ip.IPv6Network | None:
    """Select an exact /64 or withhold it when a provider supplies a smaller block."""
    if not fits(pool.prefixlen, identifier):
        return None
    return ip.IPv6Network((int(pool.network_address) | (identifier << LAN_BITS), LAN_BITS))
