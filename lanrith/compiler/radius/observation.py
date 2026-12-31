"""Give the optional outage cache a read-only measure of upstream silence."""

import ipaddress

from lanrith.compiler.radius import scopes

SOCKET = 'lanrith-radius-replies.socket'
SERVICE = 'lanrith-radius-replies@.service'
UNITS = 'usr/lib/systemd/system/'


def counter(value: dict) -> list[str]:
    """Count even malformed datagrams before the RADIUS parser can discard them."""
    radius = value.get('identity', {}).get('radius', {})
    if not radius.get('enabled') or 'scopes' not in radius.get('admission', {}):
        return []
    if not any(item['outage_cache'] for item in scopes.resolve(value).values()):
        return []

    provider = ipaddress.ip_address(radius['proxy']['address'])
    field = 'ip' if isinstance(provider, ipaddress.IPv4Address) else 'ip6'
    return [
        ' counter radius_upstream_seen { }',
        ' chain radius_observe { type filter hook input priority -199; policy accept;',
        f'  {field} saddr {provider} udp sport 1812 counter name radius_upstream_seen',
        ' }',
    ]


def units(*, cache: bool) -> dict:
    """Serve one fixed counter and accept no arguments or input from the proxy."""
    if not cache:
        return {}
    return {
        UNITS + SOCKET: (
            '[Unit]\nDescription=Local RADIUS reply counter\n'
            '[Socket]\nListenStream=/run/lanrith-radius-replies.sock\n'
            'SocketUser=root\nSocketGroup=freerad\nSocketMode=0660\n'
            'Accept=yes\nMaxConnections=32\nTriggerLimitIntervalSec=0\n'
        ),
        UNITS + SERVICE: (
            '[Unit]\nDescription=Read the upstream RADIUS counter\nStartLimitIntervalSec=0\n'
            '[Service]\nType=exec\nDynamicUser=yes\n'
            'ExecStart=/usr/sbin/nft -j -a list counter inet lanrith radius_upstream_seen\n'
            'StandardInput=null\nStandardOutput=socket\nStandardError=null\n'
            'CapabilityBoundingSet=CAP_NET_ADMIN\nAmbientCapabilities=CAP_NET_ADMIN\n'
            'RestrictAddressFamilies=AF_NETLINK AF_UNIX\nRestrictNamespaces=yes\n'
            'NoNewPrivileges=yes\nPrivateDevices=yes\nPrivateTmp=yes\nProtectSystem=strict\n'
            'ProtectHome=yes\nProtectKernelModules=yes\nProtectKernelTunables=yes\n'
            'RuntimeMaxSec=1s\nTimeoutStopSec=1s\nTasksMax=2\nMemoryMax=32M\nLimitCORE=0\n'
        ),
    }


def dependency(*, cache: bool) -> str:
    """Keep the counter optional for independent authentication and accounting."""
    return f'[Unit]\nWants={SOCKET}\nAfter={SOCKET}\n' if cache else ''
