"""Expose host link state and optional upstream counters to isolated FreeRADIUS."""

import ipaddress

from lanrith.compiler.radius import scopes

SOCKET = 'lanrith-radius-replies.socket'
SERVICE = 'lanrith-radius-replies@.service'
LINK_SOCKET = 'lanrith-radius-links.socket'
LINK_SERVICE = 'lanrith-radius-links.service'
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
    """Answer from the routing namespace without giving the proxy access to it."""
    return {
        UNITS + LINK_SOCKET: (
            '[Unit]\nDescription=Local RADIUS link observation\n'
            '[Socket]\nListenStream=/run/lanrith-radius-links.sock\n'
            'SocketUser=root\nSocketGroup=freerad\nSocketMode=0660\nBacklog=64\n'
        ),
        UNITS + LINK_SERVICE: (
            '[Unit]\nDescription=Check configured RADIUS links on the router\n'
            f'Requires={LINK_SOCKET}\nAfter={LINK_SOCKET}\n'
            '[Service]\nType=exec\nDynamicUser=yes\n'
            'ExecStart=/usr/lib/lanrith/radius-admission links\n'
            'CapabilityBoundingSet=\nNoNewPrivileges=yes\nRestrictNamespaces=yes\n'
            'RestrictAddressFamilies=AF_INET AF_UNIX\nIPAddressDeny=any\n'
            'PrivateDevices=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\n'
            'ProtectKernelModules=yes\nProtectKernelTunables=yes\nProtectControlGroups=yes\n'
            'Restart=on-failure\nRestartSec=1s\nTimeoutStopSec=1s\n'
            'TasksMax=2\nMemoryMax=64M\nLimitCORE=0\n'
        ),
        **(_counter_units() if cache else {}),
    }


def _counter_units() -> dict:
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
    """Warm the link observer without coupling the lifetime of FreeRADIUS to it."""
    observers = f'{LINK_SERVICE} {SOCKET}' if cache else LINK_SERVICE
    return f'[Unit]\nWants={observers}\nAfter={observers}\n'
