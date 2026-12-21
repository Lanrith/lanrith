"""Compile the foreground PPPoE session and its private systemd credential binding."""

import ipaddress as ip

from lanrith.compiler import intent
from lanrith.compiler.network import uplink

UNIT = 'lanrith-pppoe.service'


def _protocols(wan: dict) -> list[str]:
    options = []
    if wan['ipv4'] == 'disabled':
        options.append('noip')
    else:
        options.extend(['noipdefault', 'defaultroute'])
        if wan['ipv4'] == 'static':
            local = next(ip.ip_interface(a).ip for a in wan['addresses'] if ':' not in a)
            peer = next((g for g in wan.get('gateways', []) if ':' not in g), '')
            options.append(f'{local}:{peer}')

    if wan.get('ipv6') == 'disabled':
        options.append('noipv6')
    else:
        options.append('+ipv6')
        if not any(ip.ip_address(g).version == intent.IPV6 for g in wan.get('gateways', [])):
            options.append('defaultroute6')
    return options


def render(value: dict) -> dict[str, str]:
    """Let systemd retry on disconnect, including when the bearer is initially absent."""
    wan = value['uplink']
    if 'pppoe' not in wan:
        return {}

    links = uplink.links(value)
    command = [
        '/usr/sbin/pppd',
        'nodetach',
        'nopersist',
        'noauth',
        'hide-password',
        'plugin',
        'pppoe.so',
        'nic-' + links.bearer,
        'ifname',
        links.logical,
        'mtu',
        str(links.mtu),
        'mru',
        str(links.mru),
        'lcp-echo-interval',
        '10',
        'lcp-echo-failure',
        '3',
        *_protocols(wan),
        'file',
        '%d/pppoe-options',
    ]
    # An AC can echo arbitrary authentication data. Keep both pppd streams and
    # its syslog socket out of the journal, even during a failed login.
    unit = (
        '[Unit]\nDescription=Connect the WAN PPPoE session\n'
        'Wants=systemd-networkd.service\nRequires=lanrith-host-firewall.service\n'
        'After=systemd-networkd.service lanrith-host-firewall.service '
        'systemd-modules-load.service\n'
        'Before=systemd-networkd-wait-online.service\nStartLimitIntervalSec=0\n\n'
        '[Service]\nType=exec\n'
        'LoadCredential=pppoe-options:/usr/lib/lanrith/credentials/native/pppoe-options\n'
        f'ExecStart={" ".join(command)}\n'
        'Restart=always\nRestartSec=5s\nTimeoutStopSec=15s\n'
        'StandardOutput=null\nStandardError=null\nInaccessiblePaths=-/run/systemd/journal/dev-log\n'
        'UMask=0077\nLimitCORE=0\nNoNewPrivileges=yes\n'
        'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n'
        'DevicePolicy=closed\nDeviceAllow=/dev/ppp rw\n'
        'ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n'
        'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n'
        'RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6 AF_PACKET AF_PPPOX\n'
        'RestrictNamespaces=yes\nRestrictRealtime=yes\nRestrictSUIDSGID=yes\n'
        'LockPersonality=yes\nMemoryDenyWriteExecute=yes\n'
        'TasksMax=16\nMemoryMax=64M\nMemorySwapMax=0\n'
    )
    return {
        'usr/lib/modules-load.d/lanrith-pppoe.conf': 'ppp_generic\npppoe\n',
        'usr/lib/systemd/system/' + UNIT: unit,
    }
