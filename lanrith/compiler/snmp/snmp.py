"""Generate a scoped host SNMPv3 agent without embedding its credentials."""

import ipaddress as ip
import re
from pathlib import PurePosixPath

from lanrith.compiler import intent
from lanrith.compiler.credentials import bindings
from lanrith.compiler.firewall.sets import prefixes, values
from lanrith.compiler.metrics import metrics
from lanrith.compiler.network import selectors
from lanrith.compiler.validation import service_fields, telemetry_username
from lanrith.contracts.release.release import canonical, require


def active(value: dict) -> bool:
    """Return whether the host SNMP agent is enabled."""
    return value.get('observability', {}).get('snmp', {}).get('enabled', False)


def listener(value: dict) -> str:
    # Host networking preserves IF-MIB/IP-MIB visibility. Use the service
    # attachment's host address, preferring the provider address when present.
    """Choose the IPv6 service address on which the agent accepts polls."""
    return str(
        next(
            pool
            for pool in reversed(intent.service_networks(value))
            if isinstance(pool, ip.IPv6Network)
        ).network_address
        + 1
    )


def sources(value: dict, *, fixed_only: bool = False) -> list:
    """Resolve the IPv6 collector scopes admitted by the SNMP policy."""
    result = metrics.sources(value, 'snmp', fixed_only=fixed_only)
    require(
        all(
            isinstance(ip.ip_network(address), ip.IPv6Network)
            for item in result
            for address in item['addresses']
        ),
        'SNMP collectors must use explicit IPv6 source scopes.',
    )
    return result


def validate(value: dict) -> None:
    """Validate SNMP poller configuration and credential custody."""
    settings = value.get('observability', {}).get('snmp', {})
    fields = {'clients', 'username', 'credential'}
    service_fields(settings, fields, fields)
    selectors.validate_clients(value, settings)
    if 'credential' in settings:
        bindings.validate_reference(settings['credential'])
    if 'username' in settings:
        telemetry_username(settings['username'])
    if not active(value):
        return
    require(
        re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{2,31}', settings['username']),
        'Invalid SNMPv3 username.',
    )

    path = bindings.path(bindings.credential_path(value, settings['credential']))
    root = PurePosixPath(path).parent
    require(
        (
            path.startswith('/var/lib/')
            or path == '/usr/lib/lanrith/credentials/core/' + settings['credential'] + '/snmpd.conf'
        )
        and PurePosixPath(path).name == 'snmpd.conf'
        and root != PurePosixPath('/var/lib')
        and not root.is_relative_to('/var/lib/snmp'),
        'SNMP credentials require a private state directory separate from the persistent engine.',
    )
    require(
        all(
            PurePosixPath(bindings.credential_path(value, other)).parent != root
            for other in bindings.credential_references(value)
            if other != settings['credential']
        ),
        'SNMP activation requires its own private credential directory.',
    )
    sources(value)


def manifest(value: dict) -> dict:
    """Bind the runtime agent to its listener, username and credential directory."""
    settings = value['observability']['snmp']
    return {
        'schema': 1,
        'server': listener(value),
        'username': settings['username'],
        'credential_header': bindings.credential_header(value, settings['credential']),
        'state_directory': str(
            PurePosixPath(bindings.credential_path(value, settings['credential'])).parent
        ),
        **({'credential_delivery': 'image'} if 'credentials' in value else {}),
    }


def client_rules(value: dict, *, ingress: bool = False) -> list:
    """Generate rules for collector traffic arriving on its declared attachment."""
    if not active(value):
        return []
    result = []
    for source in sources(value, fixed_only=ingress):
        network = value['networks'][source['network']]
        clients = source['addresses']
        if ingress:
            native = [ip.ip_network(address) for address in prefixes(network, 6, value)]
            clients = [a for a in clients if not any(ip.ip_network(a).subnet_of(p) for p in native)]
        if clients:
            scope = (
                f'iifname "{network["name"]}" ip6 saddr '
                f'{values(clients)} ip6 daddr {listener(value)}'
            )
            result.append('  ' + scope + ' udp dport 161 ' + ('return' if ingress else 'accept'))
            if ingress:
                # Static attachment routes do not admit arbitrary applications.
                targets = [
                    str(ip.ip_interface(a).ip)
                    for a in intent.gateway_addresses(network)
                    if isinstance(ip.ip_interface(a), ip.IPv6Interface)
                ] + ['fe80::/10', 'ff02::1:ff00:0/104']
                result.append(
                    f'  iifname "{network["name"]}" ip6 saddr {values(clients)} '
                    f'ip6 daddr {values(targets)} ip6 hoplimit 255 '
                    'icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } icmpv6 code 0 return'
                )
    return result


def input_rules(value: dict) -> list[str]:
    """Admit scoped polls and drop other requests to the SNMP listener."""
    if not active(value):
        return []
    # Recheck the current collector scope even on a confirmed UDP tuple.
    return [*client_rules(value), f'  ip6 daddr {listener(value)} udp dport 161 drop']


def output_rules(value: dict) -> list:
    """Permit replies to admitted collectors through their declared interfaces."""
    if not active(value):
        return []
    result = []
    for source in sources(value):
        network = value['networks'][source['network']]
        result.append(
            f'  oifname "{network["name"]}" ip6 saddr {listener(value)} '
            f'ip6 daddr {values(source["addresses"])} udp sport 161 '
            'ct direction reply ct state established accept'
        )
    return [*result, f'  oifname != "lo" ip6 saddr {listener(value)} udp sport 161 drop']


def render(value: dict) -> dict:
    """Generate the read-only SNMPv3 view, service sandbox and private state paths."""
    if not active(value):
        return {}
    validate(value)
    policy = manifest(value)
    admitted = sorted(
        {a for item in sources(value) for a in item['addresses']}
        | {policy['server'] + '/128', '::1/128'}
    )

    configuration = (
        '# Generated SNMPv3 read-only host agent. Credentials are supplied by the image '
        'credential binding.\n'
        f'agentAddress udp6:[{policy["server"]}]:161\n'
        'sysLocation router-service-plane\nsysContact network-monitoring\n'
    )
    for oid in (
        '.1.3.6.1.2.1.1',
        '.1.3.6.1.2.1.2',
        '.1.3.6.1.2.1.31',
        '.1.3.6.1.2.1.4',
        '.1.3.6.1.2.1.25',
        '.1.3.6.1.4.1.2021',
    ):
        configuration += 'view lanrith included ' + oid + '\n'
    configuration += f'rouser {policy["username"]} priv -V lanrith\n'

    state = policy['state_directory']
    immutable = 'credentials' in value
    unit = (
        '[Unit]\nDescription=Scoped authenticated and encrypted host SNMP\n'
        'Requires=lanrith-services.service nftables.service\n'
        'After=lanrith-services.service nftables.service\n'
        'BindsTo=lanrith-services.service nftables.service\n'
        + ('' if immutable else f'ConditionPathExists={state}/snmpd.conf\n')
        + '[Service]\nType=simple\nPrivateNetwork=no\nNetworkNamespacePath=\n'
        + ('' if immutable else 'ExecCondition=/usr/lib/lanrith/snmp-runtime prepare\n')
        + 'ExecStart=/usr/sbin/snmpd -f -LOw -u Debian-snmp -g Debian-snmp '
        f'-c {state}/snmpd.conf\n'
        'CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_CHOWN '
        'CAP_DAC_READ_SEARCH CAP_FOWNER\n'
        'NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n'
        'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n'
        'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\n'
        'IPAddressDeny=any\n'
        + ''.join('IPAddressAllow=' + a + '\n' for a in admitted)
        + (
            'ReadWritePaths=/var/lib/snmp\n'
            if immutable
            else f'ReadWritePaths=/var/lib/snmp {state} /run/lanrith-snmp\n'
        )
        + 'MemoryMax=128M\nTasksMax=8\nLimitNOFILE=1024\n'
        'Restart=on-failure\nRestartSec=2s\n[Install]\nWantedBy=multi-user.target\n'
    )
    return {
        'etc/snmp/snmpd.conf': configuration,
        'etc/lanrith/integrations/snmp-runtime-policy.json': canonical(policy).decode(),
        'usr/lib/systemd/system/snmpd.service': unit,
        'usr/lib/tmpfiles.d/80-lanrith-snmp.conf': (
            ('' if immutable else f'd {state} 0700 root root -\n')
            + 'd /var/lib/snmp 0700 Debian-snmp Debian-snmp -\n'
            + ''.join(
                f'z /var/lib/snmp/{name} 0600 Debian-snmp Debian-snmp -\n'
                for name in ('snmpd.conf', 'snmpd.[0-9].conf', 'snmpd.[0-9][0-9].conf')
            )
            + ('' if immutable else 'd /run/lanrith-snmp 0700 root root -\n')
        ),
    }
