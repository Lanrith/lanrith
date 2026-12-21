"""Expose host metrics through a bounded proxy on the isolated service link."""

import ipaddress as ip
import json
import re

from lanrith.compiler import intent, runtime_plan
from lanrith.compiler.dhcp import dhcp4
from lanrith.compiler.firewall import firewall
from lanrith.compiler.firewall.sets import values
from lanrith.compiler.network import selectors, service_plane, uplink
from lanrith.compiler.routing import routing
from lanrith.compiler.translation import tun_policy
from lanrith.compiler.validation import service_fields
from lanrith.contracts.metrics.ports import BACKEND_PORT
from lanrith.contracts.release.release import canonical, require

MAX_LISTENERS = 3
IPV4 = 4
IPV6 = 6

COLLECTORS = (
    'arp',
    'conntrack',
    'cpu',
    'cpufreq',
    'diskstats',
    'entropy',
    'filefd',
    'filesystem',
    'hwmon',
    'interrupts',
    'loadavg',
    'meminfo',
    'netclass',
    'netdev',
    'netstat',
    'powersupplyclass',
    'pressure',
    'processes',
    'schedstat',
    'sockstat',
    'softnet',
    'stat',
    'systemd',
    'tcpstat',
    'thermal_zone',
    'time',
    'timex',
    'textfile',
    'uname',
    'vmstat',
)


def validate(value: dict) -> None:
    """Validate the configured metric collectors and their attachments."""
    settings = value.get('observability', {}).get('metrics', {})
    service_fields(settings, {'clients'}, {'clients'})
    selectors.validate_clients(value, settings)
    sources(value)


def active(value: dict) -> bool:
    """Check whether the owner enabled metrics collection."""
    return value.get('observability', {}).get('metrics', {}).get('enabled', False)


def sources(value: dict, component: str = 'metrics', *, fixed_only: bool = False) -> list:
    """Resolve each collector to one declared ordinary attachment."""
    if not value.get('observability', {}).get(component, {}).get('enabled', False):
        return []
    protected = intent.service_networks(value) + [
        ip.ip_network(component[key])
        for component in intent.translations(value).values()
        for key in ('prefix', 'pool')
    ]
    owned, native, delegated = {}, {}, {}
    for key, network in value['networks'].items():
        if not network.get('forwarding', True):
            continue
        owned[key] = [
            ip.ip_interface(a).network
            for a in network['addresses']
            + network.get('additional_subnets', [])
            + network.get('routed_prefixes', [])
            + routing.routed_sources(value, key)
        ]
        native[key] = list(owned[key])
        if subnet := intent.expected_subnet(value, network):
            delegated[key] = subnet
            owned[key].append(subnet)
        owned[key] += [
            p
            for route in value.get('routing', {}).get('static_routes', [])
            if route['network'] == key
            for p in selectors.prefixes(value, route['to'])
        ]
    result = {}
    for selector in selectors.endpoints(value, value['observability'][component]['clients']):
        require(
            set(selector) <= {'network', 'addresses'} and selector,
            'Metrics clients need network/address selectors without MAC or raw interface '
            'overrides.',
        )
        selected = selector.get('network')
        require(
            selected is None or selected in owned, 'Metrics client requires an ordinary attachment.'
        )
        addresses = selector.get('addresses', [str(p) for p in native.get(selected, [])])
        for address in addresses:
            prefix = ip.ip_network(address)
            invalid = (
                ['0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3']
                if prefix.version == intent.IPV4
                else ['::/128', '::1/128', 'fe80::/10', 'ff00::/8']
            )
            require(
                not any(prefix.overlaps(ip.ip_network(p)) for p in invalid),
                'Invalid metrics source scope.',
            )
            require(
                not any(prefix.version == p.version and prefix.overlaps(p) for p in protected),
                'Metrics collectors cannot claim managed service or translator identities.',
            )
            candidates = [
                key
                for key, pools in owned.items()
                if selected in (None, key)
                and any(prefix.version == p.version and prefix.subnet_of(p) for p in pools)
            ]
            require(len(candidates) == 1, 'Metrics source has no unambiguous declared attachment.')
            key = candidates[0]
            # The early static-route exception and the helper's fixed zones
            # must never admit a delegated collector before its lease is live.
            if (
                fixed_only
                and key in delegated
                and prefix.version == IPV6
                and prefix.subnet_of(delegated[key])
            ):
                continue
            result.setdefault(key, set()).add(str(prefix))
    require(result or fixed_only, 'Metrics needs at least one reachable collector scope.')
    return [
        {'network': key, 'addresses': sorted(addresses)}
        for key, addresses in sorted(result.items())
    ]


def validate_proxy_manifest(settings: dict) -> dict:
    """Check listener addresses and the metrics proxy configuration."""
    if (
        not isinstance(settings, dict)
        or set(settings) - {'chrony'} != {'schema', 'listeners', 'backend', 'source'}
        or type(settings.get('chrony', False)) is not bool
        or type(settings['schema']) is not int
        or settings['schema'] != 1
    ):
        msg = 'Invalid metrics manifest.'
        raise ValueError(msg)
    if (
        not isinstance(settings['listeners'], list)
        or not 1 <= len(settings['listeners']) <= MAX_LISTENERS
    ):
        msg = 'Invalid metrics listeners.'
        raise ValueError(msg)
    addresses = settings['listeners'] + [settings['backend'], settings['source']]
    if any(not isinstance(a, str) for a in addresses):
        msg = 'Invalid metrics address.'
        raise ValueError(msg)
    addresses = [ip.ip_address(a) for a in addresses]
    if any(
        str(address) != raw or (address.version == IPV6 and address.scope_id)
        for address, raw in zip(
            addresses,
            settings['listeners'] + [settings['backend'], settings['source']],
            strict=True,
        )
    ):
        msg = 'Metrics addresses must be canonical and unscoped.'
        raise ValueError(msg)
    if any(
        (not a.is_global and not a.is_private)
        or a.is_reserved
        or a.is_multicast
        or a.is_loopback
        or a.is_link_local
        or a.is_unspecified
        or (a.version == IPV6 and a.ipv4_mapped)
        for a in addresses
    ):
        msg = 'Invalid metrics address scope.'
        raise ValueError(msg)
    if (
        len(set(settings['listeners'])) != len(settings['listeners'])
        or settings['source'] not in settings['listeners']
        or addresses[-1].version != IPV4
        or addresses[-2].version != IPV4
        or settings['backend'] == settings['source']
    ):
        msg = 'Invalid metrics backend source.'
        raise ValueError(msg)
    return settings


def manifest(value: dict) -> dict:
    """Describe the public metrics listeners and their backend."""
    plane = service_plane.topology(value)
    # Exporter reads the host's proc/sys data. Only the small HTTP proxy joins
    # the service namespace, with a fixed backend and an assigned source.
    return validate_proxy_manifest(
        {
            'schema': 1,
            'listeners': intent.service_addresses(value, 'metrics'),
            'backend': str(ip.ip_interface(plane['host_addresses'][0]).ip),
            'source': intent.service_addresses(value, 'metrics')[0],
            **({'chrony': True} if value['services']['ntp']['enabled'] else {}),
        }
    )


def hook_inventory(*scripts: str) -> list:
    """Extract the base-chain declarations from our generated nft programs."""
    hooks = []
    priorities = {'filter': 0, 'dstnat': -100, 'srcnat': 100}
    for script in scripts:
        family = table = None
        for line in map(str.strip, script.splitlines()):
            if line.startswith('table '):
                _, family, table, _ = line.split()
            if not line.startswith('chain ') or ' hook ' not in line:
                continue
            header = re.fullmatch(
                r'chain (\w+) \{ type (\w+) hook (\w+)(?: device "([^"]+)")? '
                r'priority (-?\d+|[a-z]+); policy (accept|drop);.*',
                line,
            )
            require(family is not None and header, 'Cannot inventory generated firewall hook.')
            name, kind, hook, device, priority, policy = header.groups()
            hooks.append(
                {
                    'family': family,
                    'table': table,
                    'name': name,
                    'type': kind,
                    'hook': hook,
                    'prio': priorities[priority] if priority.isalpha() else int(priority),
                    'policy': policy,
                    **({'dev': device} if device else {}),
                }
            )
    return hooks


MAX_POOLS_PER_SUBNET = 64
MAX_UNITS = 256
MAX_INTERFACES = 256
MAX_CLIENTS = 64
MAX_DHCP_SUBNETS = 64
MAX_HOOKS = 256
INTERFACE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}\Z')
UNIT = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}\.(?:service|timer)\Z')


def validate_router_manifest(value: dict) -> dict:
    """Validate the final unit, client, pool and firewall list before image publication."""
    require(
        isinstance(value, dict)
        and value.get('state_directory', '/var/lib/lanrith') == '/var/lib/lanrith'
        and set(value) - {'state_directory'}
        in (
            {'schema', 'units', 'interfaces', 'clients', 'ntp', 'logs', 'directory'},
            {
                'schema',
                'units',
                'interfaces',
                'clients',
                'ntp',
                'logs',
                'directory',
                'hooks',
                'dhcp4',
                'startup_set',
            },
        )
        and value['schema'] == 1
        and type(value['ntp']) is bool
        and type(value['logs']) is bool
        and type(value['directory']) is bool
        and isinstance(value['units'], list)
        and 1 <= len(value['units']) <= MAX_UNITS
        and all(isinstance(name, str) and UNIT.fullmatch(name) for name in value['units'])
        and len(set(value['units'])) == len(value['units'])
        and isinstance(value['interfaces'], list)
        and 1 <= len(value['interfaces']) <= MAX_INTERFACES
        and all(isinstance(name, str) and INTERFACE.fullmatch(name) for name in value['interfaces'])
        and len(set(value['interfaces'])) == len(value['interfaces'])
        and isinstance(value['clients'], list)
        and len(value['clients']) <= MAX_CLIENTS,
        'Invalid router metrics contract.',
    )
    names = set()
    for item in value['clients']:
        require(
            isinstance(item, dict)
            and set(item) == {'network', 'interface'}
            and isinstance(item['network'], str)
            and re.fullmatch(r'[a-z][a-z0-9-]{0,11}', item['network'])
            and item['interface'] in value['interfaces']
            and item['interface'] not in names,
            'Invalid client observation attachment.',
        )
        names.add(item['interface'])
    if 'hooks' in value:
        require(
            type(value['startup_set']) is bool
            and isinstance(value['dhcp4'], dict)
            and len(value['dhcp4']) <= MAX_DHCP_SUBNETS
            and all(
                re.fullmatch(r'[1-9][0-9]{0,9}', k)
                and int(k) < 2**32
                and isinstance(v, list)
                and len(v) <= MAX_POOLS_PER_SUBNET
                and all(type(p) is int and 1 <= p < 2**32 for p in v)
                and len(v) == len(set(v))
                for k, v in value['dhcp4'].items()
            ),
            'Invalid DHCP metrics contract.',
        )
        require(
            isinstance(value['hooks'], dict) and set(value['hooks']) == {'host', 'services'},
            'Invalid hook inventory.',
        )
        for hooks in value['hooks'].values():
            require(isinstance(hooks, list) and 1 <= len(hooks) <= MAX_HOOKS, 'Invalid hook count.')
            names = set()
            for hook in hooks:
                fields = {'family', 'table', 'name', 'type', 'hook', 'prio', 'policy'}
                require(
                    isinstance(hook, dict)
                    and set(hook) in (fields, fields | {'dev'})
                    and all(
                        isinstance(hook[k], str)
                        and re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_]{0,63}', hook[k])
                        for k in fields - {'prio'}
                    )
                    and type(hook['prio']) is int
                    and (
                        'dev' not in hook
                        or (isinstance(hook['dev'], str) and INTERFACE.fullmatch(hook['dev']))
                    ),
                    'Invalid firewall hook.',
                )
                name = hook['family'], hook['table'], hook['name']
                require(name not in names, 'Duplicate firewall hook.')
                names.add(name)
    return value


def router_manifest(
    value: dict, *, rules: tuple[str, str] | None = None, access_backend: str = 'tun'
) -> dict:
    """Collect the service units, mounts and observations that the router must report."""
    if rules is None:
        rules = (
            firewall.render(value, access_backend=access_backend),
            service_plane.namespace_firewall(value, service_plane.topology(value)),
        )
    guards = tun_policy.identity_egress(value) if access_backend == 'tun' else ''
    wan = uplink.links(value)
    dhcp = {
        str(scope['id']): [pool['pool-id'] for pool in scope['pools']]
        for scope in dhcp4.scopes(value)
    }
    return validate_router_manifest(
        {
            'schema': 1,
            'units': sorted(
                set(runtime_plan.enabled_units(value, runtime_plan.required_units(value)))
                | set(runtime_plan.policy_services(value))
            ),
            'interfaces': sorted(
                {
                    item['name']
                    for item in value['hardware']['interfaces'].values()
                    if item.get('owner') != 'vpp'
                }
                | {wan.bearer, wan.logical}
                | {item['name'] for item in value['networks'].values() if 'namespace' not in item}
            ),
            'clients': [
                {'network': name, 'interface': item['name']}
                for name, item in value['networks'].items()
                if item.get('forwarding', True) and 'namespace' not in item
            ],
            'hooks': {
                'host': hook_inventory(rules[0], guards),
                'services': hook_inventory(rules[1]),
            },
            'dhcp4': dhcp,
            'startup_set': bool(guards and 'tp_started' in rules[0]),
            'ntp': value['services']['ntp']['enabled'],
            'logs': value.get('observability', {}).get('logs', {}).get('enabled', False),
            'directory': value.get('identity', {}).get('policy', {}).get('enabled', False),
        }
    )


def observer_socket(kind: str, identity: str, dependency: str, *, namespace: bool = False) -> dict:
    """Generate socket and service units for a local aggregate observer."""
    stem = 'lanrith-router-' + kind
    unit = 'usr/lib/systemd/system/' + stem
    return {
        unit + '.socket': (
            '[Unit]\nDescription=Read aggregate ' + kind + ' observations\n'
            '[Socket]\nListenStream=/run/' + stem + '.sock\nSocketMode=0600\nAccept=yes\n'
            'MaxConnections=2\nBacklog=2\nRemoveOnStop=yes\n'
        ),
        unit + '@.service': (
            '[Unit]\nDescription=Measure '
            + kind
            + ' for router metrics\nRequisite='
            + dependency
            + '\nAfter='
            + dependency
            + '\n'
            '[Service]\nUser=' + identity + '\nGroup=' + identity + '\n'
            'ExecStart=/usr/lib/lanrith/router-metrics --' + kind + '\n'
            'StandardInput=null\nStandardOutput=socket\nStandardError=journal\n'
            'RuntimeMaxSec=7s\nTimeoutStopSec=1s\n'
            + (
                'DynamicUser=yes\nNetworkNamespacePath=/run/netns/lanrith-services\n'
                'AmbientCapabilities=CAP_NET_ADMIN\nCapabilityBoundingSet=CAP_NET_ADMIN\n'
                'RestrictAddressFamilies=AF_NETLINK\n'
                if namespace
                else 'CapabilityBoundingSet=\nRestrictAddressFamilies=AF_UNIX\n'
            )
            + 'NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n'
            'PrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n'
            'ProtectKernelLogs=yes\nProtectControlGroups=yes\nRestrictNamespaces=yes\n'
            'InaccessiblePaths=-/run/kea -/run/lanrith-kea-leases '
            '-/run/router-policy-ipc/requests.sock '
            '-/run/lanrith-policy -/run/credentials -/var/lib/lanrith\n'
            'MemoryMax=64M\nTasksMax=12\nLimitNOFILE=32\n'
        ),
    }


def render(
    value: dict, *, rules: tuple[str, str] | None = None, access_backend: str = 'tun'
) -> dict:
    """Generate metrics exporter configuration and the configured observer units."""
    if not active(value):
        return {}
    settings = manifest(value)
    sources(value)
    groups = []
    if value.get('observability', {}).get('logs', {}).get('enabled'):
        groups.append('alloy')
    if value.get('identity', {}).get('policy', {}).get('enabled'):
        groups.append('lanrith-directory-health')
    policy = router_manifest(value, rules=rules, access_backend=access_backend)
    observers = observer_socket(
        'service-hooks', 'lr-firewall-metrics', 'lanrith-services.service', namespace=True
    )
    sockets = 'lanrith-router-service-hooks.socket'
    if policy['directory']:
        observers.update(
            observer_socket(
                'policy-status', 'router-policy-operator', 'lanrith-policy-helper.service'
            )
        )
        sockets += ' lanrith-router-policy-status.socket'
    return {
        **observers,
        **(ntp_observer() if value['services']['ntp']['enabled'] else {}),
        'usr/share/lanrith/metrics.json': canonical(settings).decode(),
        'usr/share/lanrith/router-metrics.json': canonical(policy).decode(),
        'usr/lib/sysusers.d/80-lanrith-metrics.conf': 'u lanrith-metrics - "Metrics proxy" /\n',
        'usr/lib/tmpfiles.d/80-lanrith-metrics.conf': (
            'd /var/lib/node_exporter/textfile_collector 0755 root root -\n'
            'r! /var/lib/node_exporter/textfile_collector/lanrith_router.prom - - - -\n'
        ),
        'usr/lib/systemd/system/lanrith-router-metrics.service': (
            '[Unit]\nDescription=Collect bounded router health in the host namespace\n'
            'Requires=var.mount\nWants='
            + sockets
            + '\nAfter='
            + sockets
            + ' var.mount nftables.service systemd-networkd.service\n'
            '[Service]\nType=oneshot\nUser=root\nGroup=root\nUMask=0022\n'
            + ('SupplementaryGroups=' + ' '.join(groups) + '\n' if groups else '')
            + 'ExecStart=/usr/lib/lanrith/router-metrics\n'
            'ExecStopPost=/usr/lib/lanrith/router-metrics --on-stop\n'
            'TimeoutStartSec=25s\nTimeoutStopSec=10s\nKillMode=control-group\n'
            'CapabilityBoundingSet=CAP_NET_ADMIN\nNoNewPrivileges=yes\n'
            'ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n'
            'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\n'
            'ProtectControlGroups=yes\n'
            'InaccessiblePaths=-/run/kea -/run/lanrith-kea-leases -/run/router-policy-ipc\n'
            'ReadWritePaths=/var/lib/node_exporter/textfile_collector\n'
            'RestrictAddressFamilies=AF_UNIX AF_NETLINK\nRestrictNamespaces=yes\n'
            'RestrictRealtime=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n'
            'MemoryMax=64M\nMemorySwapMax=0\nTasksMax=16\nLimitNOFILE=128\n'
        ),
        'usr/lib/systemd/system/lanrith-router-metrics.timer': (
            '[Unit]\nDescription=Refresh bounded router health\n\n'
            '[Timer]\nOnBootSec=15s\nOnUnitActiveSec=30s\nRandomizedDelaySec=5s\nAccuracySec=1s\n'
            'Unit=lanrith-router-metrics.service\n\n[Install]\nWantedBy=timers.target\n'
        ),
        'usr/lib/systemd/system/prometheus-node-exporter.service': (
            '[Unit]\nDescription=Collect host network and system metrics\n'
            'PartOf=lanrith-metrics.service\nRequires=lanrith-services.service nftables.service\n'
            'After=lanrith-services.service nftables.service\n'
            'BindsTo=lanrith-services.service nftables.service\n[Service]\n'
            'Type=simple\nUser=prometheus\nGroup=prometheus\nPrivateNetwork=no\n'
            'NetworkNamespacePath=\n'
            'Environment=GOMAXPROCS=2\n'
            'ExecStart=/usr/bin/prometheus-node-exporter '
            + ' '.join(a.replace('$', '$$') for a in exporter_arguments(value))
            + '\n'
            'CapabilityBoundingSet=\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n'
            'PrivateTmp=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n'
            'ProtectControlGroups=yes\n'
            'RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX\nMemoryMax=256M\n'
            'TasksMax=32\n'
            'Restart=on-failure\nRestartSec=2s\n[Install]\nWantedBy=multi-user.target\n'
        ),
        'usr/lib/systemd/system/lanrith-metrics.service': (
            '[Unit]\nDescription=Expose scoped host metrics\n'
            'Requires=lanrith-services.service prometheus-node-exporter.service\n'
            'After=lanrith-services.service prometheus-node-exporter.service\n'
            'BindsTo=lanrith-services.service nftables.service\n'
            '[Service]\nUser=lanrith-metrics\nGroup=lanrith-metrics\n'
            'NetworkNamespacePath=/run/netns/lanrith-services\n'
            'ExecStart=/usr/bin/python3 /usr/lib/lanrith/lanrith/metrics_runtime.py\n'
            'CapabilityBoundingSet=\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n'
            'PrivateTmp=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n'
            'ProtectControlGroups=yes\n'
            'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n'
            'MemoryMax=64M\nTasksMax=8\nLimitNOFILE=128\n'
            'Restart=on-failure\nRestartSec=2s\n'
            '[Install]\nWantedBy=multi-user.target\n'
        ),
    }


def ntp_observer() -> dict:
    """Expose tracking statistics to the existing service-namespace scrape proxy."""
    return {
        'usr/lib/systemd/system/lanrith-chrony-exporter.service': (
            '[Unit]\nDescription=Export Chrony tracking from the service namespace\n'
            'After=lanrith-services.service chrony.service\nBindsTo=lanrith-services.service\n'
            'PartOf=lanrith-metrics.service\n'
            '[Service]\nType=exec\nUser=_chrony\nGroup=_chrony\nUMask=0077\n'
            'NetworkNamespacePath=/run/netns/lanrith-services\n'
            'ExecStart=/usr/bin/prometheus-chrony-exporter --web.listen-address=127.0.0.1:9123 '
            '--chrony.address=unix:///run/chrony/chronyd.sock --chrony.timeout=1s '
            '--no-collector.sources --no-collector.sourcestats --no-collector.dns-lookups\n'
            'NoNewPrivileges=yes\nCapabilityBoundingSet=\nProtectSystem=strict\nProtectHome=yes\n'
            'PrivateDevices=yes\nPrivateTmp=yes\nReadWritePaths=-/run/chrony\n'
            'RestrictAddressFamilies=AF_UNIX AF_INET\nIPAddressDeny=any\nIPAddressAllow=localhost\n'
            'Restart=on-failure\nRestartSec=2s\n'
        ),
        'etc/systemd/system/lanrith-metrics.service.d/60-chrony.conf': (
            '[Unit]\nWants=lanrith-chrony-exporter.service\n'
        ),
    }


def image_info(installed: dict) -> str:
    """Render the series that identifies this signed slot for node_exporter."""
    labels = {
        'image': installed['image_id'],
        'sequence': str(installed['deployment_sequence']),
        'version': installed['platform_version'],
    }
    series = ','.join(key + '=' + json.dumps(value) for key, value in labels.items())
    return '# TYPE lanrith_router_image_info gauge\nlanrith_router_image_info{' + series + '} 1\n'


def selected_series(policy: dict) -> str:
    """Publish the signed unit and link sets used to scope exporter recording rules."""
    return ''.join(
        f'lanrith_router_expected_{kind}{{{kind}={json.dumps(item)}}} 1\n'
        for kind, names in (('unit', policy['units']), ('interface', policy['interfaces']))
        for item in names
    )


def exporter_arguments(value: dict) -> list:
    """Build the node exporter arguments for the configured metrics backend."""
    # Every enabled service link has an IPv4 and an IPv6 host address.
    # Keep the historical IPv4 expression and anchor each new IPv6 field.
    fields = (
        '^((Ip|IpExt|Icmp|Tcp|TcpExt|Udp|UdpLite)_.*|'
        'Ip6_(InOctets|OutOctets|InHdrErrors|InTooBigErrors|InNoRoutes|InAddrErrors|'
        'InUnknownProtos|InTruncatedPkts|OutNoRoutes)|'
        'Icmp6_(InMsgs|OutMsgs|InErrors|OutErrors|InCsumErrors)|'
        '(Udp6|UdpLite6)_(InDatagrams|OutDatagrams|NoPorts|InErrors|RcvbufErrors|SndbufErrors|InCsumErrors))$'
    )
    return [
        f'--web.listen-address={manifest(value)["backend"]}:{BACKEND_PORT}',
        '--collector.disable-defaults',
        *('--collector.' + name for name in COLLECTORS),
        '--collector.netstat.fields=' + fields,
        '--collector.systemd.unit-include=^.+[.](service|socket|timer)$',
        '--collector.textfile.directory=/var/lib/node_exporter/textfile_collector',
        '--collector.textfile.directory=/usr/share/lanrith/metrics',
    ]


def client_rules(value: dict, *, namespace: bool = False, ingress: bool = False) -> list:
    """Generate firewall rules for the declared metrics clients."""
    result = []
    if not active(value):
        return result
    for source in sources(value, fixed_only=ingress):
        for family, protocol in ((4, 'ip'), (6, 'ip6')):
            clients = [a for a in source['addresses'] if ip.ip_network(a).version == family]
            if ingress:
                network = value['networks'][source['network']]
                native = [
                    ip.ip_interface(a).network
                    for a in network['addresses']
                    + network.get('additional_subnets', [])
                    + network.get('routed_prefixes', [])
                    + routing.routed_sources(value, source['network'])
                    if ip.ip_interface(a).version == family
                ]
                clients = [
                    a for a in clients if not any(ip.ip_network(a).subnet_of(p) for p in native)
                ]
            if not clients:
                continue
            listeners = [
                a
                for a in intent.service_addresses(value, 'metrics')
                if ip.ip_address(a).version == family
            ]
            conditions = (
                f'{protocol} saddr {values(clients)} {protocol} '
                f'daddr {values(listeners)} tcp dport 9100'
            )
            if not namespace:
                conditions = (
                    f'iifname "{value["networks"][source["network"]]["name"]}" ' + conditions
                )
                if not ingress:
                    conditions = f'oifname "{service_plane.HOST_LINK}" ' + conditions
            result.append('  ' + conditions + (' return' if ingress else ' accept'))
            if ingress and family == intent.IPV6:
                # An explicitly admitted on-link collector also needs neighbour
                # discovery with this router. Permit only link control traffic;
                # this must not admit its static route as an application source.
                network = value['networks'][source['network']]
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


def backend_rule(value: dict, *, namespace: bool = False) -> list:
    """Allow the metrics proxy to reach its backend."""
    if not active(value):
        return []
    settings = manifest(value)
    scope = 'meta skuid "lanrith-metrics"' if namespace else f'iifname "{service_plane.HOST_LINK}"'
    return [
        (
            f'  {scope} ip saddr {settings["source"]} ip daddr '
            f'{settings["backend"]} tcp dport {BACKEND_PORT} accept'
        )
    ]


def local_backend_drop(value: dict) -> list:
    """Drop direct local connections to the metrics backend."""
    if not active(value):
        return []
    return [f'  ip daddr {manifest(value)["backend"]} tcp dport {BACKEND_PORT} drop']
