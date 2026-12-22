"""Derive the policy helper's immutable ceiling from normalized router intent.

This is a contract generator. Runtime admission remains gated until native and
translated guard wiring and persistent classification have been qualified.
"""

import hashlib
import ipaddress as ip
from collections.abc import Iterable
from urllib.parse import urlsplit

from lanrith.compiler import intent
from lanrith.compiler.dhcp import dhcp4, subnets
from lanrith.compiler.directory import directory_config
from lanrith.compiler.firewall import access
from lanrith.compiler.metrics import metrics
from lanrith.compiler.network import live, selectors, service_plane
from lanrith.compiler.network import uplink as wan_config
from lanrith.compiler.policy.runtime_contract import validate as validate_runtime_contract
from lanrith.compiler.radius.radius import directory_admission
from lanrith.compiler.routing import routing
from lanrith.compiler.translation import translation, tun_policy
from lanrith.compiler.validation import enabled, integer, text
from lanrith.contracts.release.release import canonical, require


def validate_delegation(value: dict) -> None:
    """Validate the network and endpoint ceilings for delegated policy."""
    limits = value.get('access', {}).get('delegation_limits', {})
    intent.fields(limits, {'networks', 'endpoints'})
    for selector in intent.sequence(limits.get('networks', [])):
        selectors.prefixes(value, selector)
    for entry in intent.sequence(limits.get('endpoints', [])):
        intent.fields(
            entry, {'name', 'addresses', 'ports', 'protocol'}, {'addresses', 'ports', 'protocol'}
        )
        if 'name' in entry:
            text(entry['name'], 96)
        selectors.endpoints(value, {'addresses': entry['addresses']})
        require(entry['protocol'] in ('tcp', 'udp'), 'Delegation endpoint requires TCP or UDP.')
        for port in intent.sequence(entry['ports'], 64, 1):
            integer(port, 1, 65535)


def validate_identity(value: dict) -> None:
    """Check the directory policy and its authorized access rules."""
    identity = value.get('identity', {})
    policy = identity.get('policy', {})
    intent.fields(policy, {'enabled', 'directory', 'networks'})
    if enabled(policy):
        directory_config.require_enabled(identity.get('directories', {}), policy.get('directory'))
        for key in intent.sequence(policy.get('networks'), 64, 1):
            selectors.selected_network(value, key)
    if any(
        rule.get('authorization') == 'directory'
        for rule in value.get('access', {}).get('rules', [])
    ):
        require(enabled(policy), 'Directory-authorized rules require an enabled identity policy.')


def _prefixes(value: Iterable[str]) -> list:
    return list(dict.fromkeys(str(ip.ip_network(prefix)) for prefix in value))


def _selector(value: dict, selected: dict, *, source: bool) -> dict:
    endpoint = access.selector(
        selected, value['networks'], value['hardware']['interfaces'], value['uplink'], source=source
    )
    return {
        key: entry
        for key, entry in {
            'interface': endpoint['interface'],
            'addresses': [str(p) for p in endpoint['addresses']]
            if endpoint['addresses'] is not None
            else None,
            'mac': endpoint['mac'],
        }.items()
        if entry is not None
    }


def core_services(value: dict) -> list:
    """Build fixed service connectivity from the same daemon/client geometry."""
    plane = service_plane.topology(value)
    result = []
    for kind in ('dns', 'ntp', 'authoritative', 'discovery', 'metrics', 'radius'):
        if kind not in plane['endpoints']:
            continue
        clients = {}
        for entry in (
            metrics.sources(value, fixed_only=True)
            if kind == 'metrics'
            else service_plane.clients(value, kind)
        ):
            network = value['networks'][entry['network']]
            require(
                network.get('forwarding', True), 'Core service client needs an ordinary attachment.'
            )
            clients.setdefault(network['name'], set()).update(entry['addresses'])
        if clients:
            result.append(
                {
                    'kind': kind,
                    'interface': plane['host_link'],
                    'addresses': plane['endpoints'][kind],
                    'clients': [
                        {'interface': interface, 'addresses': sorted(addresses)}
                        for interface, addresses in sorted(clients.items())
                    ],
                }
            )
    return result


def asymmetric_replies(value: dict) -> list:
    """Expand only the declared IPv6 return tuples; never infer initiations."""
    result = []
    for declaration in value.get('routing', {}).get('asymmetric_replies', []):
        for source in selectors.endpoints(value, declaration['from']):
            result.extend(
                {
                    'mode': declaration['mode'],
                    'source_interface': value['networks'][source['network']]['name'],
                    'source_addresses': _prefixes(source['addresses']),
                    'destination_interface': value['networks'][destination['network']]['name'],
                    'destination_addresses': _prefixes(destination['addresses']),
                }
                for destination in selectors.endpoints(value, declaration['to'])
            )
    return result


def nat64_egress(value: dict) -> list:
    """Describe existing translator source NAT without granting access.

    Addresses are the actual configured output-interface addresses, including
    additional attachment gateways. An empty WAN list requires a qualified
    runtime address producer; no address is guessed from its subnet.
    """
    components = [
        entry for entry in intent.translations(value).values() if entry['component'] == 'nat64'
    ]
    if not components:
        return []
    uplink = value['uplink']
    outputs = []
    for network in sorted(value['networks'].values(), key=lambda entry: entry['name']):
        if not network.get('forwarding', True):
            continue
        targets = [
            ip.ip_interface(address).network
            for address in network['addresses']
            if isinstance(ip.ip_interface(address), ip.IPv4Interface)
        ]
        targets += [
            ip.ip_network(prefix)
            for prefix in network.get('routed_prefixes', []) + network.get('additional_subnets', [])
            if isinstance(ip.ip_network(prefix), ip.IPv4Network)
        ]
        if not targets:
            continue
        addresses = sorted(
            {
                ip.ip_interface(address).ip
                for address in intent.gateway_addresses(network)
                if isinstance(ip.ip_interface(address), ip.IPv4Interface)
            }
        )
        require(addresses, 'NAT64 egress needs a configured IPv4 attachment address.')
        outputs.append(
            {
                'destination_interface': network['name'],
                'destinations': [
                    str(prefix)
                    for prefix in sorted(
                        set(targets),
                        key=lambda prefix: (int(prefix.network_address), prefix.prefixlen),
                    )
                ],
                'addresses': [str(address) for address in addresses],
            }
        )
    if uplink.get('ipv4', 'dhcp') != 'disabled':
        outputs.append(
            {
                'destination_interface': wan_config.links(value).logical,
                'destinations': ['0.0.0.0/0'],
                'addresses': [
                    str(address)
                    for address in sorted(
                        {
                            ip.ip_interface(address).ip
                            for address in uplink.get('addresses', [])
                            if isinstance(ip.ip_interface(address), ip.IPv4Interface)
                        }
                    )
                ],
            }
        )
    return [
        {'interface': component['interface'], **output}
        for component in sorted(components, key=lambda entry: entry['interface'])
        for output in outputs
    ]


def baseline(
    value: dict, retained_allocations: dict | None = None, *, access_backend: str = 'tun'
) -> dict:
    """Keep ordered owner intent separate from short-lived delegated grants."""
    policy = value.get('identity', {}).get('policy', {})
    require(
        policy.get('enabled', False), 'Policy helper contract requires an enabled identity policy.'
    )
    return _baseline(value, retained_allocations, access_backend)


def bounded_baseline(
    value: dict, accounts: dict[str, bytes] | None, retained_allocations: dict | None = None
) -> dict:
    """Construct the candidate paired backend input independently of directory.

    The installed backend selection is unchanged. The build caller supplies the
    effective admitted image registry after account overlays; nothing reads the
    owner configuration or account registry at runtime for this contract.
    """
    result = _baseline(value, retained_allocations, 'bounded')
    scopes = dhcp4.host_scopes(value, accounts)
    egress = nat64_egress(value)
    if scopes:
        result['network_model']['host_dhcp4'] = scopes
    if egress:
        result['network_model']['nat64_egress'] = egress
    if scopes or egress:
        result['generation'] = 'pending'
        result['generation'] = hashlib.sha256(canonical(result)).hexdigest()
    return result


def _network_zones(value: dict) -> tuple[list[dict], list[str], list[str]]:
    zones = []
    router = []
    management = []
    for key, network in value['networks'].items():
        router.extend(
            str(ip.ip_network(str(ip.ip_interface(a).ip)))
            for a in intent.gateway_addresses(network)
        )
        prefixes = [str(ip.ip_interface(a).network) for a in network['addresses']]
        prefixes += network.get('additional_subnets', []) + routing.routed_sources(value, key)

        if not network.get('forwarding', True):
            management.extend(prefixes)
            continue
        zones.append(
            {
                'role': key,
                'vlan': network.get('vlan', 0),
                'interfaces': [network['name']],
                'networks': _prefixes(prefixes),
            }
        )

    router.extend(
        str(ip.ip_network(str(ip.ip_interface(address).ip)))
        for address in value['uplink'].get('addresses', [])
    )
    return zones, router, management


def _access_rules(value: dict, access_backend: str) -> list[dict]:
    ordered = (
        intent.tun_access_rules(value)
        if access_backend in ('tun', 'bounded')
        else intent.access(value)['rules']
    )
    rules = []
    for rule in ordered:
        # The helper compiles connection initiations, not arbitrary packet-state
        # predicates. Reject unsupported predicates instead of discarding them.
        require(
            set(rule)
            <= {
                'action',
                'authorization',
                # The immutable TUN program checks a reservation locally.
                # This never delegates an unbound permission to the helper.
                'allow_unbound_destination',
                'from',
                'to',
                'protocol',
                'ports',
                'family',
                'name',
                'description',
                'states',
            }
            and set(rule.get('states', ['new', 'established', 'related']))
            == {'new', 'established', 'related'},
            'Policy helper contract does not support packet-state-specific access rules.',
        )

        item = {key: rule[key] for key in ('action', 'authorization', 'protocol')}
        item.update(
            {
                'from': [_selector(value, endpoint, source=True) for endpoint in rule['from']],
                'to': [_selector(value, endpoint, source=False) for endpoint in rule['to']],
            }
        )
        if 'ports' in rule:
            item['ports'] = sorted(rule['ports'])
        if 'family' in rule:
            item['family'] = 4 if rule['family'] == 'ipv4' else 6
        rules.append(item)
    return rules


def _core_egress(value: dict, access_backend: str) -> list[dict]:
    core_egress = service_plane.egress(value)
    if access_backend == 'tun' and (
        value['services']['dns'].get('upstreams') or value['services']['dns'].get('tls_forwarding')
    ):
        # The released schema only models iterative DNS. The TUN profile pins
        # the exact forward-only nft rules and does not delegate those paths.
        core_egress = [path for path in core_egress if path['kind'] not in ('dns', 'dns_tls')]
    elif access_backend == 'legacy':
        # Retained comparison builds generate a separate helper filter. Keep
        # its previously supported DNS transport behind the exact host rules.
        for path in core_egress:
            if path['kind'] == 'dns':
                path['destinations'] = ['::/0' if ':' in path['address'] else '0.0.0.0/0']
    return core_egress


def _baseline(value: dict, retained_allocations: dict | None, access_backend: str) -> dict:
    policy = value.get('identity', {}).get('policy', {})
    managed = policy.get('networks', []) if policy.get('enabled', False) else []
    zones, router, management = _network_zones(value)
    rules = _access_rules(value, access_backend)

    limits = value.get('access', {}).get('delegation_limits', {})
    protected = [
        {'protection_id': 'P01', 'networks': _prefixes(router + management), 'roles': []},
        {
            'protection_id': 'P03',
            'networks': _prefixes(str(p) for p in intent.service_networks(value)),
            'roles': [],
        },
    ]
    protected.extend(
        {
            'protection_id': 'P03',
            'networks': [str(p) for p in selectors.prefixes(value, selector)],
            'roles': [],
        }
        for selector in limits.get('networks', [])
    )

    endpoints = [
        {
            'protection_id': 'P02',
            'networks': _prefixes(router),
            'protocol': 'any',
            'ports': [],
            'destination_only': True,
        }
    ]
    endpoints.extend(
        {
            'protection_id': 'P02',
            'networks': _prefixes(
                address
                for item in intent.expand(value, {'addresses': endpoint['addresses']})
                for address in item['addresses']
            ),
            'protocol': endpoint['protocol'],
            'ports': sorted(endpoint['ports']),
            'destination_only': True,
        }
        for endpoint in limits.get('endpoints', [])
    )

    translations = intent.translations(value)
    source_manifests = translation.manifests(value, retained_allocations)
    core_egress = _core_egress(value, access_backend)
    n46 = translations.get('nat46')
    result = {
        'schema_version': 1,
        'generation': 'pending',
        'zones': zones,
        'protected_networks': protected,
        'protected_endpoints': endpoints,
        'retained_blocks': [],
        'nat64': [
            {
                'id': component['interface'],
                'prefix': component['prefix'],
                'scope': 'private' if component['interface'] == 'nat64-internal' else 'global',
                'source_pool': component['pool'],
                'source_mappings': [
                    {
                        'source': source,
                        'alias': target,
                        'ready': source in component['source_allocations']['active'],
                    }
                    for source, target in component['source_allocations']
                    .get('reserved', {})
                    .items()
                ],
            }
            for component in source_manifests
            if component['component'] == 'nat64'
        ],
        'nat46': [
            {'id': name, 'alias': entry['ipv4'], 'target': entry['ipv6'], 'ready': True}
            for name, entry in n46['mappings'].items()
        ]
        if n46
        else [],
        'nat46_pools': [n46['pool']] if n46 else [],
        'lease_seconds': 90,
        'refresh_seconds': 30,
        'maximum_devices': 4096,
        'maximum_tuples': 16384,
        'network_model': {
            'schema_version': 1,
            'managed_networks': managed,
            'uplink_interface': wan_config.links(value).logical,
            'rules': rules,
            'core_services': core_services(value),
            'core_egress': core_egress,
            'asymmetric_replies': asymmetric_replies(value),
            'uplink_nat': intent.uplink_nat(value),
            'service_prefixes': [str(prefix) for prefix in intent.service_networks(value)]
            if service_plane.topology(value)['endpoints']
            else [],
        },
    }
    if access_backend == 'tun' and policy.get('enabled') and live.active(value):
        result['network_model'].update(schema_version=2, live_wan=live.policy_contract(value))
    if n46:
        result['network_model']['nat46_prefix'] = n46['prefix']
    require(
        all(zone['networks'] for zone in zones)
        and all(p in {n['role'] for n in zones} for p in managed),
        'Policy helper needs an addressed ordinary network for each managed boundary.',
    )
    result['generation'] = hashlib.sha256(canonical(result)).hexdigest()
    return result


def runtime_contract(value: dict, *, access_backend: str = 'tun') -> dict:
    """Project only the immutable runtime inputs needed by the policy owner."""
    identity = value.get('identity', {})
    policy = identity.get('policy', {})
    require(policy.get('enabled', False), 'Policy runtime requires an enabled identity policy.')
    directory = identity['directories'][policy['directory']]
    endpoint = urlsplit(directory['url'])
    port = endpoint.port or (636 if endpoint.scheme == 'ldaps' else 389)
    host = '[' + endpoint.hostname + ']' if ':' in endpoint.hostname else endpoint.hostname
    directory_url = endpoint.scheme + '://' + host + ':' + str(port)
    translations = []
    if value.get('translation', {}).get('nat46', {}).get('enabled'):
        translations.append({'kind': 'nat46', 'manifest': '/usr/share/lanrith/nat46.json'})
    if value.get('translation', {}).get('nat64', {}).get('enabled'):
        translations.extend(
            [
                {'kind': 'nat64', 'manifest': '/usr/share/lanrith/nat64.json'},
                {'kind': 'nat64', 'manifest': '/usr/share/lanrith/nat64-internal.json'},
            ]
        )
    translations.sort(key=lambda item: (item['kind'], item['manifest']))
    collector = None
    radius = identity.get('radius', {})

    if directory_admission(value):
        admission_key = radius['admission']['network']
        admission = value['networks'][admission_key]
        ipv4 = next(
            ip.ip_interface(address).network
            for address in admission['addresses']
            if isinstance(ip.ip_interface(address), ip.IPv4Interface)
        )
        subnet_id = subnets.dhcp4_ids(value)[admission_key]
        attachment = value['hardware']['interfaces'][admission['interface']]['name']
        collector = {
            'radius_user': 'freerad',
            'nas_prefixes': sorted(
                {str(ip.ip_network(client['address'])) for client in radius['clients'].values()}
            ),
            'kea_user': '_kea',
            'kea_socket': '/run/lanrith-kea-leases/leases.sock',
            'subnet_id': subnet_id,
            'ipv4_prefix': str(ipv4),
            'vlan': admission['vlan'],
            'maximum_devices': 256,
            'interface': admission['name'],
            'parent': attachment,
        }
    contract = {
        'schema_version': 1,
        'profile_directory': '/etc/router-policy-agent/profile',
        'profile_metadata': '/usr/share/lanrith/policy-profile-metadata.json',
        'generation_directory': '/run/lanrith-policy/generation',
        'state_directory': '/var/lib/lanrith/policy-agent',
        'binding_directory': '/run/lanrith-policy/bindings',
        'nft_executable': '/usr/sbin/nft',
        'helper_executable': '/usr/bin/router-policy-helper',
        'recover_executable': '/usr/bin/router-policy-recover',
        'collector_executable': '/usr/bin/router-policy-collector',
        'managed_interfaces': sorted(
            {value['networks'][key]['name'] for key in policy['networks']}
        ),
        'directory': {
            'url': directory_url,
            'base_dn': directory['base_dn'],
            'bind_dn': directory['bind_dn'],
            'credential_name': directory['credential'],
            'ca_file': '/usr/share/lanrith/' + directory['ca_file'],
            **{key: directory[key] for key in ('search_mode', 'mapping') if key in directory},
        },
        'binding_collector': collector,
        'translation_manifests': translations,
    }

    require(access_backend in ('legacy', 'tun'), 'Unknown policy compiler.')
    if access_backend == 'tun':
        contract['backend'] = 'tun'
        contract['guard_interfaces'] = tun_policy.guard_interfaces(value)
    return contract


def _observation_socket(observer: dict | None, units: dict) -> str:
    """Install the optional named descriptor alongside the two mandatory policy sockets."""
    observation_unit = 'lanrith-policy-helper-observations.socket'
    observation_order = ''
    if observer is not None:
        units['usr/lib/systemd/system/' + observation_unit] = (
            '[Unit]\nDescription=Read-only policy observations\n'
            'ConditionPathIsSymbolicLink=!/run/lanrith-policy-observations\n'
            'ConditionPathIsSymbolicLink=!/run/lanrith-policy-observations/observations.sock\n'
            '[Socket]\nListenStream=/run/lanrith-policy-observations/observations.sock\n'
            'Service=lanrith-policy-helper.service\nFileDescriptorName=observations\n'
            f'SocketGroup={observer["gid"]}\nSocketMode=0660\nDirectoryMode=0755\n'
            'Backlog=16\nRemoveOnStop=yes\n'
        )
        observation_order = f'Wants={observation_unit}\nAfter={observation_unit}\n'
    return observation_order


def render(value: dict, *, observer: dict | None = None, access_backend: str = 'tun') -> dict:
    """Emit private runtime policy and complete public service ownership."""
    policy = value.get('identity', {}).get('policy', {})
    if not policy.get('enabled', False):
        return {}
    contract = runtime_contract(value, access_backend=access_backend)
    if observer is not None:
        contract['observer'] = observer
    if access_backend == 'tun':
        validate_runtime_contract(contract)
    translators = []
    if value.get('translation', {}).get('nat46', {}).get('enabled'):
        translators.append('lanrith-nat46.service')
    if value.get('translation', {}).get('nat64', {}).get('enabled'):
        translators += ['lanrith-nat64.service', 'lanrith-nat64-internal.service']
    translation_dependencies = (' ' + ' '.join(translators)) if translators else ''
    # A direct multi-user.target dependency would order boot behind the
    # helper's indefinite clock wait. Queue the stack independently instead.
    device_units = {
        'usr/lib/systemd/system/lanrith-policy-start.timer': (
            '[Unit]\nDescription=Start directory policy independently of core networking\n'
            '[Timer]\nOnBootSec=1s\nAccuracySec=1s\nUnit=lanrith-policy-helper.service\n'
        )
    }
    if access_backend == 'tun':
        # 99-systemd.rules exports these stable aliases after interface naming.
        devices = []
        units_dir = 'usr/lib/systemd/system/'
        for name in contract['guard_interfaces']:
            device = 'sys-subsystem-net-devices-' + name.replace('-', r'\x2d') + '.device'
            devices.append(device)
            device_units[units_dir + device + '.d/50-lanrith-policy.conf'] = (
                f'[Unit]\nDescription=Policy guard interface {name}\nJobRunningTimeoutSec=45s\n'
                'Wants=lanrith-policy-guard-retry.timer\n'
            )
        names = ' '.join(devices)
        device_units[units_dir + 'lanrith-policy-guards.service.d/50-links.conf'] = (
            f'[Unit]\nBindsTo={names}\nAfter={names}\n'
        )
        device_units[units_dir + 'lanrith-policy-guard-retry.timer'] = (
            '[Unit]\nDescription=Retry the declared policy stack after link arrival\n'
            + ''.join(
                f'ConditionPathExists=/sys/class/net/{name}\n'
                for name in contract['guard_interfaces']
            )
            + '[Timer]\nOnActiveSec=5s\nAccuracySec=1s\nRemainAfterElapse=no\n'
            'Unit=lanrith-policy-guard-retry.target\n'
        )
        # A timer aimed at the long-lived helper stays elapsed until the helper
        # stops. Replugging during its ordered stop would lose the new request.
        # This transient target waits out any teardown before queuing a start.
        device_units[units_dir + 'lanrith-policy-guard-retry.target'] = (
            '[Unit]\nDescription=Resume policy after ordered device teardown\n'
            'After=lanrith-policy-guards.service lanrith-policy-helper.service\n'
            'StopWhenUnneeded=yes\nOnSuccess=lanrith-policy-helper.service\n'
        )
    guards = (
        '[Unit]\nDescription=Install the image-owned policy guard schema\n'
        'Requires=nftables.service systemd-sysctl.service\nWants=systemd-networkd.service\n'
        'After=nftables.service systemd-networkd.service systemd-sysctl.service\n'
        'BindsTo=nftables.service\n'
        'Before=lanrith-policy-bootstrap.service\n\n'
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nUser=root\nGroup=root\nUMask=0077\n'
        'ExecStart=/usr/sbin/nft -f /etc/router-policy-agent/profile/load-guards.nft\n'
        'TimeoutStartSec=60s\n'
        'ExecStopPost=-/usr/sbin/nft flush set inet lanrith tp_started\n'
        'NoNewPrivileges=yes\nCapabilityBoundingSet=CAP_NET_ADMIN\nProtectSystem=strict\n'
        'ProtectHome=yes\n'
        'PrivateTmp=yes\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\nRestrictNamespaces=yes\n'
    )
    bootstrap = (
        '[Unit]\nDescription=Install and restore the image-owned policy guards\n'
        'Requires=var.mount lanrith-policy-guards.service' + translation_dependencies + '\n'
        'After=var.mount lanrith-policy-guards.service' + translation_dependencies + '\n'
        'Before=lanrith-policy-bindings.service lanrith-policy-helper.service\n\n'
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nUser=root\nGroup=root\nUMask=0077\n'
        'ExecStartPre=/usr/lib/lanrith/policy-runtime reset-bindings\n'
        'ExecStart=/usr/bin/router-policy-recover -config-directory /run/lanrith-policy/config '
        '-timeout 5s\nTimeoutStartSec=60s\n'
        'NoNewPrivileges=yes\nCapabilityBoundingSet=CAP_NET_ADMIN\n'
        'ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\n'
        'ReadWritePaths=/run /var/lib/lanrith/policy-agent\n'
        'RestrictAddressFamilies=AF_UNIX AF_NETLINK\nRestrictNamespaces=yes\n'
    )
    radius = value.get('identity', {}).get('radius', {})
    binding_dependencies = (
        ' kea-dhcp4-server.service freeradius.service' if radius.get('enabled', False) else ''
    )
    binding_groups = (
        'SupplementaryGroups=systemd-journal\n' if contract['binding_collector'] else ''
    )
    binding_families = 'AF_UNIX AF_NETLINK' if radius.get('enabled', False) else 'AF_UNIX'
    bindings_unit = (
        '[Unit]\nDescription=Refresh deny-by-default policy ownership evidence\n'
        'Requires=lanrith-policy-bootstrap.service' + binding_dependencies + '\n'
        'After=lanrith-policy-bootstrap.service' + binding_dependencies + '\n'
        'Before=lanrith-policy-helper.service\n\n'
        '[Service]\nType=exec\nUser=root\nGroup=root\nUMask=0077\n'
        'ExecStart=/usr/lib/lanrith/policy-runtime bindings-loop\nRestart=on-failure\n'
        'RestartSec=2s\n'
        + binding_groups
        + 'NoNewPrivileges=yes\nCapabilityBoundingSet=\nProtectSystem=strict\nProtectHome=yes\n'
        'PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n'
        'ProtectKernelLogs=yes\nProtectControlGroups=yes\n'
        'ReadWritePaths=/run/lanrith-policy/bindings /run/lanrith-policy/collector\n'
        'RestrictAddressFamilies=' + binding_families + '\n'
        'RestrictNamespaces=yes\nRestrictRealtime=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n'
        'MemoryMax=128M\nMemorySwapMax=0\nTasksMax=32\nLimitNOFILE=1024\n'
    )
    observation_order = _observation_socket(observer, device_units)
    # The sealed helper extends the startup timeout while it waits for kernel
    # time. The reader stays ordered after READY and fresh binding validation.
    helper = (
        '[Unit]\nDescription=Enforce image-bounded directory policy\n'
        'Wants=lanrith-policy-reader.service\n'
        'Wants=time-sync.target\nAfter=time-sync.target\n'
        + ('Wants=lanrith-wan.service\nAfter=lanrith-wan.service\n' if live.active(value) else '')
        + observation_order
        + 'Requires=lanrith-policy-bootstrap.service lanrith-policy-bindings.service '
        'lanrith-policy-helper-requests.socket lanrith-policy-helper-status.socket\n'
        'After=lanrith-policy-bootstrap.service lanrith-policy-bindings.service '
        'lanrith-policy-helper-requests.socket lanrith-policy-helper-status.socket\n\n'
        '[Service]\nType=notify\nNotifyAccess=main\nTimeoutStartSec=200s\n'
        'Environment=GOMAXPROCS=2 GOMEMLIMIT=400MiB\n'
        'ExecStart=/usr/bin/router-policy-helper -config-directory /run/lanrith-policy/config '
        '-binding-directory /run/lanrith-policy/bindings\n'
        'ExecStopPost=-/usr/bin/router-policy-recover -config-directory '
        '/run/lanrith-policy/config -timeout 5s\n'
        'Sockets=lanrith-policy-helper-requests.socket lanrith-policy-helper-status.socket\n'
        'Restart=on-failure\nRestartMode=direct\nRestartSec=2s\n'
        'TimeoutStopSec=10s\nUser=root\nGroup=root\nUMask=0077\n'
        'NoNewPrivileges=yes\nCapabilityBoundingSet=CAP_NET_ADMIN\nProtectSystem=strict\n'
        'ProtectHome=yes\n'
        'PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\n'
        'ProtectKernelLogs=yes\nProtectControlGroups=yes\n'
        'ReadWritePaths=/run/lanrith-policy /var/lib/lanrith/policy-agent\n'
        'RestrictAddressFamilies=AF_UNIX AF_NETLINK\nRestrictNamespaces=yes\nRestrictRealtime=yes\n'
        'RestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryMax=512M\nMemorySwapMax=0\n'
        'TasksMax=64\nLimitNOFILE=4096\n'
    )
    # DirectoryMode applies to a directory mount point. For a file mount,
    # systemd can create its parent with 0755, which reset-bindings rejects.
    # Both mounts run before local-fs.target, so their prerequisite must too.
    prepare = 'lanrith-policy-directories.service'
    device_units['usr/lib/systemd/system/' + prepare] = (
        '[Unit]\nDescription=Prepare private policy mount directories\n'
        'DefaultDependencies=no\nConflicts=shutdown.target\nBefore=shutdown.target\n\n'
        '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
        'RuntimeDirectory=lanrith-policy lanrith-policy/generation\n'
        'RuntimeDirectoryMode=0700\nExecStart=/usr/bin/true\n'
    )

    mounts = []
    # The helper and recovery process share generation/.lock. Bind only the
    # immutable input there so both can open the same lock on the private tmpfs.
    for name in ('config', 'generation/generation.json'):
        unit = r'run-lanrith\x2dpolicy-' + name.replace('/', '-') + '.mount'
        device_units['usr/lib/systemd/system/' + unit] = (
            '[Unit]\nDescription=Expose signed policy ' + name + '\n'
            f'Requires={prepare}\nAfter={prepare}\n\n'
            '[Mount]\nWhat=/etc/router-policy-agent/' + name + '\n'
            'Where=/run/lanrith-policy/'
            + name
            + '\nType=none\nOptions=bind,ro\nDirectoryMode=0700\n'
        )
        mounts.append(unit)
    bootstrap = bootstrap.replace(
        '[Unit]\n',
        '[Unit]\nRequires=' + ' '.join(mounts) + '\nAfter=' + ' '.join(mounts) + '\n',
    )
    reader = (
        '[Unit]\nDescription=Read fresh directory policy over verified TLS\n'
        'Requires=lanrith-policy-helper.service\n'
        'After=lanrith-policy-helper.service '
        'systemd-networkd.service\n\n'
        '[Service]\nType=exec\nUser=router-policy-reader\nGroup=router-policy-reader\n'
        'ExecStart=/usr/bin/router-policy-reader -config-directory '
        '/etc/router-policy-agent/reader\n'
        'StandardError=journal\nRestart=on-failure\nRestartSec=5s\nUMask=0077\n'
        'NoNewPrivileges=yes\nCapabilityBoundingSet=\n'
        'ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n'
        'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\n'
        'ProtectControlGroups=yes\n'
        'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nRestrictNamespaces=yes\n'
        'RestrictRealtime=yes\n'
        'RestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryMax=256M\nMemorySwapMax=0\n'
        'TasksMax=64\nLimitNOFILE=1024\n'
    )
    return {
        **device_units,
        **(
            {'etc/xtables/connlabel.conf': '127 lanrith-identity\n'}
            if access_backend == 'tun'
            else {}
        ),
        'etc/router-policy-agent/runtime/runtime.json': canonical(contract).decode(),
        # nft sends the complete immutable schema as one atomic transaction and
        # the helper inspects the complete listing. Bound both directions to the
        # same 16 MiB limit already enforced by the policy process.
        'usr/lib/sysctl.d/60-lanrith-policy-netlink.conf': (
            'net.core.wmem_max = 16777216\nnet.core.rmem_max = 16777216\n'
        ),
        # Create at first boot without changing a retained store's ownership
        # or mode before bootstrap checks it.
        'usr/lib/systemd/system/lanrith-policy-guards.service': guards,
        'usr/lib/systemd/system/lanrith-policy-bootstrap.service': bootstrap,
        'usr/lib/systemd/system/lanrith-policy-bindings.service': bindings_unit,
        'usr/lib/systemd/system/lanrith-policy-helper.service': helper,
        'usr/lib/systemd/system/lanrith-policy-reader.service': reader,
    }
