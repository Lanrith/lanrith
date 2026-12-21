"""Compile link readiness and IPv6 client delivery from router intent."""

from __future__ import annotations

import ipaddress as ip

from lanrith.compiler import intent
from lanrith.compiler.network import pppoe, selectors, service_plane
from lanrith.compiler.network import uplink as wan_config
from lanrith.compiler.routing import routing
from lanrith.compiler.translation import tun_policy
from lanrith.contracts.release.release import require

GLOBAL_UNICAST = ip.ip_network('2000::/3')


def families(addresses: list[str]) -> str:
    """Return the networkd address family setting for the supplied addresses."""
    versions = {ip.ip_interface(a).version for a in addresses}
    return 'both' if versions == {4, 6} else 'ipv6' if versions == {6} else 'ipv4'


def requires_carrier(network: dict) -> bool:
    """Check whether network readiness requires an active carrier."""
    return not (
        network.get('role') == 'management'
        and 'vlan' not in network
        and families(network['addresses']) == 'ipv4'
    )


def required_uplink_families(uplink: dict) -> list:
    """List the address families required for uplink readiness."""
    return [
        family
        for family, default in (('ipv4', 'dhcp'), ('ipv6', 'ra'))
        if uplink.get(family, default) != 'disabled'
    ]


def required_addresses(uplink: dict) -> list[str]:
    """Allow a link-local next hop without a global WAN address for prefix-only leases."""
    required = required_uplink_families(uplink)
    if 'prefix_delegation' in uplink and uplink.get('ipv6', 'ra') == 'ra':
        required.remove('ipv6')
    return required


def provider_sources(value: dict, network: dict, prefixes: list[str] | None = None) -> list:
    """Collect routed IPv6 sources within the delegated provider prefix."""
    allocation = value['uplink'].get('downstream_prefix')
    if not allocation:
        return []
    pool = ip.ip_network(allocation)
    prefixes = network['addresses'] if prefixes is None else prefixes
    networks = (ip.ip_interface(address).network for address in prefixes)
    return list(
        ip.collapse_addresses(
            p
            for p in networks
            if p.version == intent.IPV6 and p.subnet_of(GLOBAL_UNICAST) and p.subnet_of(pool)
        )
    )


def routed(value: dict, network: dict) -> bool:
    """Check whether a network uses routed IPv6 delivery."""
    if 'ipv6_delivery' in network:
        return network['ipv6_delivery'] == 'routed'
    return (
        value['uplink'].get('delivery', 'routed') == 'routed'
        and network.get('forwarding', True)
        and (bool(provider_sources(value, network)) or 'gua_subnet_id' in network)
    )


def upstream_routes(value: dict, network: dict) -> list:
    """Combine explicit upstream routes and private IPv6 service destinations."""
    routes = [ip.ip_network(a) for a in network.get('ipv6_upstream_routes', [])]
    routes.extend(ip.ip_network(a) for a in value['uplink'].get('private_services', []) if ':' in a)
    return list(ip.collapse_addresses(routes))


def local_routes(value: dict, key: str) -> list:
    """Keep off-link services and routed LAN destinations reachable without a default."""
    network = value['networks'][key]
    routes = set(upstream_routes(value, network))
    for service in ('dns', 'ntp'):
        if network[service]:
            routes.update(
                ip.ip_network(a) for a in intent.service_addresses(value, service) if ':' in a
            )
    for other_key, other in value['networks'].items():
        sources = other.get('routed_prefixes', []) + routing.routed_sources(value, other_key)
        if other_key != key:
            sources += intent.gateway_addresses(other)
        routes.update(ip.ip_interface(a).network for a in sources if ':' in a)
    for route in value.get('routing', {}).get('static_routes', []):
        routes.update(p for p in selectors.prefixes(value, route['to']) if p.version == intent.IPV6)
    routes.update(
        ip.ip_network(t['prefix'])
        for t in intent.translations(value).values()
        if t['component'] == 'nat64'
    )
    return list(ip.collapse_addresses(routes))


def _validate_on_link_internet(value: dict) -> None:
    """Require a delivery choice when an Internet grant would be silently limited."""
    if value['uplink'].get('delivery') != 'on_link':
        return

    candidates = {
        network['name']: (key, provider_sources(value, network))
        for key, network in value['networks'].items()
        if network.get('forwarding', True) and 'ipv6_delivery' not in network
    }
    if not any(prefixes for _, prefixes in candidates.values()):
        return

    compiler = tun_policy.Compiler(value)
    wan = value['hardware']['interfaces'][value['uplink']['interface']]['name']
    for rule in intent.access(value)['rules']:
        if (
            rule['action'] != 'allow'
            or rule.get('family') == 'ipv4'
            or rule['protocol'] == 'icmp'
            or rule.get('direction') == 'reply'
            or 'new' not in rule.get('states', ['new'])
        ):
            continue

        # A specific upstream service or a translator does not imply a
        # default route. Match the native WAN view of the expanded rule.
        if not any(
            device == wan and prefix.prefixlen == 0
            for entry in rule['to']
            for device, prefix in compiler.targets(compiler.endpoint(entry, source=False), 6)
        ):
            continue

        for entry in rule['from']:
            source = compiler.endpoint(entry, source=True)
            for device, prefix, _ in compiler.sources(source, 6):
                if device not in candidates:
                    continue
                key, prefixes = candidates[device]
                require(
                    not any(prefix.overlaps(lan) for lan in prefixes),
                    f'IPv6 internet access on {key} needs networks.{key}.ipv6_delivery '
                    'with an on-link uplink. Choose routed when the upstream routes this '
                    'prefix back to the router, or local to omit native internet forwarding.',
                )


def validate(value: dict) -> None:
    """Check IPv6 delivery, provider routes and translator advertisements."""
    uplink = value['uplink']
    require(
        type(uplink.get('required_for_online', False)) is bool
        and (not uplink.get('required_for_online') or required_uplink_families(uplink)),
        'A required uplink needs at least one enabled address family.',
    )
    _validate_on_link_internet(value)
    compiler = None
    for network in value['networks'].values():
        require(
            network.get('ipv6_delivery', 'local') in ('local', 'routed'),
            'Unknown IPv6 client delivery model.',
        )
        if 'ipv6_delivery' in network or 'ipv6_upstream_routes' in network:
            require(
                any(':' in a for a in network['addresses']),
                'IPv6 client delivery needs an IPv6 LAN.',
            )
        if routed(value, network):
            require(
                network.get('forwarding', True)
                and (provider_sources(value, network) or 'gua_subnet_id' in network)
                and uplink.get('ipv6', 'ra') != 'disabled',
                'Routed IPv6 clients need a LAN prefix within the declared downstream allocation.',
            )
        for route in intent.sequence(network.get('ipv6_upstream_routes', []), 32):
            prefix = intent.network(route, 6)
            require(
                prefix.prefixlen > 0
                and (
                    prefix.subnet_of(GLOBAL_UNICAST) or prefix.subnet_of(ip.ip_network('fc00::/7'))
                )
                and uplink.get('ipv6', 'ra') != 'disabled',
                'An IPv6 upstream route must identify an assigned unicast destination.',
            )
        selected = network.get('pref64')
        if selected is None and 'pref64' not in network:
            continue
        require(
            selected in ('nat64', 'nat64-internal')
            and selected in intent.translations(value)
            and network.get('ra')
            and network.get('forwarding', True),
            'PREF64 requires an enabled NAT64 translator on a forwarding RA network.',
        )
        if compiler is None:
            compiler = tun_policy.Compiler(value)
        require(
            has_translation_grant(value, network, compiler, selected),
            'PREF64 requires an IPv6 access grant from this LAN to the selected translator.',
        )


def has_translation_grant(
    value: dict, network: dict, compiler: tun_policy.Compiler, selected: str
) -> bool:
    """Check whether a network has an access grant for the selected translator."""
    lan = [ip.ip_interface(a).network for a in network['addresses'] if ':' in a]
    for rule in intent.access(value)['rules']:
        if (
            rule['action'] != 'allow'
            or rule.get('family') == 'ipv4'
            or rule['protocol'] not in ('any', 'tcp', 'udp', 'icmpv6')
            or rule.get('direction') == 'reply'
            or 'new' not in rule.get('states', ['new'])
        ):
            continue
        sources = (compiler.endpoint(entry, source=True) for entry in rule['from'])
        if not any(
            src['interface'] in (None, network['name'])
            and (
                src['addresses'] is None
                or any(
                    a.version == intent.IPV6 and a.overlaps(p)
                    for a in src['addresses']
                    for p in lan
                )
            )
            for src in sources
        ):
            continue
        if any(
            device == selected
            for entry in rule['to']
            for device, prefix in compiler.targets(compiler.endpoint(entry, source=False), 6)
        ):
            return True
    return False


def pref64_units(value: dict) -> dict:
    """Expose immutable RA fragments only while the selected translator is active."""
    files = {}
    for translator in sorted({n['pref64'] for n in value['networks'].values() if 'pref64' in n}):
        unit = f'lanrith-pref64-{translator}.service'
        owner = f'lanrith-{translator}.service'
        fragment = f'/usr/lib/lanrith/networkd/pref64-{translator}.conf'
        prefix = intent.translations(value)[translator]['prefix']
        files[fragment[1:]] = f'[IPv6PREF64Prefix]\nPrefix={prefix}\nLifetimeSec=1800\n'
        directories = [
            f'/run/systemd/network/40-{key}.network.d'
            for key, n in sorted(value['networks'].items())
            if n.get('pref64') == translator
        ]
        files[f'usr/lib/tmpfiles.d/lanrith-pref64-{translator}.conf'] = ''.join(
            f'd {directory} 0755 root root -\n' for directory in directories
        )
        paths = [directory + '/60-lanrith-pref64.conf' for directory in directories]
        files[f'etc/systemd/system/{owner}.d/65-lanrith-pref64.conf'] = f'[Unit]\nWants={unit}\n'
        files['usr/lib/systemd/system/' + unit] = (
            f'[Unit]\nDescription=Advertise the active {translator} prefix\nBindsTo={owner}\n'
            f'After={owner} systemd-networkd.service systemd-tmpfiles-setup.service\n'
            '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
            + ''.join(f'ExecStart=/usr/bin/ln -sfn {fragment} {path}\n' for path in paths)
            + 'ExecStartPost=/usr/bin/networkctl reload\n'
            + 'ExecStopPost=/usr/bin/rm -f '
            + ' '.join(paths)
            + '\n'
            + 'ExecStopPost=/usr/bin/networkctl reload\n'
            + 'TimeoutStartSec=30s\nTimeoutStopSec=30s\nNoNewPrivileges=yes\n'
            + 'CapabilityBoundingSet=\nProtectSystem=strict\nReadWritePaths='
            + ' '.join(directories)
            + '\n'
            + 'ProtectHome=yes\nPrivateTmp=yes\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\n'
        )
    return files


def bus_policy() -> str:
    """Generate the D-Bus policy used to manage the network configuration."""
    # Debian 257.13 reads these lists before its polkit checks. All runtime
    # DNS/NTP server settings on this image come from the compiled profile.
    members = (
        'SetNTP',
        'SetLinkNTP',
        'SetDNSSECNegativeTrustAnchors',
        'SetLinkDNSSECNegativeTrustAnchors',
    )
    rules = ''.join(
        f'    <deny send_destination="org.freedesktop.network1" send_member="{member}"/>\n'
        for member in members
    )
    return (
        '<busconfig>\n  <policy context="default">\n' + rules + '  </policy>\n'
        '  <policy user="root">\n    <allow send_destination="org.freedesktop.network1"/>\n'
        '  </policy>\n</busconfig>\n'
    )


def _physical_links(value: dict) -> dict[str, str]:
    interfaces = value['hardware']['interfaces']
    wan = value['uplink']
    files = {}
    for key, interface in interfaces.items():
        kind, selector = next(iter(interface['match'].items()))
        match = {'mac': 'MACAddress', 'path': 'Path', 'driver': 'Driver'}[kind]
        files[f'etc/systemd/network/10-{key}.link'] = (
            # VLANs inherit their parent's MAC; they keep their netdev names.
            f'[Match]\n{match}={selector}\nKind=!vlan\n\n[Link]\nName={interface["name"]}\n'
            f'MTUBytes={interface.get("mtu", 1500)}\n'
        )
        if key == wan['interface'] and 'mac_address' in wan:
            files[f'etc/systemd/network/10-{key}.link'] += (
                f'MACAddressPolicy=none\nMACAddress={wan["mac_address"]}\n'
            )
        if interface.get('state') == 'down':
            files[f'etc/systemd/network/15-{key}-disabled.network'] = (
                f'[Match]\nName={interface["name"]}\n\n[Link]\nActivationPolicy=always-down\n'
                'RequiredForOnline=no\n\n[Network]\nLinkLocalAddressing=no\nDHCP=no\n'
                'IPv6AcceptRA=no\n'
            )

    return files


def _bearer(name: str, vlan: str | None = None) -> str:
    return (
        f'[Match]\nName={name}\n\n[Link]\nRequiredForOnline=no\n\n[Network]\n'
        'DHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\nLLMNR=no\nMulticastDNS=no\n'
        + (f'VLAN={vlan}\n' if vlan else '')
    )


def _wan_layers(value: dict) -> dict[str, str]:
    wan = value['uplink']
    links = wan_config.links(value)
    files = pppoe.render(value)
    if 'vlan' in wan:
        files['etc/systemd/network/16-wan.network'] = _bearer(links.physical, links.bearer)
        files['etc/systemd/network/17-wan.netdev'] = (
            f'[NetDev]\nName={links.bearer}\nKind=vlan\n\n[VLAN]\nId={wan["vlan"]}\n'
        )
    if 'pppoe' in wan:
        files['etc/systemd/network/18-pppoe.network'] = _bearer(links.bearer)

    files['etc/systemd/network/20-uplink.network'] = _uplink_network(value)
    return files


def _dhcp(wan: dict) -> str:
    ipv4 = wan.get('ipv4', 'dhcp') == 'dhcp'
    if wan_config.dhcp6(wan):
        return 'yes' if ipv4 else 'ipv6'
    return 'ipv4' if ipv4 else 'no'


def _lease_settings(wan: dict) -> str:
    text = '\n[DHCPv4]\nUseDNS=no\nUseNTP=no\nUseHostname=no\n'
    if 'mtu' in wan:
        text += 'UseMTU=no\n'
    if wan_config.accepts_ra(wan):
        text += '\n[IPv6AcceptRA]\nDHCPv6Client=no\nUseDNS=no\n'
        if wan.get('ipv6') == 'dhcp':
            text += 'UseAutonomousPrefix=no\n'
        if 'mtu' in wan or 'pppoe' in wan:
            text += 'UseMTU=no\n'
        if 'pppoe' in wan:
            text += 'UseGateway=no\n'
    if wan_config.dhcp6(wan):
        text += (
            '\n[DHCPv6]\nWithoutRA=solicit\nUseDNS=no\nUseNTP=no\nSendHostname=no\n'
            f'UseAddress={"yes" if wan.get("ipv6") == "dhcp" else "no"}\n'
            f'UseDelegatedPrefix={"yes" if "prefix_delegation" in wan else "no"}\n'
        )
        if 'dhcpv6_duid' in wan:
            text += f'DUIDType={wan["dhcpv6_duid"]}\n'
        delegation = wan.get('prefix_delegation', {})
        if hint := delegation.get('hint'):
            requested = delegation.get('expected_prefix', f'::/{hint}')
            text += f'PrefixDelegationHint={requested}\n'

    return text


def _uplink_network(value: dict) -> str:
    uplink = value['uplink']
    proxy_addresses = service_plane.topology(value)['proxy']
    links = wan_config.links(value)
    wan_ready = 'RequiredForOnline=no'
    if uplink.get('required_for_online'):
        required = required_addresses(uplink)
        if required:
            family = 'both' if set(required) == {'ipv4', 'ipv6'} else required[0]
            wan_ready = f'RequiredForOnline=routable\nRequiredFamilyForOnline={family}'
        else:
            wan_ready = 'RequiredForOnline=degraded'

    addresses = uplink.get('addresses', [])
    gateways = uplink.get('gateways', [])
    if 'pppoe' in uplink:
        # IPCP owns the point-to-point IPv4 address and route.
        addresses = [a for a in addresses if ':' in a]
        gateways = [g for g in gateways if ':' in g]
    elif 'mtu' in uplink:
        wan_ready += f'\nMTUBytes={links.mtu}'

    text = (
        f'[Match]\nName={links.logical}\n\n[Link]\n{wan_ready}\n\n[Network]\n'
        f'DHCP={_dhcp(uplink)}\n'
        f'IPv6AcceptRA={"yes" if wan_config.accepts_ra(uplink) else "no"}\n'
        f'IPv6ProxyNDP={"yes" if proxy_addresses else "no"}\n'
        + ''.join(f'IPv6ProxyNDPAddress={address}\n' for address in proxy_addresses)
        + 'LLMNR=no\nMulticastDNS=no\n'
        + ('KeepConfiguration=static\n' if 'pppoe' in uplink else '')
        + (
            'LinkLocalAddressing=no\n'
            if uplink.get('ipv6') == 'disabled'
            else 'LinkLocalAddressing=ipv6\n'
        )
        + ''.join(f'Address={address}\n' for address in addresses)
        + ''.join(f'Gateway={gateway}\n' for gateway in gateways)
        + _lease_settings(uplink)
    )
    if 'upload_shaping' in uplink:
        text += (
            '\n[CAKE]\nParent=root\nBandwidth='
            + str(uplink['upload_shaping']['mbps'])
            + 'M\nFlowIsolationMode=dual-src-host\nNAT=yes\n'
            'PriorityQueueingPreset=besteffort\nSplitGSO=yes\n'
        )

    return text


def _advertisement(value: dict, key: str, network: dict) -> str:
    text = '\n[IPv6SendRA]\n'
    local_only = (
        not routed(value, network) or 'gua_subnet_id' in network or 'pppoe' in value['uplink']
    )
    if local_only:
        text += 'RouterLifetimeSec=0\n'
    if network.get('dns'):
        resolvers = intent.service_addresses(value, 'dns')[1:]
        text += 'DNS=' + ' '.join(resolvers) + '\nEmitDNS=yes\n'
    else:
        text += 'EmitDNS=no\n'
    if local_only:
        for route in local_routes(value, key):
            text += f'\n[IPv6RoutePrefix]\nRoute={route}\n'
    for address in network['addresses']:
        parsed = ip.ip_interface(address)
        if parsed.version == intent.IPV6:
            text += f'\n[IPv6Prefix]\nPrefix={parsed.network}\n'

    return text


def _delegation(value: dict, identifier: int) -> str:
    # The lease monitor enables announcement after checking the ISP's actual
    # prefix against reserved networks and the assigned gateway on this LAN.
    return (
        'DHCPPrefixDelegation=yes\n\n[DHCPPrefixDelegation]\n'
        f'UplinkInterface={wan_config.links(value).logical}\n'
        f'SubnetId={identifier:#x}\nAssign=yes\nToken=::1\n'
        'Announce=no\n'
    )


def _lan_network(value: dict, key: str, network: dict) -> str:
    family = families(network['addresses'])
    offline_management = not requires_carrier(network)
    if 'namespace' in network:
        ready = 'RequiredForOnline=no'
    else:
        state = 'no-carrier' if offline_management else 'routable'
        ready = f'RequiredForOnline={state}\nRequiredFamilyForOnline={family}'
    text = f'[Match]\nName={network["name"]}\n\n[Link]\n{ready}\n\n[Network]\n'
    if offline_management:
        text += 'ConfigureWithoutCarrier=yes\n'
    text += ''.join(f'Address={address}\n' for address in intent.gateway_addresses(network))
    text += 'IPv6AcceptRA=no\nIPv6SendRA=' + ('yes' if network.get('ra') else 'no') + '\n'
    text += (
        'LinkLocalAddressing='
        + ('ipv6' if any(':' in a for a in network['addresses']) else 'no')
        + '\n'
    )
    text += 'LLMNR=no\nMulticastDNS=no\n'
    if 'gua_subnet_id' in network:
        text += _delegation(value, network['gua_subnet_id'])
    if network.get('ra'):
        text += _advertisement(value, key, network)

    return text + routing.static_routes(value, key)


def render(value: dict) -> dict[str, str]:
    """Generate networkd link, address, route advertisement and online readiness files."""
    # FRR and the service/translation runtimes own routes outside .network
    # files. Networkd must preserve both those routes and their nexthop objects
    # when it restarts; keeping BGP sessions up does not restore deleted routes.
    files = {
        'etc/systemd/networkd.conf.d/60-lanrith-route-owners.conf': (
            '[Network]\nManageForeignRoutes=no\nManageForeignNextHops=no\n'
        ),
    }
    interfaces, networks = value['hardware']['interfaces'], value['networks']
    files.update(_physical_links(value))
    files['etc/dbus-1/system.d/60-lanrith-network1.conf'] = bus_policy()
    files.update(_wan_layers(value))

    uplink = value['uplink']
    wait_links = [wan_config.links(value).logical] if uplink.get('required_for_online') else []
    parents = {}
    for key, network in networks.items():
        if 'vlan' in network:
            files[f'etc/systemd/network/30-{key}.netdev'] = (
                f'[NetDev]\nName={network["name"]}\nKind=vlan\n\n[VLAN]\nId={network["vlan"]}\n'
            )
            parents.setdefault(interfaces[network['interface']]['name'], []).append(network['name'])
        if 'namespace' not in network:
            wait_links.append(network['name'])
        files[f'etc/systemd/network/40-{key}.network'] = _lan_network(value, key, network)

    for parent, vlans in parents.items():
        require(
            not any(n['name'] == parent for n in networks.values()),
            'Use tagged networks on a trunk, or an explicitly separate untagged interface.',
        )
        files[f'etc/systemd/network/25-{parent}-trunk.network'] = (
            f'[Match]\nName={parent}\n\n[Network]\nLinkLocalAddressing=no\n'
            + ''.join(f'VLAN={vlan}\n' for vlan in vlans)
        )
    files.update(pref64_units(value))
    waiter = 'etc/systemd/system/systemd-networkd-wait-online.service.d/60-lanrith.conf'
    if wait_links:
        selection = ' '.join('--interface=' + name for name in sorted(wait_links))
        files[waiter] = (
            '[Service]\nExecStart=\nExecStart=/usr/lib/systemd/systemd-networkd-wait-online '
            + selection
            + ' --timeout=30\n'
        )
    else:
        # Namespace-owned LANs have their own readiness contract.
        files[waiter] = '[Unit]\nConditionPathExists=/etc/lanrith/enable-network-wait-online\n'

    return files
