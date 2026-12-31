"""Generate baseline guards and service rules from declared router intent."""

import ipaddress
from ipaddress import IPv4Address
from socket import INADDR_ANY

from lanrith.compiler import intent
from lanrith.compiler.directory import directory_config
from lanrith.compiler.discovery import discovery
from lanrith.compiler.extensions import extension_network
from lanrith.compiler.firewall import access
from lanrith.compiler.firewall.sets import addresses, prefixes, values
from lanrith.compiler.metrics import metrics
from lanrith.compiler.network import live, networkd, selectors, service_plane
from lanrith.compiler.network import uplink as wan_config
from lanrith.compiler.radius import observation as radius_observation
from lanrith.compiler.routing import routing
from lanrith.compiler.snmp import snmp
from lanrith.compiler.translation import nat46, nat64, public_nat64, tun_policy
from lanrith.contracts.firewall.paths import FLOOR, FORWARDING, HARDENING
from lanrith.contracts.network.wan import LEASE_SECONDS
from lanrith.contracts.release.release import require

UNSPECIFIED_IPV4 = str(IPv4Address(INADDR_ANY))

NETWORKD_FIREWALL_DROP_IN = (
    'etc/systemd/system/systemd-networkd.service.d/60-lanrith-firewall-floor.conf'
)
ERRORS6 = 'destination-unreachable, packet-too-big, time-exceeded, parameter-problem'
NEIGHBOURS = 'nd-neighbor-solicit, nd-neighbor-advert'
POLICY_FORWARD_MARKS = (
    '0xb1000000',
    '0xb2000000',
    '0xb3000000',
    '0xd1000000',
    '0xd2000000',
    '0xd3000000',
    '0xd4000000',
    '0xd5000000',
    '0xd6000000',
    '0xf1000000',
    '0xf2000000',
    '0xf3000000',
    '0xf4000000',
    '0xf5000000',
    '0xf6000000',
)
NAT64_TARGET_MARKS = ('0xd7000000', '0xd8000000', '0xd9000000', '0xda000000')


def sysctls() -> str:
    """Generate the kernel settings used by the router firewall."""
    lines = []
    for family in ('ipv4', 'ipv6'):
        # Defaults protect later links; globs also fix already-present links,
        # including names with dots. IPv6 zero still permits type-2 headers.
        for scope in ('all', 'default', '*'):
            lines.append(
                f'net/{family}/conf/{scope}/accept_source_route={-1 if family == "ipv6" else 0}'
            )
            lines.append(f'net/{family}/conf/{scope}/accept_redirects=0')
            if family == 'ipv4':
                lines.extend(
                    f'net/ipv4/conf/{scope}/{option}=0'
                    for option in ('secure_redirects', 'send_redirects')
                )
    lines += [
        'net.ipv4.tcp_syncookies=1',
        'net.ipv4.icmp_echo_ignore_broadcasts=1',
        'net.ipv4.icmp_ignore_bogus_error_responses=1',
    ]
    return '\n'.join(lines) + '\n'


def activation(value: dict) -> dict:
    """Generate the units and dependencies that activate the firewall."""
    rescue = [
        value['networks'][key]
        for key in value['administration']['networks']
        if value['networks'][key].get('role') == 'management'
        and 'namespace' not in value['networks'][key]
    ]
    port = value['administration'].get('ssh_port', 22)
    incoming = ['iifname "lo" accept']
    outgoing = [*metrics.local_backend_drop(value), 'oifname "lo" accept']
    for network in rescue:
        name = network['name']
        for gateway in map(ipaddress.ip_interface, network['addresses']):
            family = 'ip' if gateway.version == intent.IPV4 else 'ip6'
            incoming.append(
                f'iifname "{name}" {family} saddr {gateway.network} {family} daddr {gateway.ip} '
                f'tcp dport {port} ct state {{ new, established }} accept'
            )
            outgoing.append(
                f'oifname "{name}" {family} saddr {gateway.ip} {family} daddr {gateway.network} '
                f'tcp sport {port} ct direction reply ct state established accept'
            )
        if addresses(network, 6):
            for rules, direction in ((incoming, 'iifname'), (outgoing, 'oifname')):
                rules.append(
                    f'{direction} "{name}" ip6 hoplimit 255 icmpv6 type {{ {NEIGHBOURS} }} '
                    'icmpv6 code 0 accept'
                )
    floor = [
        'destroy table inet lanrith_recovery',
        'table inet lanrith_recovery {',
        'chain input { type filter hook input priority filter - 1; policy drop;',
        *incoming,
        '}',
        'chain forward { type filter hook forward priority filter - 1; policy drop; }',
        'chain output { type filter hook output priority filter - 1; policy drop;',
        *outgoing,
        '}',
        '}',
    ]
    forwarding = []
    for family, key in ((4, 'net.ipv4.ip_forward'), (6, 'net.ipv6.conf.all.forwarding')):
        # A disabled WAN family can still route between internal attachments.
        enabled = (
            value['uplink'].get(f'ipv{family}') != 'disabled'
            or bool(intent.translations(value))
            or any(
                network.get('forwarding', True) and prefixes(network, family, value)
                for network in value['networks'].values()
            )
        )
        forwarding.append(f'{key}={int(enabled)}')
    prerequisite = (
        '[Unit]\nRequires=lanrith-firewall-floor.service\nAfter=lanrith-firewall-floor.service\n'
    )
    files = {
        FLOOR.lstrip('/'): '\n'.join(floor) + '\n',
        HARDENING.lstrip('/'): sysctls(),
        FORWARDING.lstrip('/'): '\n'.join(forwarding) + '\n',
        'usr/lib/systemd/system/lanrith-firewall-floor.service': (
            '[Unit]\nDescription=Install the host recovery firewall before networking\n'
            'DefaultDependencies=no\nRefuseManualStop=yes\nBefore=network-pre.target '
            'shutdown.target\n'
            'Conflicts=shutdown.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
            f'ExecStart=/usr/sbin/nft -f {FLOOR}\n'
        ),
        NETWORKD_FIREWALL_DROP_IN: prerequisite,
        'usr/lib/systemd/system/lanrith-host-firewall.service': (
            prerequisite + 'Description=Load the signed host firewall once per boot\n'
            'DefaultDependencies=no\nRefuseManualStop=yes\n'
            'Before=nftables.service shutdown.target\n'
            'Conflicts=shutdown.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
            'ExecStart=/usr/sbin/nft -f /etc/nftables.conf\n'
        ),
        'etc/systemd/system/nftables.service.d/60-lanrith-activation.conf': (
            prerequisite + 'Requires=lanrith-host-firewall.service systemd-sysctl.service\n'
            'After=lanrith-host-firewall.service systemd-sysctl.service\n'
            f'[Service]\nExecStartPre=/usr/sbin/nft -f {FLOOR}\nExecStart=\n'
            f'ExecStart=/usr/lib/systemd/systemd-sysctl --strict {FORWARDING} {HARDENING}\n'
            'ExecStart=/usr/sbin/nft delete table inet lanrith_recovery\n'
            f'ExecReload=\nExecStop=\nExecStopPost=/usr/sbin/nft -f {FLOOR}\n'
        ),
    }
    if rescue:
        # With a dedicated rescue attachment SSH can start under the floor
        # even when the general host policy cannot load.
        files['etc/systemd/system/ssh.service.d/10-lanrith-firewall.conf'] = prerequisite
    return files


def render(
    value: dict,
    *,
    extension_rules: dict | None = None,
    access_backend: str = 'tun',
    retained_allocations: dict | None = None,
) -> str:
    """Generate the firewall configuration for the normalized router intent."""
    # The default and all deployed builds use client-facing TUN enforcement.
    # Explicit legacy rendering remains available for migration comparisons.
    require(access_backend in ('legacy', 'tun'), 'Unknown access compiler.')
    require(
        access_backend == 'tun'
        or not any(
            r.get('allow_unbound_destination') for r in value.get('access', {}).get('rules', [])
        ),
        'Unbound destinations require the TUN firewall.',
    )
    firewall = _Firewall(value, access_backend)
    definitions, public_guard = firewall.translator_definitions(retained_allocations)
    directory_output, directory_source = directory_config.firewall_rules(value)

    lines = [
        '#!/usr/sbin/nft -f',
        'table inet lanrith {',
        *radius_observation.counter(value),
        *firewall.delegated_sets(),
        *definitions,
        *firewall.live_nat(),
        *firewall.delegated_services(),
        *firewall.source_guard(),
        *firewall.input_chain(extension_rules),
        *firewall.forward_chain(public_guard),
        *firewall.output_chain(public_guard, extension_rules, directory_output),
        *extension_network.output_chain(extension_rules),
        *directory_source,
        *(tun_policy.service_reply_guard(value, firewall.plane) if firewall.tun else []),
        '}',
        *firewall.ipv4_nat(),
    ]
    return '\n'.join(lines) + '\n' + firewall.ipv6_service_nat() + firewall.ntp_redirect()


class _Firewall:
    """Render the nftables chains against the same resolved network and service topology."""

    def __init__(self, value: dict, access_backend: str) -> None:
        self.value = value
        self.tun = access_backend == 'tun'
        self.policy_managed = value.get('identity', {}).get('policy', {}).get('enabled', False)
        self.networks = value['networks']
        self.interfaces = value['hardware']['interfaces']
        self.uplink = value['uplink']
        self.wan = wan_config.links(value).logical
        self.plane = service_plane.topology(value)

        self.dhcp = self.uplink.get('ipv4', 'dhcp') == 'dhcp'
        self.ra = wan_config.accepts_ra(self.uplink)
        ipv6_names = [
            network['name'] for network in self.networks.values() if addresses(network, 6)
        ]
        if self.uplink.get('ipv6', 'ra') != 'disabled':
            ipv6_names.append(self.wan)
        if service_plane.attached(value):
            ipv6_names.append(self.plane['host_link'])
        self.ipv6_interfaces = values(f'"{name}"' for name in ipv6_names) if ipv6_names else None

    def translator_definitions(
        self, retained_allocations: dict | None
    ) -> tuple[list[str], list[str]]:
        """Build translator chains and the shared guard for the public NAT64 prefix."""
        if self.tun:
            translator_chains = tun_policy.definitions(self.value, retained_allocations)
        elif self.policy_managed:
            translator_chains = []
        else:
            translator_chains = nat46.chains(self.value) + nat64.chains(self.value)

        public = intent.translations(self.value).get('nat64')
        public_guard = []
        if public and public['prefix'] == str(public_nat64.WELL_KNOWN_PREFIX):
            blocked = values(
                public_nat64.embedded(network, public_nat64.WELL_KNOWN_PREFIX)
                for network in public_nat64.BLOCKED
            )
            translator_chains += [
                (
                    ' set nat64_non_global { type ipv6_addr; flags interval; '
                    f'elements = {blocked}; }}'
                ),
                ' counter nat64_non_global_drops {}',
            ]
            public_guard = [
                (
                    f'  oifname "{public["interface"]}" ip6 daddr @nat64_non_global '
                    'counter name nat64_non_global_drops drop'
                )
            ]
        return translator_chains, public_guard

    def live_nat(self) -> list[str]:
        """Verify the translated source after masquerade, including established flows."""
        if not self.policy_managed or not live.active(self.value):
            return []
        return [
            f' set wan_nat{family} {{ type ipv{family}_addr; '
            f'flags timeout; timeout {LEASE_SECONDS}s; size 128; }}'
            for family in (4, 6)
        ] + [
            # Run just after srcnat (100). The metrics hook inventory and
            # the kernel both describe this priority as a single integer.
            ' chain wan_translation { type filter hook postrouting priority 101; policy accept;',
            f'  oifname "{self.wan}" ct status snat ip saddr != @wan_nat4 drop',
            f'  oifname "{self.wan}" ct status snat ip6 saddr != @wan_nat6 drop',
            ' }',
        ]

    def delegated_sets(self) -> list[str]:
        """Declare bounded, initially empty prefix sets for live DHCPv6-PD leases."""
        if 'prefix_delegation' not in self.uplink:
            return []

        names = ['wan_pd_owned']
        names.extend(
            wan_config.prefix_set(lan) for lan in self.networks.values() if 'gua_subnet_id' in lan
        )
        return [
            f' set {name} {{ type ipv6_addr; flags interval,timeout; '
            f'timeout {LEASE_SECONDS}s; size 128; }}'
            for name in names
        ]

    def delegated_services(self) -> list[str]:
        """Map only service addresses between provider and stable internal space."""
        if 'prefix_delegation' not in self.uplink or not self.plane['endpoints']:
            return []

        host = self.plane['host_link']
        gateway = ipaddress.ip_interface(self.plane['host_addresses'][1]).ip
        mirror = f'type ipv6_addr : ipv6_addr; flags timeout; timeout {LEASE_SECONDS}s; size 32;'
        lines = [
            f' map wan_pd_in {{ {mirror} }}',
            f' map wan_pd_out {{ {mirror} }}',
            ' chain wan_services_in { type nat hook prerouting priority dstnat; policy accept;',
        ]
        # The per-LAN sets belong to this table, so apply the same NTP
        # interception choice as the static rules here before service DNAT.
        lines.extend(
            f'  iifname "{lan["name"]}" ip6 saddr @{wan_config.prefix_set(lan)} '
            f'udp dport 123 dnat ip6 to {self.plane["endpoints"]["ntp"][1]}'
            for lan in self.networks.values()
            if 'gua_subnet_id' in lan and lan.get('ntp_intercept')
        )
        lines.extend(
            f'  iifname "{lan["name"]}" dnat ip6 to ip6 daddr map @wan_pd_in'
            for lan in self.networks.values()
            if lan.get('forwarding', True)
        )
        lines += [
            ' }',
            ' chain wan_services_out { type nat hook postrouting priority srcnat; policy accept;',
            f'  iifname "{host}" oifname "{self.wan}" snat ip6 to ip6 saddr map @wan_pd_out',
            f'  iifname "{host}" oifname "{self.wan}" meta nfproto ipv6 drop',
        ]
        for lan in self.networks.values():
            if 'gua_subnet_id' not in lan:
                continue
            targets = [self.plane['endpoints'][name][1] for name in ('dns', 'ntp') if lan.get(name)]
            if targets:
                lines.append(
                    f'  iifname "{lan["name"]}" oifname "{host}" ip6 saddr '
                    f'@{wan_config.prefix_set(lan)} ip6 daddr {values(targets)} '
                    f'snat ip6 to {gateway}'
                )
        return [*lines, ' }']

    def source_guard(self) -> list[str]:
        """Validate ingress interfaces and source addresses before any forwarding decision."""
        # The policy agent's NAT64 zone hook is fixed at -300. The immutable source
        # boundary must run first, with an unambiguous priority, in managed mode.
        source_priority = -310 if self.policy_managed and not self.tun else -300
        lines = [
            (
                f' chain source_guard {{ type filter hook prerouting '
                f'priority {source_priority}; policy accept;'
            ),
            '  iifname "lo" accept',
        ]
        ingress = [self.wan, *(network['name'] for network in self.networks.values())]
        if nat46.component(self.value):
            ingress.append('nat46')
        if service_plane.attached(self.value):
            ingress.append(self.plane['host_link'])
        ingress.extend(item['interface'] for item in nat64.components(self.value))
        lines.append('  iifname != ' + values('"' + name + '"' for name in ingress) + ' drop')
        if 'prefix_delegation' in self.uplink:
            lines += [
                '  meta nfproto ipv6 fib saddr type local drop',
                f'  iifname "{self.wan}" ip6 saddr @wan_pd_owned drop',
            ]
        lines += nat46.source_guard(self.value) + nat64.source_guard(self.value)
        for family, spelling in ((4, 'ip'), (6, 'ip6')):
            local = [
                str(ipaddress.ip_interface(a).ip)
                for network in self.networks.values()
                for a in intent.gateway_addresses(network)
                if ipaddress.ip_interface(a).version == family
            ]
            local += [
                str(ipaddress.ip_interface(a).ip)
                for a in self.uplink.get('addresses', [])
                if ipaddress.ip_interface(a).version == family
            ]
            if local:
                physical = values(
                    '"' + name + '"'
                    for name in [self.wan, *(n['name'] for n in self.networks.values())]
                )
                lines.append(f'  iifname {physical} {spelling} saddr {values(local)} drop')
        if self.uplink.get('ipv6', 'ra') != 'disabled':
            lines.append(
                f'  iifname "{self.wan}" ip6 saddr :: ip6 daddr ff02::1:ff00:0/104 '
                'ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit icmpv6 code 0 accept'
            )
            lines.append(
                f'  iifname "{self.wan}" ip6 saddr :: ip6 daddr ff02::/16 ip6 hoplimit 1 '
                'icmpv6 type { 131, 132, 143 } accept'
            )
        # Static attachment routes supply reachability, not blanket source trust.
        # A configured collector outside connected ranges gets only its listener.
        lines += metrics.client_rules(self.value, ingress=True) + snmp.client_rules(
            self.value, ingress=True
        )
        lines.extend(self.network_source_rules())
        lines.extend(self.service_source_rules())
        # Source-address validity is independent of an owner's forwarding grants.
        lines += [
            '  ip saddr { 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/3 } drop',
            '  ip6 saddr { ::/128, ::1/128, ff00::/8 } drop',
        ]
        for family, spelling in ((4, 'ip'), (6, 'ip6')):
            owned = [
                prefix
                for network in self.networks.values()
                for prefix in prefixes(network, family, self.value)
            ]
            if service_plane.attached(self.value):
                owned += [
                    str(ipaddress.ip_interface(a).network)
                    for a in self.plane['host_addresses']
                    if ipaddress.ip_interface(a).version == family
                ]
            if owned:
                lines.append(f'  iifname "{self.wan}" {spelling} saddr {values(owned)} drop')
        lines.append(' }')
        return lines

    def network_source_rules(self) -> list[str]:
        """Admit DHCP and IPv6 discovery sources before enforcing each network prefix."""
        lines: list[str] = []
        for network in self.networks.values():
            name = network['name']
            if 'dhcp4' in network:
                targets = ['255.255.255.255', *(address.ip for address in addresses(network, 4))]
                lines.append(
                    f'  iifname "{name}" ip saddr 0.0.0.0 ip daddr '
                    f'{values(targets)} udp sport 68 udp dport 67 accept'
                )
            if addresses(network, 6):
                lines.append(
                    f'  iifname "{name}" ip6 saddr :: ip6 daddr ff02::1:ff00:0/104 '
                    'ip6 hoplimit 255 icmpv6 type nd-neighbor-solicit icmpv6 code 0 accept'
                )
                if network.get('ra'):
                    lines.append(
                        f'  iifname "{name}" ip6 saddr :: ip6 daddr ff02::2 ip6 hoplimit 255 '
                        'icmpv6 type nd-router-solicit icmpv6 code 0 accept'
                    )
                lines.append(
                    f'  iifname "{name}" ip6 saddr :: ip6 daddr ff02::/16 ip6 hoplimit 1 '
                    'icmpv6 type { 131, 132, 143 } accept'
                )
            for family, spelling in ((4, 'ip'), (6, 'ip6')):
                allowed = prefixes(network, family, self.value)
                if family == intent.IPV6 and 'gua_subnet_id' in network:
                    lines.append(
                        f'  iifname "{name}" ip6 saddr @{wan_config.prefix_set(network)} accept'
                    )
                if family == intent.IPV6 and allowed:
                    allowed.append('fe80::/10')
                lines.append(
                    f'  iifname "{name}" '
                    + (
                        f'{spelling} saddr != {values(allowed)} drop'
                        if allowed
                        else f'meta nfproto {"ipv4" if family == intent.IPV4 else "ipv6"} drop'
                    )
                )
        return lines

    def service_source_rules(self) -> list[str]:
        """Restrict the service link to its assigned endpoint and peer addresses."""
        lines: list[str] = []
        if service_plane.attached(self.value):
            host_link = self.plane['host_link']
            for family, spelling in ((4, 'ip'), (6, 'ip6')):
                allowed = [
                    a
                    for addresses in self.plane['endpoints'].values()
                    for a in addresses
                    if ipaddress.ip_address(a).version == family
                ]
                allowed += [
                    str(ipaddress.ip_interface(a).ip)
                    for a in self.plane['peer_addresses']
                    if ipaddress.ip_interface(a).version == family
                ]
                if family == intent.IPV6:
                    allowed.append('fe80::/10')
                lines.append(f'  iifname "{host_link}" {spelling} saddr != {values(allowed)} drop')
        return lines

    def input_chain(self, extension_rules: dict | None) -> list[str]:
        """Render input policy for the host and its declared service listeners."""
        lines = [
            ' chain input { type filter hook input priority filter; policy drop;',
            '  iifname "lo" accept',
            *[
                f'  iifname "{name}" drop'
                for name in (
                    intent.translations(self.value)
                    if self.tun
                    else [item['interface'] for item in nat64.components(self.value)]
                )
            ],
            '  ct state invalid drop',
            *snmp.input_rules(self.value),
            '  ct state established,related accept',
        ]
        ipv6_links = self.ipv6_interfaces
        if ipv6_links:
            lines.append(
                f'  iifname {ipv6_links} meta l4proto ipv6-icmp icmpv6 type {{ {ERRORS6} }} accept'
            )
            lines.append(
                f'  iifname {ipv6_links} ip6 hoplimit 255 icmpv6 '
                f'type {{ {NEIGHBOURS} }} icmpv6 code 0 accept'
            )
            lines.append(
                f'  iifname {ipv6_links} ip6 saddr {{ ::/128, fe80::/10 }} ip6 daddr ff02::/16 '
                'ip6 hoplimit 1 icmpv6 type { 130, 131, 132, 143 } accept'
            )
        if self.dhcp:
            lines.append(f'  iifname "{self.wan}" udp sport 67 udp dport 68 accept')
        if wan_config.dhcp6(self.uplink):
            lines.append(
                f'  iifname "{self.wan}" meta nfproto ipv6 udp sport 547 udp dport 546 accept'
            )
        if self.ra:
            lines.append(
                f'  iifname "{self.wan}" ip6 saddr fe80::/10 ip6 hoplimit 255 '
                'icmpv6 type nd-router-advert icmpv6 code 0 accept'
            )
        lines += metrics.backend_rule(self.value) + discovery.firewall_rules(self.value, 'input')
        lines += routing.control_rules(self.value, 'input')
        lines += extension_network.input_rules(extension_rules)
        lines.extend(self.network_input_rules())
        lines.append(' }')
        return lines

    def network_input_rules(self) -> list[str]:
        """Render management, DHCP and router discovery access for attached networks."""
        lines: list[str] = []
        administration = self.value['administration']
        for key, network in self.networks.items():
            name = network['name']
            for family, spelling in ((4, 'ip'), (6, 'ip6')):
                local = addresses(network, family)
                if not local:
                    continue
                source = values(prefixes(network, family))
                target = values(address.ip for address in local)
                scope = f'iifname "{name}" {spelling} saddr {source} {spelling} daddr {target}'
                if key in administration['networks']:
                    lines.append(f'  {scope} tcp dport {administration.get("ssh_port", 22)} accept')

            if 'dhcp4' in network:
                source = values([UNSPECIFIED_IPV4, *prefixes(network, 4)])
                target = values(
                    ['255.255.255.255', *(address.ip for address in addresses(network, 4))]
                )
                lines.append(
                    f'  iifname "{name}" ip saddr {source} ip '
                    f'daddr {target} udp sport 68 udp dport 67 accept'
                )
            if network.get('ra'):
                lines.append(
                    f'  iifname "{name}" ip6 saddr {{ ::/128, fe80::/10 }} ip6 hoplimit 255 '
                    'icmpv6 type nd-router-solicit icmpv6 code 0 accept'
                )
        return lines

    def forward_chain(self, public_guard: list[str]) -> list[str]:
        """Order topology guards, service boundaries and owner forwarding grants."""
        lines = [
            ' chain forward { type filter hook forward priority filter; policy drop;',
            *public_guard,
            '  ip saddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 } drop',
            (
                '  ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, '
                '224.0.0.0/24, 255.255.255.255 } drop'
            ),
            '  ip6 saddr { ::/128, ::1/128, fe80::/10 } drop',
            '  ip6 daddr { ::/128, ::1/128, fe80::/10, ff01::/16, ff02::/16 } drop',
        ]
        for network in self.networks.values():
            if not network.get('forwarding', True):
                lines += [
                    f'  iifname "{network["name"]}" drop',
                    f'  oifname "{network["name"]}" drop',
                ]
        lines.extend(self.ipv6_forward_limits())
        if self.tun and self.value.get('routing', {}).get('asymmetric_replies'):
            lines.append('  jump tp_asymmetric')
        lines.append('  ct state invalid,untracked drop')
        lines += core_forward(self.value, self.plane)
        lines.extend(self.translator_forward())
        lines.append(' }')
        return lines

    def delegated_destination_guard(self, key: str, sources: list[str]) -> str:
        """Block stale or misrouted global destinations before evaluating owner rules."""
        lan = self.networks[key]
        targets = [ipaddress.IPv6Network(prefix) for prefix in sources]
        targets.extend(
            prefix
            for route in self.value.get('routing', {}).get('static_routes', [])
            if route['network'] == key
            for prefix in selectors.prefixes(self.value, route['to'])
            if prefix.version == intent.IPV6
        )
        fixed = [
            prefix
            for prefix in ipaddress.collapse_addresses(targets)
            if prefix.overlaps(networkd.GLOBAL_UNICAST)
        ]
        guard = (
            f'  oifname "{lan["name"]}" ip6 daddr {networkd.GLOBAL_UNICAST} '
            f'ip6 daddr != @{wan_config.prefix_set(lan)}'
        )
        if fixed:
            guard += ' ip6 daddr != ' + values(fixed)
        return guard + ' drop'

    def ipv6_forward_limits(self) -> list[str]:
        """Limit native IPv6 forwarding to active delegations and declared routes."""
        lines: list[str] = []
        # Topology limits native IPv6 transit even when an access rule covers both families.
        for key, network in self.networks.items():
            sources = prefixes(network, 6, self.value)
            if not sources or not network.get('forwarding', True):
                continue
            if 'gua_subnet_id' in network:
                lines.append(self.delegated_destination_guard(key, sources))

            guard = f'  iifname "{network["name"]}" oifname "{self.wan}" meta nfproto ipv6'
            if networkd.routed(self.value, network) and 'gua_subnet_id' in network:
                guard += f' ip6 saddr != @{wan_config.prefix_set(network)}'
            elif networkd.routed(self.value, network):
                guard += ' ip6 saddr != ' + values(
                    networkd.provider_sources(self.value, network, sources)
                )
            destinations = networkd.upstream_routes(self.value, network)
            if destinations:
                guard += ' ip6 daddr != ' + values(destinations)
            lines.append(guard + ' drop')
        return lines

    def translator_forward(self) -> list[str]:
        """Render forwarding grants for the selected translation policy backend."""
        lines: list[str] = []
        translators = list(intent.translations(self.value))
        if len(translators) > 1:
            names = values('"' + name + '"' for name in translators)
            lines.append(f'  iifname {names} oifname {names} drop')
        if self.tun:
            lines += tun_policy.forward(self.value)
        elif self.policy_managed:
            # These marks are produced only after the helper's early checks. Its
            # later confirmation and physical-egress hooks still revalidate the
            # exact tuple, epoch, source ownership, and translated geometry.
            marks = POLICY_FORWARD_MARKS
            if 'nat64' in translators:
                marks += NAT64_TARGET_MARKS
            lines.append('  meta mark & 0xff000000 ' + values(marks) + ' accept')
        else:
            lines += nat46.forward(self.value) + nat64.forward(self.value)
            if 'rules' in self.value['access'] or 'default' in self.value['access']:
                lines += access.render(
                    intent.access(self.value),
                    self.networks,
                    self.interfaces,
                    self.uplink,
                    translated=lambda rule: (
                        nat46.supports(self.value, rule) or nat64.supports(self.value, rule)
                    ),
                )
            lines.append('  ct state established,related accept')
            for key in self.value['access'].get('internet', []):
                lines.append(
                    f'  iifname "{self.networks[key]["name"]}" oifname "{self.wan}" accept'
                )
            for rule in self.value['access'].get('between_networks', []):
                ports = values(sorted(set(rule['ports'])))
                lines.append(
                    f'  iifname "{self.networks[rule["from"]]["name"]}" '
                    f'oifname "{self.networks[rule["to"]]["name"]}" '
                    f'{rule["protocol"]} dport {ports} accept'
                )
        return lines

    def output_chain(
        self, public_guard: list[str], extension_rules: dict | None, directory_output: list[str]
    ) -> list[str]:
        """Render host egress rules and the replies allowed from local services."""
        translation_errors = (
            []
            if self.tun or self.policy_managed
            else nat46.local_errors(self.value) + nat64.local_errors(self.value)
        )
        lines = [
            ' chain output { type filter hook output priority filter; policy drop;',
            *public_guard,
            *metrics.local_backend_drop(self.value),
            '  oifname "lo" accept',
            *(
                ['  jump extension_output']
                if extension_rules and any(extension_rules.values())
                else []
            ),
            *translation_errors,
            '  ct state invalid drop',
            *snmp.output_rules(self.value),
            '  ct state established,related accept',
        ]
        lines += ['  ' + rule for rule in service_plane.host_dns_rules(self.plane, namespace=False)]
        declared = values(
            '"' + name + '"'
            for name in [network['name'] for network in self.networks.values()] + [self.wan]
        )
        lines.append(
            f'  oifname {declared} icmp type {{ destination-unreachable, '
            f'time-exceeded, parameter-problem }} accept'
        )
        if wan_config.dhcp6(self.uplink):
            lines.append(
                f'  oifname "{self.wan}" meta nfproto ipv6 udp sport 546 udp dport 547 accept'
            )
        if self.dhcp:
            lines.append(f'  oifname "{self.wan}" udp sport 68 udp dport 67 accept')
        ipv6_links = self.ipv6_interfaces
        if ipv6_links:
            lines.append(
                f'  oifname {ipv6_links} meta l4proto ipv6-icmp icmpv6 type {{ {ERRORS6} }} accept'
            )
            lines.append(
                f'  oifname {ipv6_links} ip6 hoplimit 255 icmpv6 '
                f'type {{ {NEIGHBOURS} }} icmpv6 code 0 accept'
            )
            lines.append(
                f'  oifname {ipv6_links} ip6 hoplimit 1 icmpv6 type {{ 130, 131, 132, 143 }} accept'
            )
        if self.ra:
            lines.append(
                f'  oifname "{self.wan}" ip6 hoplimit 255 '
                'icmpv6 type nd-router-solicit icmpv6 code 0 accept'
            )
        lines += routing.control_rules(self.value, 'output')
        lines += discovery.firewall_rules(self.value, 'output')

        lines += directory_output
        for network in self.networks.values():
            if network.get('ra'):
                lines.append(
                    f'  oifname "{network["name"]}" ip6 saddr fe80::/10 ip6 hoplimit 255 '
                    'icmpv6 type nd-router-advert icmpv6 code 0 accept'
                )
            if 'dhcp4' in network:
                lines.append(
                    f'  oifname "{network["name"]}" ip saddr '
                    f'{values(address.ip for address in addresses(network, 4))} '
                    f'ip daddr {values(["255.255.255.255", *prefixes(network, 4)])} '
                    'udp sport 67 udp dport 68 accept'
                )
        lines.append(' }')
        return lines

    def ipv4_nat(self) -> list[str]:
        """Render IPv4 masquerading for local networks and translator pools."""
        lines = [
            'table ip lanrith_nat {',
            ' chain postrouting { type nat hook postrouting priority srcnat; policy accept;',
        ]
        if self.plane['endpoints'] and self.uplink.get('ipv4', 'dhcp') != 'disabled':
            sources = [
                a
                for addresses in self.plane['endpoints'].values()
                for a in addresses
                if ':' not in a
            ]
            lines.append(
                f'  iifname "{self.plane["host_link"]}" ip saddr '
                f'{values(sources)} oifname "{self.wan}" masquerade'
            )
        for path in intent.uplink_nat(self.value):
            lines.extend(
                f'  ip saddr {prefix} oifname "{self.wan}" masquerade' for prefix in path['sources']
            )
        for manifest in nat64.components(self.value):
            for network in self.networks.values():
                if network.get('forwarding', True):
                    lines.extend(
                        f'  iifname "{manifest["interface"]}" ip saddr {manifest["pool"]} '
                        f'oifname "{network["name"]}" ip daddr {prefix} masquerade'
                        for prefix in prefixes(network, 4)
                    )
            if self.uplink.get('ipv4', 'dhcp') != 'disabled':
                lines.append(
                    f'  iifname "{manifest["interface"]}" ip saddr {manifest["pool"]} '
                    f'oifname "{self.wan}" masquerade'
                )
        return [*lines, ' }', '}']

    def ipv6_service_nat(self) -> str:
        """Masquerade the IPv6 service link when no downstream prefix is available."""
        result = ''
        if (
            self.plane['endpoints']
            and self.uplink.get('ipv6', 'ra') != 'disabled'
            and not intent.service_networks(self.value)[2:]
            and 'prefix_delegation' not in self.uplink
        ):
            sources = [
                a for addresses in self.plane['endpoints'].values() for a in addresses if ':' in a
            ]
            result += (
                'table ip6 lanrith_service_nat {\n chain postrouting { type nat hook postrouting '
                'priority srcnat; policy accept;\n'
            )
            result += (
                f'  iifname "{self.plane["host_link"]}" ip6 saddr '
                f'{values(sources)} oifname "{self.wan}" masquerade\n'
            )
            result += ' }\n}\n'
        return result

    def ntp_redirect(self) -> str:
        """Redirect NTP only for networks with a declared interception policy."""
        result = ''
        intercepted = [
            network for network in self.networks.values() if network.get('ntp_intercept')
        ]
        if intercepted:
            result += (
                'table inet lanrith_time {\n chain time_redirect { type nat hook prerouting '
                'priority dstnat; policy accept;\n'
            )
            for network in intercepted:
                for family, spelling in ((4, 'ip'), (6, 'ip6')):
                    allowed = prefixes(network, family)
                    if allowed:
                        target = self.plane['endpoints']['ntp'][0 if family == intent.IPV4 else 1]
                        result += (
                            f'  iifname "{network["name"]}" {spelling} saddr '
                            f'{values(allowed)} udp dport 123 dnat {spelling} to {target}\n'
                        )
            result += ' }\n}\n'
        return result


def core_forward(value: dict, plane: dict) -> list[str]:
    """Build forwarding rules for traffic crossing the service plane."""
    if not plane['endpoints']:
        return []
    host = plane['host_link']
    lines = [
        f'  iifname "{host}" ct state established,related ct direction reply accept',
        f'  oifname "{host}" ct state established,related ct direction reply accept',
    ]
    lines.extend(
        f'  iifname "{flow.interface}" oifname "{host}" '
        f'{flow.family} saddr {flow.clients} {flow.family} daddr {flow.listeners} '
        f'{flow.protocol} dport {flow.ports} accept'
        for flow in service_plane.client_flows(value, plane)
    )

    for path in service_plane.egress(value):
        spelling = 'ip6' if ':' in path['address'] else 'ip'
        protocols, port = service_plane.EGRESS_TRANSPORT[path['kind']]
        outgoing = path.get('destination_interface', plane['wan'])
        for destination in path['destinations']:
            target = (
                ''
                if ipaddress.ip_network(destination).prefixlen == 0
                else f'{spelling} daddr {ipaddress.ip_network(destination).network_address} '
            )
            lines.extend(
                f'  iifname "{host}" oifname "{outgoing}" '
                f'{spelling} saddr {values([path["address"]])} '
                f'{target}{protocol} dport {port} accept'
                for protocol in protocols
            )
    # Mandatory component boundaries precede all owner rules.
    lines += metrics.client_rules(value)
    lines += [f'  iifname "{host}" drop', f'  oifname "{host}" drop']
    return lines
