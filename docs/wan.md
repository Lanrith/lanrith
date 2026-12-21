# WAN connections and IPv6 prefix delegation

Use one dedicated Linux port for the uplink. The port can carry one 802.1Q
tag. Keep LANs on other physical ports. Multi-WAN, failover and mixed WAN/LAN
trunks are outside this configuration.

| Example | Connection | IPv6 |
| --- | --- | --- |
| [Minimal](../examples/minimal.yaml) | Untagged Ethernet, DHCPv4 | SLAAC on the WAN, local LAN addresses |
| [Tagged DHCP](../examples/dhcpv6.yaml) | VLAN 101, cloned MAC, DHCPv4 | DHCPv6 address and a requested /56, separate LAN subnet IDs |
| [Six-VLAN PPPoE](../examples/pppoe.yaml) | PPPoE, negotiated IPv4 | SLAAC on the WAN /64 and a requested routed /48 |
| [Full](../examples/full.yaml) | Static Ethernet | Static gateway and fixed routed allocation |

Validate an example before adapting it to your hardware.

```sh
python3 -m lanrith validate examples/pppoe.yaml
python3 -m lanrith render examples/pppoe.yaml --output rendered-pppoe
```

## Choose the WAN link

Under `uplink`, set `interface` to the key in `hardware.interfaces`. Use the
real hardware selector even when the ISP expects a different source MAC.
Omit `pppoe` for direct Ethernet. For example, an ISP that assigns both
addresses and delegates a prefix by DHCP can use

```yaml
uplink:
  interface: wan
  vlan: 101
  mac_address: '02:00:00:00:02:01'
  ipv4: dhcp
  ipv6: dhcp
  prefix_delegation: {hint: 56}
```

| Field | Selection and default |
| --- | --- |
| `vlan` | Optional VLAN ID from 1 to 4094. Omit for untagged Ethernet. |
| `mac_address` | Optional nonzero unicast MAC on the physical port. It must differ from the other selected ports. |
| `pppoe` | Selects PPPoE over the Ethernet port or VLAN. Requires two distinct credential references. |
| `ipv4` | `dhcp` by default on Ethernet, `ipcp` by default on PPPoE. Both accept `static` or `disabled`. |
| `ipv6` | `ra` by default, or `dhcp`, `static` or `disabled`. |
| `dhcpv6_duid` | Optional DHCPv6 client identifier type. Use `uuid` for DUID-UUID or `vendor` for DUID-EN. Omit to keep networkd's default. |
| `mtu` | Effective IP MTU. Defaults to the hardware MTU for Ethernet and 1492 for PPPoE. The minimum is 1280 with IPv6 and 576 for IPv4 only. |
| `mru` | PPP receive limit. Defaults to the PPP MTU. |
| `masquerade` | IPv4 source NAT, enabled by default. Forwarding still needs an access rule. |
| `upload_mbps` | Optional CAKE rate on the IP interface. Equivalent to `upload_shaping: {mbps: 100}` for a value of 100. |
| `required_for_online` | Defaults to `false` so the LAN can boot during an outage. Enable to require the configured WAN families and requested delegation at startup. |

For static Ethernet, use one of the following equivalent forms. Either
family can instead acquire its address automatically or be disabled.

```yaml
uplink:
  interface: wan
  ipv4: {address: 192.0.2.2/24, gateway: 192.0.2.1}
  ipv6: {address: '2001:db8:100:1::2/64', gateway: 'fe80::1'}
```

```yaml
uplink:
  interface: wan
  ipv4: static
  ipv6: static
  addresses: [192.0.2.2/24, '2001:db8:100:1::2/64']
  gateways: [192.0.2.1, 'fe80::1']
```

PPPoE can request one fixed IPCP address, for example
`ipv4: {address: 192.0.2.10/32}`. The ISP must agree to it. Supply `gateway`
only to specify the peer address. Static IPv6 also accepts an omitted
gateway on PPP. Otherwise IPv6CP establishes the peer link and the default
route. At least one IP family must be enabled on PPPoE.

## Six-VLAN PPPoE example

The ISP advertises a **/64 for WAN neighbour discovery** and routes a
**separate /48 for downstream networks**. Assuming PPPoE, SLAAC and DHCPv6-PD,
merge these sections into the owner configuration. Keep the original MAC
selector and other hardware and credential entries. The example addresses,
keys and access rules in [pppoe.yaml](../examples/pppoe.yaml) are synthetic.

```yaml
hardware:
  interfaces:
    wan:
      name: wan0
      match: {mac: '02:00:00:00:01:01'}
      mtu: 1500

uplink:
  interface: wan
  # vlan: 101
  # mac_address: '02:00:00:00:02:01'
  mtu: 1492
  mru: 1492
  pppoe:
    username_credential: pppoe_username
    password_credential: pppoe_password
  ipv4: ipcp
  ipv6: ra
  dhcpv6_duid: uuid
  prefix_delegation: {hint: 48}
  masquerade: true
  upload_mbps: 100

credentials:
  pppoe_username: "${LANRITH_SERVICE_PPPOE_USERNAME}"
  pppoe_password: "${LANRITH_SERVICE_PPPOE_PASSWORD}"
```

Use a physical MTU of 1500 for a 1492-byte PPP session. The
port must accommodate eight bytes beyond the larger of MTU and MRU. For
1500-byte PPP set the port to 1508 and both PPP values to 1500. This needs
[RFC 4638](https://www.rfc-editor.org/rfc/rfc4638.html) support along the path
and agreement from the peer. The PPP limits are capped at 1500.

Store the two values independently in the owner's `lanrith-signing` GitHub
environment. Each is a single printable UTF-8 value of 1 to 255 bytes. For a
local build, private file references are also available.

```yaml
credentials:
  pppoe_username: {file: /run/private-build/isp-user}
  pppoe_password: {file: /run/private-build/isp-password}
```

The image builder writes a private options file for that slot. systemd
supplies it to the PPP daemon through `LoadCredential=`. The rendered files
contain references only. Protect the signed image, staging area and fallback
slot as described in [credential provisioning](operations.md#service-credential-provisioning).

With illustrative ISP prefixes the six example LAN IDs all fit. The
delegation yields 65,536 /64s. The ULA addresses remain independent.

| Attachment | Provider subnet ID | Example IPv6 prefix |
| --- | --- | --- |
| WAN | ISP ND | `2001:db8:100:1::/64` |
| Trusted, VLAN 1 | `0x1001` | `2001:db8:200:1001::/64` |
| Guest, VLAN 11 | `0x1011` | `2001:db8:200:1011::/64` |
| Untrusted, VLAN 22 | `0x1022` | `2001:db8:200:1022::/64` |
| Infrastructure, VLAN 23 | `0x1023` | `2001:db8:200:1023::/64` |
| Security, VLAN 55 | `0x1055` | `2001:db8:200:1055::/64` |
| Assessment, VLAN 98 | `0x1098` | `2001:db8:200:1098::/64` |
| Managed services | `0xfe02` | `2001:db8:200:fe02::/64` |

If the ISP always delegates the same /48 over DHCPv6, replace the length-only
hint with its exact allocation. For example, these settings request and
require the example /48 while learning the separate WAN /64 through SLAAC.

```yaml
  ipv6: ra
  dhcpv6_duid: uuid
  prefix_delegation:
    expected_prefix: '2001:db8:200::/48'
```

The router sends the prefix as a hint and requires a matching live lease.
When the lease expires, differs or contains additional prefixes, the router
withholds delegated forwarding, LAN prefix announcements and the provider
service mapping. The WAN can still negotiate its own addresses.
Keep each access rule and monitoring client on its assigned /64 or a
narrower scope. Explicit clients on a delegated /64 require a live lease.

If the ISP permanently routes the /48 without negotiating DHCPv6-PD, replace
`prefix_delegation` with these entries under `uplink` and remove `dhcpv6_duid`.
Leave `ipv6: ra` in place for the WAN /64. Routed delivery needs no proxy NDP.

```yaml
  downstream_prefix: '2001:db8:200::/48'
  delivery: routed
```

Before migrating, review literal provider addresses in groups, ordered access
rules, monitoring allowlists and service records. Those values stay literal
when the prefix changes. Preserve site-specific restrictions and the
[Untrusted directory policy](configuration.md#directory-policy-on-a-changing-wan)
when merging the example.

## Choose downstream address space

WAN addressing and a downstream allocation are independent.

- `ipv6: ra` accepts router advertisements (RA) and uses SLAAC. With
  `prefix_delegation: {}` the router also requests just a delegated prefix.
  A link-local next hop is sufficient if the ISP supplies no WAN address.
- `ipv6: dhcp` requests a DHCPv6 address (IA_NA). Add `prefix_delegation` to
  request a prefix (IA_PD) too. Ethernet still learns a router from RA.
  Static IPv6 can also request a delegated prefix.
- `prefix_delegation.hint` optionally requests a length from 1 to 128.
  The ISP can return a different size. Omit the entire `prefix_delegation`
  mapping to disable DHCPv6-PD.
- `prefix_delegation.expected_prefix` requires one specific global IPv6
  allocation. It supplies the hint length. An explicit `hint` must agree.
- `dhcpv6_duid` applies when requesting an address, a prefix or both.
  With `uuid`, networkd uses the system's product UUID or a UUID derived
  from the machine ID. Changing the client identifier can change the lease.
  See [networkd DUID settings](https://manpages.debian.org/trixie/systemd/networkd.conf.5.en.html).
- `downstream_prefix` selects fixed global unicast space. Use `delivery: routed`
  (the default) or [on-link delivery](configuration.md#link-readiness-and-ipv6-client-routes).
  A fixed allocation and DHCPv6-PD are mutually exclusive.

With provider space, forwarding LANs using the `ipv6` shorthand normally get
a /64 with the same ID as their ULA. The router assigns `::1` in each subnet.
Use `gua_subnet_id` to change only the provider ID and `gua: false` to retain
only local IPv6. For example, these are two LAN excerpts for an ISP /56.

```yaml
networks:
  guest:
    ipv6: {subnet_id: 0x1011, gua_subnet_id: 0x11, ra: true}
  security:
    ipv6: {subnet_id: 0x1055, gua: false, ra: true}
```

A provider prefix of length `p` through 64 admits IDs from zero through
`2^(64-p) - 1`. A /56 permits 0–255, a /60 permits 0–15 and a /64 permits
only zero. Each ID must be unique. Lanrith checks the fixed size or hint at
build time and verifies the actual lease at runtime. An ID that no longer
fits loses its provider prefix without being renumbered onto another LAN.
Use explicit gateway addresses without SLAAC for a fixed block longer than
/64. Dynamic assignment requires host-managed, forwarding IPv6 LANs outside
the management role.

The service ULA subnet ID is reserved. When it fits, the router mirrors
service addresses in that provider /64. Otherwise outbound service traffic
uses an available global WAN address or a verified delegated gateway.
Internal DNS and time clients retain stable local service addresses. Native
client traffic keeps its delegated source.

See [WAN checks and recovery](operations.md#wan-checks-and-recovery) for
runtime status and [directory enforcement](configuration.md#directory-policy-on-a-changing-wan)
for the policy component dependency.
