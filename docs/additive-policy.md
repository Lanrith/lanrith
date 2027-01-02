# Scoped RADIUS and additive policy

This candidate targets Linux amd64 with the TUN access compiler. Scoped
RADIUS can run independently. Enabling the Rust agent requires its reviewed
package set, owner configuration and an explicit migration. The default
agent mode is disabled. Never use a working router for qualification.

## Select the admission policy

Use [the scoped example](../tests/support/radius/declarations.py) to build
an isolated declaration. Set one exact address per NAS and a different
credential for the upstream. A NAS is either wired MAB or wireless MAC.
Choose a single NAS-wide scope or distinct ports or SSIDs. The selector
belongs to the scope. Every client must have a policy. Replace the former
admission and fallback blocks explicitly. The compiler never converts
legacy placement groups on its own.

This fragment belongs under `identity.radius.admission`. The example
assumes existing networks and client names from the test declaration.

~~~yaml
provider_response_seconds: 1
nas_retry_seconds: 5
scopes:
  wired-camera:
    nas: wired-switch
    port: 5
    networks: [home, devices]
  wired-fixed:
    nas: wired-switch
    port: 6
    networks: [devices]
    placement: fixed
    expected_network: devices
  wifi-guest:
    nas: wireless
    ssid: Guest
    networks: [devices]
    on_upstream_reject: accept_local
    default_placement: network
    default_network: devices
~~~

The first port requires an approved upstream VLAN. The second accepts an
omitted assignment or a matching VLAN and always strips the override.
FreeRADIUS makes the final decision for each scope. The guest scope
turns a verified upstream Access-Reject into a local Access-Accept on
`devices`. **This includes unknown and disabled accounts.** Omit
`on_upstream_reject` to keep the default rejection. A challenge, invalid
reply or timeout cannot trigger this exception. Local admission and
outage cache hits never qualify a device for directory grants. A local
device can still be the peer of an eligible camera. Check the actual
DHCP, DNS, time service and static permissions on every selected network.

The same placement and rejection settings work on a switch or an AP.
For roaming, declare the SSID with the same policy on each trusted
sender. FreeRADIUS returns the sender's Proxy-State values in order
and leaves them out of its separate upstream request, as permitted by
[RFC 2865 section 2.3](https://www.rfc-editor.org/rfc/rfc2865.html#section-2.3).

A wired selector uses NAS-Port. A wireless selector accepts the exact
SSID bytes or a six-octet BSSID followed by a colon and that SSID. Use
one consistent separator between BSSID octets. An ambiguous literal
SSID cannot be configured with its shorter matching suffix on the same
NAS. Check the configured echo, Start, advancing Interim-Update, Stop and NAS
restart messages with each actual device. Reserve the configured retry
budget for the entire exchange. Test malformed replies and loss with
and without a warm cache.

An Accounting-Response only confirms that FreeRADIUS answered the request.
By default the NAS must return the Access-Accept `Class` value unchanged in
Start, Interim-Update and Stop, as recommended by
[RFC 2865 section 5.25](https://www.rfc-editor.org/rfc/rfc2865.html#section-5.25).
For a NAS that echoes the reply `User-Name` instead, set
`accounting_correlation: reply_username` on its entry under
`identity.radius.clients`. This applies to every scope on that sender.
FreeRADIUS includes an opaque, single-admission name in Access-Accept as
described in [RFC 2865 section 5.1](https://www.rfc-editor.org/rfc/rfc2865.html#section-5.1).
It may replace a station label in the NAS or accounting UI. The original
authentication request and directory identity are unchanged.

The selected field must appear exactly once on each session record. In
`reply_username` mode a returned `Class` must also agree. Missing, ambiguous
or conflicting references cannot establish or renew a grant. The agent
still checks the authenticated sender, original decision, session and
ownership. Local and cached admissions cannot supply directory permissions.
Check attribute presence without recording device identifiers or values.

FreeRADIUS runs in the services network namespace. For each new decision,
`lanrith-radius-links.service` checks the configured links, parents and VLANs
in the router's network namespace. Its local socket accepts no query data.
A missing observation or mismatched link blocks a fixed expectation or a
configured local default until the mapping returns. A dynamic assignment
also needs a usable link. A fixed scope without an expectation still
strips the upstream VLAN. These checks run independently of the firewall
agent. Replacing the link invalidates reuse of its cache entries.

The optional `outage_cache` requires an exact wired port. Cache reuse
needs an independently observed timeout and a still-approved VLAN or
fresh proof of the same fixed port network. The shorter of 300 seconds
and the original upstream session limit bounds reuse. Any uncertain
reply observation prevents the hit. Missing accounting or address proof
prevents extra permissions without changing valid admission decisions.

## Review the image change

Start with a separate owner declaration in shadow. The
[synthetic site](../tests/support/policy/additive.py) shows the
`identity.additive` schema and complete LDAP mapping. Select a single
read-only directory, encrypted transport and verified identity attributes.
Disable the legacy `identity.policy` configuration explicitly. Keep
required denials in ordinary ordered access rules. An explicit catch-all
deny also prevents a dynamic grant. Only previously unmatched routed
traffic reaches the additional firewall check.

If the directory permits only the router's dedicated RADIUS service address,
set `source_service: radius` on the selected directory. This preserves the
source address for connections from the reader to the pinned directory
endpoint. Without this setting the reader uses the outgoing gateway address.
Check the directory allowlist before switching modes.

### IPv6 peers reaching IPv4 devices

For private NAT64, list any additional IPv6 source hosts under
`identity.additive.nat64_sources`. Each host needs a fixed alias in the
private translator's reservations. For example, with an existing group of
individual IPv6 addresses, add the following to `identity.additive`.

~~~yaml
nat64_sources:
  - group: controllers
~~~

Use the real IPv6 host as the directory peer and the IPv4 device's service
port in the grant. A reservation alone gives no permission. The compiler
rejects unreserved hosts and subnet selectors. It leaves unselected retired
aliases and the dynamic pool outside the additional policy. On a secondary
on-link subnet, the observer checks the configured gateway, VLAN and direct
route before reporting the individual peer. A missing or conflicting route
withdraws that path.

Shadow mode leaves forwarding unchanged. Before enforcement, check both
directions for explicit denials. A policy-only mapping allows a marked reply
to reach the normal policy checks. It never opens a new callback.

### Service health and independent replies

The clock observer runs as the chrony account. It passes time measurements
to `router-policy-facts.service` without sharing the chrony command socket
with policy workers. If the clock is untrusted, check both observers and
chrony's synchronization status. A running service alone does not establish
that the reader can reach the provider or that its snapshot is current.

Review any `routing.asymmetric_replies` separately. The legacy policy
guards these exceptions by default. To retain an independent return
path in shadow or enforce mode, explicitly set `authorization: owner` on
each reviewed exception. This allows the specified IPv6 TCP ACK or ICMP
echo reply before the invalid-packet drop, without a directory check.
Both endpoints must use the same ordinary transit attachment, with an
attached source and a disjoint routed destination. Admission networks
and their prefixes are ineligible. The exception never creates a route.

~~~sh
umask 077
python3 scripts/qualify/policy_preview.py --router "$SHADOW_OWNER" --output "$PREVIEW"
~~~

Fill in the private review with actual prior admission decisions, verified
ownership, directory records and before-and-after flow cases. Include the
old placement and delegation rules, dormant groups, implicit restrictions,
unknown NAS behavior and changes in who can join. Run
`router-policy-check preview "$PREVIEW"` from the paired package.
Do not publish the inventory. Shadow projects the enforce program for
review without installing it. It uses isolated, volatile replay state.

For enforce, carry the exact reviewed document and its checker digest,
approved owner revision and previous image digest in `migration`. The
previous image identifier is the SHA-256 of the authenticated fallback
release manifest. Keep the shared state volume and an inert or compatible
fallback slot. Stage an inert bridge image first if the current slot lacks
the policy state contract. Image assembly and update admission both check
the predecessor. No automatic rearming is performed. Preserve the disable
interlock and retirement history across upgrades and rollback.

The installed agent validates a kernel profile built in an isolated
namespace. The owner owns ordered rules, hooks, interfaces, alias mappings
and reserved objects. Only timed elements are writable through the helper.
Independent access continues if evidence is incomplete or a translation
has no proven mapping. Inspect the installation and probe actual delivery
after every reviewed change. Use the matching agent's
`docs/operations.md` for initial history creation, explicit arming,
evidence formats, operator queries and emergency withdrawal.

### Reserve ordinary connection space

The initial owner profile shares one 8,192-connection ceiling across both
address families and both policy banks. A new unmatched attempt can reach
this check only after the ordered owner decisions. The check cannot remove
a connection. Existing independent traffic continues at the ceiling. The
writer requires room for at least another 8,192 connections. Check the
measured peak, system tracking limit, ordinary traffic demand and margin
for transient or translated flows on each model before approving it.

A complete peer prefix can share an interface and address lookup across
exact TCP or UDP services. The second lookup still requires both links,
device address, direction, protocol and service. Rechecks also require
the original flow token. The owner clears a failed classification before
another lookup. Partial prefixes, port ranges and relay mappings use
disjoint interval lookups. All paths retain the identity and final delivery
checks. A different object layout requires the matching compiler and writer.

## Verify the paired packages

Use the matching agent checkout's `qualification/README.md` for the
offline package, VM and provider commands. Lanrith's
[suite reviewer](../scripts/qualify/policy_agent.py) checks the component
manifest, dependency assessment, guest inputs, results and packet controls
against both source revisions. Keep each run in a separate private
directory. A partial result or a local functional pass cannot authorize
a production deployment.

Select only an attested component release in `build-inputs.json`. Keep the
previous signed image available. Check the agent's `qualification/evidence.md`
for the lab evidence contract before qualifying a deployment on isolated
equipment.
