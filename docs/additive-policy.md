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
The guest SSID gives a verified rejection ordinary access to devices.
**That includes a disabled account.** Omit this exception to reject by
default. Neither local admission nor a wired outage cache hit qualifies
for directory grants. A local device can still be the peer of an eligible
camera. Check the actual DHCP, DNS, time service and static permissions
on every selected network.

A wired selector uses NAS-Port. A wireless selector accepts the exact
SSID bytes or a six-octet BSSID followed by a colon and that SSID. Use
one consistent separator between BSSID octets. An ambiguous literal
SSID cannot be configured with its shorter matching suffix on the same
NAS. Check Class echo, Start, advancing Interim-Update, Stop and NAS
restart messages with each actual device. Reserve the configured retry
budget for the entire exchange. Test malformed replies and loss with
and without a warm cache.

FreeRADIUS checks the local link, parent and VLAN when deciding a new
admission. A down or mismatched network blocks a fixed expectation or a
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

## Qualify a local package set

Use clean paired source revisions and the digest of the isolated Debian
base. The project must have passed the pinned Python checks. Select new
private output directories for every run.

~~~sh
python3 scripts/qualify/policy_agent.py --agent "$AGENT_TREE" \
  --base "$BASE" --base-sha256 "$BASE_SHA256" --packages "$PACKAGES" \
  --output "$GUEST_EVIDENCE"
python3 scripts/qualify/policy_agent.py --agent "$AGENT_TREE" \
  --base "$BASE" --base-sha256 "$BASE_SHA256" --packages "$PACKAGES" \
  --output "$PROVIDER_EVIDENCE" --provider openldap --provider samba_ad \
  --provider authentik --authentik-cache "$PRIVATE_PRELOADED_CACHE"
~~~

The first run checks the package payloads in disposable offline QEMU
guests. The rollback case alone shares an anonymous temporary filesystem
across three distinct kernel boots. The second run verifies isolated local
providers and keeps its results separate. Both runs record source, package
and binary hashes. Provider-only checks and selected guest subsets have
partial overall status. No local receipt approves production.

For the kernel and fault trials the reviewer requires measurements of
all four permission timers at both withdrawal settings. The full
observation interval must fit the allowed expiry window. It checks
live TCP and UDP delivery close to the cutoff and an independent control.
The paired agent also provides a rootless Debian package lifecycle test.
Its separate receipt covers installation, reinstallation and purge.

The differential guest opens two TCP streams in each address family. The
sender permits both ports and the receiver permits only the first. The
reviewer checks both withdrawal orders on IPv4 and IPv6. It compares
existing sockets with fresh attempts after reordering, duplicate grants,
removal and unequal expiry. A separate TCP connection and simultaneous
UDP controls must keep working throughout the trial.

The mandatory `session_reuse` guest keeps one independently allowed
NAT64 transfer running and opens new connections to the same service
throughout a NAS session-ID conflict. The reviewer checks both translation
legs in both directions, the withdrawal bound, a sample after the cutoff
and the continued retirement of the old connection after a fresh admission.
The admission matrix covers 14 wired and wireless scopes in each mode.
The reviewer compares the paired responses, checks their retry budget
and verifies delivered traffic, replies and permitted controls for each
scope and after both final Stops.

For long guest lists, select separate groups with repeated `--suite`
options and a fresh output directory per group. Supply the same agent,
base, digest and packages with a new output directory and one
`--combine DIRECTORY` per completed group. Provider evidence can be
included in the same review. The reviewer independently rescans the
packages, requires identical candidate and advisory records, rejects
duplicate or unfinished selections, and rechecks every copied console
and receipt. A combined pass requires every guest. Preserve incomplete
and failed attempts separately when investigating a failure.

Keep the existing release pin until an attested Rust publication passes
all component admission checks. Consult the paired agent's
`docs/qualification.md` and `docs/physical-evidence.md` for the
procedure matrix and signed evidence requirements. Microsoft AD, actual
NASes, real upgrade and rollback slots and the measured physical trials
remain separate gates. Use only explicitly isolated lab equipment.
