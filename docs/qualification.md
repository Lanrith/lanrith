# Qualification

For the Rust policy candidate, use the [paired VM and provider checks](additive-policy.md#qualify-a-local-package-set). Keep that evidence separate from the deployed legacy policy gates.

A source check or passing parser test does not qualify a deployment. Every
production release needs evidence tied to its exact source, workflow, builder,
package inventory, artifacts and profile.

The runtime Python review lists the modules in each image role, the native service checks exercised, and the remaining gates for mixed DNS zones, service networking and physical hardware. [Runtime Python review](runtime-python.md)

| Gate | Required evidence |
| --- | --- |
| Public boundary | Reviewed source export; no owner topology, policy, identities, secrets, state or private history |
| Packages | Complete inventory/SBOM, source/backport policy, current Debian and custom-source/binary coverage |
| Assembly | Matching mkosi BaseTrees and initrd; offline signed final tree; identities and native unit transaction |
| Hardware | x86-64 VM and each claimed physical profile; NIC selectors, disk budgets, TPM/manual encryption, console |
| Boot | Owner Secure Boot trust, valid dm-verity, encrypted persistent state, acknowledged offline recovery, read-only-at-rest ESP and bounded updater/blessing write windows |
| Privilege boundary | Direct root login denied; administrator elevation reauthenticated; root-only controls denied to administrator-before-elevation and every service identity |
| Service confinement | Live Unbound, Kea, Chrony and networkd identities match their capability, no-new-privileges and seccomp contracts; unused cron, hostname and alternate SSH units remain masked |
| Fan control (when enabled) | Board-specific native mappings, calibrated PWM/RPM and physical sensor-loss and stall results from [fancontrol.md](fancontrol.md) |
| Factory | Wrong trust, mismatched payload, ambiguous/mounted target and interrupted installation rejection; read-back |
| Network | Two unrelated synthetic topologies; explicit administration, default deny, DHCP/RA/DNS, optional services off |
| Advanced integration | Routing, translation, policy enforcement, discovery, directory, telemetry and acceleration tests for enabled profiles |
| Updates | Single-file encrypted upgrade from 7 to 10 using the same signed payload as 9 to 10, automatic fallback from unhealthy 14 to 10, inactive-slot protection, tamper/replay rejection, interrupted staging and UKI-last publication |
| Acceptance | Fresh counted boot, health, stable entry, explicit default promotion and automatic failed-candidate fallback |
| State | Leases, journals, enrollment, default-generated SSH identity and owner-specific state survive upgrade and rollback. Each slot supplies its own configured service credentials. |
| Resource and fault handling | Full blocks and inodes, bounded memory/tasks/descriptors and network-state tables, malformed state, service restarts, and backward/forward clock changes |
| Provenance | Verified file/OCI subjects, exact identities and requirement-by-requirement SLSA v1.2 Build L3 assessment |
| Automation | Reviewed input proposal, merged build, retained rescan, signing failure and watchdog failure exercised |

Qualification prereleases remain ineligible for production until these gates
pass. Private owner topologies and their evidence stay in the owner's repository.
Do not transplant qualification claims from an earlier repository or release.

Run the [WAN guest suite](../tests/native/network/wan-vm.sh) as an unprivileged
user on x86-64 Linux with Python and PyYAML, rootless Podman, QEMU, GNU tar and
`mkfs.ext4` installed. The initial test image build needs access to the pinned
Debian base and package mirrors. The guest has no external NIC and starts from
a fresh disk snapshot for each case. Its ISP and subscriber run in their own
network namespaces. Run all cases or select cases by name.

```sh
tests/native/network/wan-vm.sh
tests/native/network/wan-vm.sh six-lans dhcp pppoe-static
```

The suite exercises the rendered networkd files, PPP authentication, cloned
MAC, VLAN, routing, shaping, subscriber packets, service translation and
spoof rejection. It checks withdrawal on outage, renewal with a different
prefix, expiry and PPP redial. The six-LAN case lets the WAN /64 expire,
checks DNS and NTP from a managed VLAN while the /48 renews, then restores
the WAN address and lets only the delegated prefix expire.
The guest uses synthetic credentials and current test packages. A signed
image still needs separate checks with its exact binary inventory, subscriber
hardware and authenticated [policy component](https://github.com/Lanrith/router-policy-agent).

`tests/native/firewall/packets.py` exercises the generated firewall using real IPv4 and IPv6
connections in disposable namespaces. It checks management access, unsolicited
uplink traffic, inter-network isolation, directional port grants, disabled
service ports, spoof rejection, NAT44 and IPv6 source preservation.
It exercises static allows, explicit denies and directory grants before
policy starts and after readiness is lost. Both a managed and an unmanaged
client must reach the DNS ports over TCP and UDP with the private host
link-local address removed and dynamic neighbours flushed. Follow the
[network recovery checks](operations.md#qualifying-network-recovery) on
the candidate to verify real DNS answers and upstream recovery.
It also checks arbitrary extension listeners, managed metrics access by UID,
wrong ingress, OOB boundaries, a forged managed-host source, stale-tuple reuse
by another UID, undeclared egress and removal of new-connection permission. These
results cover the generic compiler policy. Advanced integrations and physical
hardware still need their own candidate-specific tests.

For each enabled translator, choose a local replica client covered by its
compiled access rules and a listening peer on the opposite address family.
Record both endpoint addresses, the selected route, TUN RX/TX packet deltas
and receiver-confirmed bytes for uploads and downloads. An unpermitted port
on that listening peer must remain unreachable. On public WKP configurations,
`nft list counter inet lanrith nat64_non_global_drops` reports filtered
destinations. RFC 7050 prefix-discovery answers remain available through DNS.

Before a hardware capacity trial, record the release, CPU, NICs, negotiated
speeds, MTUs, offloads and effective qdisc in each direction. Choose links
with enough headroom for the application goodput target after protocol overhead.
Measure the deployed shaper against its configured limit. A higher capacity
trial needs a separate profile with enough bandwidth. Keep the intended
forwarding and identity policies active throughout. Agree the packet sizes,
flow count, upload/download mix, sustained duration and loss and latency limits
for each path before measuring. Repeat after warm-up and retain individual
runs, median goodput, packets per second, per-core utilization, retransmissions,
TUN and NIC drops, and UDP loss and p95 RTT during load. Identify the
saturated link, shaper or CPU before changing production settings.

`tests/native/translation/nat64_capacity_native.py` exercises this measurement path in the
disconnected systemd fixture with all three translators. It accepts
`--seconds`, `--rounds`, an optional `--wan-mbit` CAKE rate and a candidate
`--tayga-deb`. It tests PTB on a 1,492-byte IPv4 bottleneck with a larger
synthetic IPv6 ingress. The client must receive ICMPv6 type 2, code 0 with MTU
1,512, then receive a reply to a boundary-sized and a smaller datagram.
Physical qualification requires a receipt for the intended hardware and traffic mix.

The required native parser check also runs `tests/native/dhcp/dhcp_native.py`. In private
mount/network namespaces it loads an older-schema synthetic Kea lease file with
an explicit subnet ID, checks native assigned-address counts before renewal,
receives DHCPACK, then switches Kea across read-only A, B and A configurations with different pool sizes. It verifies that the lease retains
its ID, that canonical owner snapshots preserve it and that Kea accepts the
supported upper bound. Actual owner lease import and populated-image upgrade/
rollback still require the corresponding owner artifacts and state.

Run `python3 tests/native/extensions/extensions_native.py --result /output/extension-systemd.json`
in an uninitialized, offline systemd container with a synchronized host clock.
In the dedicated no-NIC QEMU guest booted with `rdinit=/fixture-init`, add
`--fixture-clock` to establish the native policy helper's clock prerequisite
on the disposable kernel. The generated optional launcher waits through a
pending observation and starts its test service after the protected current-boot
acceptance is committed. A deliberate failure in that optional service leaves
core acceptance intact. A separate mandatory failure blocks the native
boot-complete target. The report records the clock mode and any of the four
allow-listed container mount failures reset by the fixture.

`tests/native/factory/storage.py` creates a signed synthetic EROFS image and expands it with
the matching builder's `systemd-repart`. It verifies that the second slot and
state appear without moving or changing signed data, hashes or signatures.
It uses regular files and a disposable test authority. TPM and encrypted-state
boot behavior remain separate qualification requirements.

`tests/native/logs/logs_native.py` qualifies the selected Alloy binary in an offline
namespace. It imports missing, empty and ordinary journal messages. The first
two produce the fixed body `journal message absent`. The test checks the
stopped queue files for unselected fields and reads the redacted bodies, native
timestamps and service identities at a TLS OTLP receiver. It fills the 64 MiB
logical queue, observes rejected enqueues, kills Alloy, restarts it and drains
the recovered queue. It samples allocated filesystem blocks through recovery
against a 160 MiB test budget. The receiver returns HTTP 401 for a subsequent
record. The test requires a failed send and fresh synthetic heartbeat receipts
after the outage and after authentication recovers. Base qualification binds
these results to the test, implementation and audited binary.

For a dedicated, source-preserving Cilium receiver, compare both rendered
source filters with the image before rollout. Supply the extracted image root
and the rendered Service, Deployment and CiliumNetworkPolicy in one or more
YAML files. The following names are examples.

```sh
python3 scripts/qualify/logs/check_log_receiver.py --image-root ./image \
  --service monitoring/router-ingest ./rendered-router-ingest.yaml
```

The check follows the compiled route to the LB-IPAM VIP and resolves the
Service's HTTPS target port against its selected pods. It requires the
exporter's host prefix in both `loadBalancerSourceRanges` and the Cilium
ingress rule for that port. It checks the dedicated namespaced policy render.
Verify Cilium source-range enforcement, any additional cluster policies and
the actual peer address at both filters in the deployment. A translated path
requires its own peer-address contract. At rollout, use the authenticated
OTLP receiver to confirm a recent heartbeat for the accepted image, deployment
and boot. A queued heartbeat from an older boot can arrive during drain.

For the receiver alarm, capture `lanrith-status` over the authenticated operator
channel after promotion. Refresh this observation at every boot and use the
verified image for that deployment. From the receiver's authorized query
client, run the following against its Loki read endpoint.

```sh
host=$(cat ./image/etc/hostname)
curl --fail --silent --show-error --get "$LOKI_READ_URL/loki/api/v1/query_range" \
  --data-urlencode "query={host=\"$host\",job=\"router-journal\",unit=\"lanrith-telemetry-heartbeat.service\"}" \
  --data-urlencode 'since=5m' --data-urlencode 'limit=100' -o ./range.json &&
python3 scripts/qualify/logs/check_heartbeat_receipts.py --image-root ./image \
  --status ./accepted-status.json ./range.json
```

Run the query and check on each monitoring interval. Alert on a nonzero exit
from either command. The check requires two matching schema 1 events with
increasing `monotonic_ns` in the accepted boot. It checks the journal boot ID
and stdout transport in the structured metadata returned by Loki. The latest source
`emitted_unix_ns` and Loki entry timestamp must both fall inside the deadline.
The journal may record the line up to 20 s after the producer timestamp.
The preceding sample can be up to twice the age budget. A newer heartbeat from an
unexpected boot or release raises the alarm. An old record delivered from the
queue keeps its source time. Legacy events
without a source time leave freshness unknown. During a prolonged outage the
first sample can fall outside the query window, so retain the alarm until two
qualifying samples appear there.

The default 90 s age budget allows 60 s for the period, 10 s for timer delay
and accuracy, 15 s for transport and 5 s for clock error. The default future
allowance is 5 s. Measure receiver transit and clock offset before adjusting
`--max-age-seconds` or `--clock-skew-seconds`. Add the monitoring poll interval
when calculating how long an operator may wait for a silence alarm.

The generated `alloy.service` uses notify readiness and a watchdog. Its
supervisor requires every root graph component to be healthy before reporting
readiness and exits if a component fails later. Alloy's HTTP readiness and
health endpoints alone are insufficient: they can return success after the
exporter component has exited. An unavailable remote collector uses the retry
queue and does not by itself make the component graph unhealthy.

Alloy retains its state under `/var/lib/lanrith/alloy`. Its unit exposes that
directory at `/var/lib/lanrith-alloy` inside the service's mount namespace, so
the unprivileged exporter can use it while `/var/lib/lanrith` remains root-only.
The native test exercises that mount and permission boundary separately from
the journal delivery pipeline. It also verifies that the supervisor's queue and
failure observations reach a capability-free reader through the exporter group,
while that reader cannot read the exporter credential and unrelated service
identities cannot read the observation. The health collector rejects stale or
previous-boot observations; it does not replace unavailable counters with zero.

`tests/native/directory/directory_native.py` qualifies the directory reader's generated host
egress and the separate TLS observer in an offline namespace. Synthetic peers
exercise both address families, LDAPS, StartTLS, incorrect names and authorities,
expired certificates, plaintext refusal and slow peers. Working alternate
listeners and interfaces provide positive controls before enforcement denies
other users, sources, destinations, ports and egress interfaces. The probe sends
no LDAP Bind request. StartTLS framing follows
[RFC 4511 section 4.14](https://www.rfc-editor.org/rfc/rfc4511#section-4.14).
The result binds the test, fixture, compiler and runtime digests, and is required
by base qualification and consumer admission. Actual directory authentication,
grants and the owner's complete image remain separate qualification work.

For profiles with directory-authorized access rules, qualify the intended
provider version, schema mapping and read permissions in an isolated instance.
Seed at least two groups and two accounts, including one active device with a
verified network binding, placement and access. Require a fresh applied grant.
Remove the device from its access group while preserving placement. Require a
fresh zero-grant receipt and confirm the firewall has withdrawn access.

Use the reader's `-check-provider unpaged` and `unpaged-withdrawn` stages for a
directory serving ordinary LDAP searches, including the stock Authentik 2026.8.3
direct outpost. On paging-capable servers, also run `single-page`, `multi-page`
and `withdrawn` to exercise actual continuation cookies in both searches.
Interrupt a search before the final response and check that the existing grant
keeps its expiry. Record the provider artifact, search mode and reader/helper
digests. A successful TLS bind alone establishes neither membership nor withdrawal.

The offline systemd fixture runs the reader and enforcing helper with synthetic
StartTLS results. Run `tests/native/policy/policy_service_graph_native.py --check-unpaged` with
the same `--candidate`, `--collector-sha256` and `--result` inputs as the
binding-service fixture. It checks both paging and ordinary searches, including
limits, interrupted reads, kernel grant expiry and withdrawal. The
`--check-provider` flag runs the paging checks supported by Policy Agent v0.1.18.

`scripts/qualify/credentials/qualify_credentials.py` runs the generated credential socket and units
under systemd in an offline disposable container. It resolves the reviewed local
builder to an immutable image ID, mounts public source read-only, and supplies
no owner input, key, physical disk, daemon socket or host cgroup bind. Readiness
polls the same container through transient observation failures; the runner
does not restart it. A timeout or failed cleanup cannot publish a passing result.

`tests/native/credentials/credentials_native.py` checks operator staging/confirmation, rejected
root and unrelated users, unchanged consumers after malformed input, native
LoadCredential bytes, an empty capability set, no-new-privileges, INET/write
denial and an uninterrupted completion observer. Completed failed requests are
collected. Its consumer and completion observer are synthetic; actual SSH,
encryption, backend authentication and full owner-image update/recovery still
need their own evidence.

The credential fixture also runs the actual generated logging pre-start command
with systemd's credential copy. The unprivileged consumer checks
the staged bytes and private-file metadata without reading the protected source
store. The reader accepts a private owner file or systemd's root-owned file with
an exact read ACL for the consumer UID. A real-kernel check rejects grants to
other users, the owning group and everyone else. An admitted synthetic observer retains its directory read group after the
main command starts, can read metadata and cannot read the password. This check
is mandatory in the 19-case credential gate and binds the log runtime, renderer,
observation admission and protected-reader implementation. The final daemon
command is a fixture here; the separate journal test executes the real exporter.

Base qualification requires `credential-qualification.json` with all checks,
matching test/runtime/runner digests, confirmed cleanup and an assessment no older
than six hours. The qualification record and consumer admission bind its digest
to the authenticated release asset. Local or pull-request results cannot set the
production qualification flag.

The same journal qualification now exercises an admitted local reader through
the actual selected exporter. Five additional checks cover body withholding and
original OTLP timestamps, reader/credential/journal permissions, 1 MiB rotation
with two backups, remote progress while the local filesystem refuses writes, and a new producer
epoch after forced process loss. Local sent/failed counters and recovered output retain the original producer
time. Base qualification requires these checks, their bounded output/failure
measurements and the current observation-admission source hash. These component
tests do not establish a complete extension's event schema or durable image
lifecycle; generated-unit resource/log-rate settings still need image testing.

`scripts/qualify/ids/qualify_ids.py` runs the IDS gate with the exact base archive and a
matching local builder. It resolves the builder to an immutable image ID, mounts
source and the archive read-only, and mounts a new empty staging directory for
output. The offline container has bounded memory/PIDs and explicit namespace and
network capabilities. It publishes the report only after removing the owned
container and staging directory. For example, on the build host:

```sh
python3 scripts/qualify/ids/qualify_ids.py --builder REVIEWED_LOCAL_BUILDER \
  --base /absolute/path/lanrith-base.tar.gz \
  --result /absolute/output/ids-qualification.json
```

Docker is the default runtime; `--runtime podman` selects Podman. The output
directory must exist and the result must be new. `tests/native/ids/ids_native.py` hashes the
canonical root-owned detector executable inside the archive without extracting
the filesystem, then requires the matching builder executable to have identical
bytes. It parses the generated configuration and admitted alert rules, runs the
generated command from `/` under the dedicated UID with `NoNewPrivileges` and
only `CAP_NET_RAW` in its effective and bounding capability sets,
checks the selected Debian package and upstream version, replays a benign dual-stack
PCAP against both SIDs and the global rate limit, captures synthetic WAN
traffic, excludes LAN-only packets and checks forwarding
before, during and after detector operation. The explicit log-directory argument
is exercised by the generated command rather than supplied independently by the
test.

Base qualification requires `ids-qualification.json` with all seven checks,
exact filesystem/executable bindings, current implementation hashes, removed
fixture state and a native assessment no more than six hours old. Its digest
enters the authenticated qualification record and consumer selection. Consumer
admission checks that the native assessment was fresh at the original base
qualification time. An unchanged historical base can still use a current
security reassessment; a missing or altered IDS receipt cannot be substituted.

This establishes component behavior in the matching builder. It does not qualify
the complete image, its deployed libraries, actual WAN hardware or the owner's
topology. A standalone component run without `--base` emits diagnostic output
only; publishing native evidence requires both `--base` and `--result`.

To qualify maintenance on a disconnected systemd guest with the selected
packages, run `python3 tests/native/ids/ids_systemd_native.py --isolated`. The test
reapplies tmpfiles, rotates EVE through the managed unit, reads capture counters,
and checks both sides of the rotation against numbered traffic. The OTLP test
uses `python3 tests/native/ids/ids_delivery_native.py --alloy /path/to/reviewed/alloy`
in a separate offline Debian fixture with journal tooling. For a physical
capacity claim, agree the sustained packet rate, burst length, maximum capture
loss and forwarding latency before testing. Record the NIC/driver/offloads,
NIC missed/dropped counters, kernel capture losses, TCP gaps, memory pressure,
CPU and peak cgroup memory during each run.

The DNS observation gate also runs before base promotion. `scripts/qualify/dns/qualify_dns.py`
starts a fresh offline systemd container, with source and base archive mounted
read-only and only a private result directory writable. It extracts only the two
canonical root-owned Unbound and checkconf executables into that disposable
fixture. It checks their actual bytes, builds the synthetic owner overlay, and
uses its locked accounts, curated runtime modules and generated units. The
receipt binds all implementation inputs and the assembled runtime/account files.
Archive aliases, links, duplicates, changed inputs, failed cleanup or incomplete
evidence prevent a passing result from being published.

The native checks cover IPv4 and IPv6 client observations over UDP and TCP,
reader/producer custody, crash and reconnect, absent and stalled readers,
disabled selection and the global boot check during a collector failure.
`qualify_base.py` requires fresh evidence for the same filesystem. Consumer
admission authenticates its hash and rechecks the claim at the original base
qualification time; a later security reassessment can retain the exact unchanged
base. These component checks do not qualify full-image DNSSEC, recursion,
authoritative updates, translated clients, packet load or image recovery.

`tests/vm/platform/vm.py` is the native UEFI qualification runner used by the full base
build. It creates regular-file disks, a disposable TPM, its own SSH agent and
a test signing authority in tmpfs. Restricted guest networking permits only
loopback administration. It exercises installation read-back, Secure Boot,
verity, TPM and manual state encryption, recovery acknowledgment, SSH/PAM,
automatic boot observation and inactive optional services,
one-shot updates, explicit acceptance, replay and tamper rejection,
interrupted staging, failed-health fallback and populated state. Only the
bounded JSON result is retained publicly; test disk images, recovery keys,
serial transcripts and test credentials are not release artifacts. Adding
this runner does not establish a passing result: the actual candidate must
complete it before production admission can be enabled.

`tests/unit/runtime/factory/test_factory_console.py` uses real pseudo-terminals to check both input
choices, ownership through destructive confirmation, absent devices, stale input,
disconnects and private-output isolation. `tests/vm/recovery/qualify_factory_consoles_vm.py`
adds a diskless, network-disabled QEMU drill with actual Linux VGA/keyboard and
UART drivers. It selects each console, checks that choices appear on both, and
confirms that synthetic private material appears only on the selected console.
That drill tests console behavior; the signed factory profiles above still
qualify media verification, encryption and storage writes.

The root boundary and its residual risk are defined in `security-model.md`.
Native qualification's `unprivileged-control-boundary` check exercises the
administrator without a forwarded credential and all installed non-root
accounts. Root policy mutation is a positive control on a disposable clone,
not a promise that the running kernel can constrain unrestricted root.

The separate `rootless-administration` native profile compiles
`administration.root_access: disabled`, boots the signed result, and confirms
that direct root login, sudo, su, agent forwarding, set-user-ID/set-group-ID
files, file capabilities and source YAML are absent. Its unprivileged SSH
session can inspect status and stage upload bytes in its bounded temporary
directory, but cannot invoke a privileged runtime or service-control operation.
It also checks the running SSH master for the rootless unit's
`NoNewPrivileges`, seccomp, capability and filesystem restrictions. The
root-enabled profiles deliberately do not apply that SSH restriction to the
post-`sudo` session because successful elevation enters the trusted root
boundary described in `security-model.md`.

Boot-authority qualification inventories firmware `db`/`dbx`, shim and MOK
trust separately for OVMF and each supported physical profile. It records every
boot entry and tests unsigned and broadly vendor-signed alternate loaders,
fallback paths, `BootOrder`, loader default and boot-count manipulation, plus a
complete older signed UKI/root/verity set. Record which images remain authorized
to unlock state, including the intended compatible fallback, and reject silent
acceptance of an unexpected image. Test revocation separately: the shared PCR
signing authority does not provide TPM NV anti-rollback for older signed images.
It also observes the ESP read-only during ordinary operation, writable only
inside staging/blessing, and read-only again after success and every injected
failure. Source checks for the mount policy are not hardware evidence.

Telemetry qualification uses a collector outside the router. It verifies the
TLS server identity and credential, receives the boot observation and at least
two one-minute heartbeats, and checks their boot, release and configuration
identities against the candidate. The collector must alert when Alloy stops,
the route or collector becomes unavailable, a heartbeat is replayed or stale,
or an unexpected identity arrives. Independent probes must also alert on
changed listeners and enforcement behavior; a plausible heartbeat supplied by
compromised root is not evidence that live policy remains intact. Qualification
records queue saturation/eviction behavior, collector outage recovery and
redaction fixtures without retaining credentials.

For SNMP, run `python3 tests/native/snmp/snmp_pollers_systemd.py --disposable-systemd`
as root in an uninitialized Debian systemd VM with only loopback. Install the
appliance's Net-SNMP binaries and libraries, or mount its root read-only at
`/opt/fixture-platform`. The fixture builds two credential-bearing overlays,
checks the exact remote CIDRs in the unit and both firewall directions, and
reads a host IF-MIB counter from the normal and failover addresses. It also
withdraws a shared prefix while the prior UDP tuple is still established.

For the signed-boot rehearsal, supply each build with the matching synthetic
`profile(sequence)` from `tests/native/snmp/snmp_slot_probe.py`, encoded by
`lanrith.contracts.snmp.credentials.configuration`. Enable the `fixture-monitor`
user and boot sequences 9, 10, 9 and 10 against one encrypted state volume.
Run `python3 snmp_slot_probe.py SEQUENCE INTERFACE` as root inside each boot
using a temporary copy of the probe. It checks the image identity, active
daemon, authenticated interface counter, explicit rejection of the inactive
profile and removal of the old provisioning command. Compare its engine ID and boot
count between consecutive boots. The monitoring owner completes the
[deployment poll](operations.md#snmp-polling-and-fallback) separately.

Compromise-recovery qualification starts with populated state and credentials,
then assumes their bytes were stolen. It injects forged, stale, oversized and
malformed leases, DNS journals, directory grants/history, RADIUS fallback,
translation allocations, update inboxes, SSH identity and enabled extension
state. The signed recovery boots with `/var` `nodev,nosuid,noexec`, rotates the
SSH key using a fresh unpredictable generation, and admits only explicitly
migrated data. Tests from a separate host confirm that every old directory,
TSIG, BGP, RADIUS, log, SNMP and extension/console credential is rejected after
external rotation. Expired grants and unused automation identities remain
denied. Populated-state upgrade and rollback still pass for the non-compromise
path; recovery deliberately does not promise to retain exposed authority.

Resource and fault qualification is a candidate test, not a source-inspection
claim. Run it on an isolated clone with representative leases, DNS journals,
policy grants, translation allocations, log queues and an admitted update.
Exhaust blocks and inodes independently for state, update, journal and telemetry
paths; drive each enabled daemon to its signed `MemoryMax`, `TasksMax` and
`LimitNOFILE`; fill bounded nftables/conntrack/neighbour/DHCP/policy structures;
then inject truncated, oversized and malformed durable records. Move the wall
clock both behind and ahead of directory observations and release evidence,
including across a reboot that resets the monotonic clock. A fault may reduce
availability, but must not create a permit, revive an expired grant, replace a
retained translation identity, admit an old sequence, select an unauthenticated
boot entry or publish a partial state file. Record recovery time, dropped work,
queue eviction and externally observed alarms as limits. The campaign remains
open if any path was skipped because its positive control did not work.

The final campaign is staged as one directory containing `campaign.json`,
`report.md`, `harness/` and `evidence/`. The campaign binding names the exact
source commit, owner configuration, effective configuration, factory release,
local patch and lab certificate digests; firmware, Secure Boot variables, disk
and TPM baselines; every update candidate and disposable clone; deviations and
required report/harness/oracle paths. Run `scripts/release/evidence_bundle.py seal` with
a separate evaluation key, then verify with an independently obtained
certificate. Verification recomputes every member and rejects missing, extra,
altered, linked, noncanonical or wrong-authority bundles. The signing key and
trusted certificate are not evidence supplied by the tested router.

Fresh-install recovery has additional VM runners and evidence described in
[recovery qualification](recovery-qualification.md). Run the affected recovery
cases against the release candidate. Historical tests that deliberately override
experimental gates do not qualify the supported compiled-policy path.

The optional `tests/native/policy/policy_bindings_component_native.py` fixture exercises a
nonempty cohort with the generated binding service, real helper IPC, nftables,
Kea and local journal provenance. Run it only in a new offline systemd container
with its own mount/network namespaces, no external interfaces and no installed
Lanrith state. Supply the source at `/source`, the reviewed development binaries
and `candidate.json` at `/candidate`, and a new private result directory at
`/output`:

```sh
PYTHONPATH=/source python3 -B /source/tests/native/policy/policy_bindings_component_native.py \
  --candidate /candidate --collector-sha256 REVIEWED_COLLECTOR_SHA256 \
  --result /output/native.json
```

The separate collector digest binds its executable in addition to the existing
candidate inventory. Bound the container's memory and PIDs, retain source and
executable hashes, and remove the owned container before recording cleanup.
The fixture uses synthetic directory proposals, a synthetic accounting service
running as `freerad`, and a lease seeded before the real Kea daemon starts.
These checks cannot establish RADIUS authentication, directory authority, DHCP
packet behavior, translated traffic or complete-image startup and recovery.
Development binaries cannot satisfy selected-release or package admission.

Trusted companion fixtures can compose the Python `qualify` function with a
configuration callback, an observer account at the fixture UID/GID, and an
`observe_stage(stage, configuration, native_files)` callback. The stages are
`applied`, `incomplete`, `bindings-recovered` and `directory-reconfirmed`. This
allows an extension's own read-only client to observe the same real lifecycle.
These are test-code hooks; neither directory input nor the CLI selects code.
`prepare_interfaces(configuration)` may create a companion's disposable topology
and return its root interface names for cleanup. `prepare_ruleset(configuration,
native_files)` may return the final native firewall after extension wiring.
The fixture still compiles the unchanged normalized policy baseline against that
actual loaded ruleset, matching image finalization order. Both hooks are local
test composition only; they grant no image or selected-package admission.

The experimental `tests/native/firewall/firewall_metadata_native.py` fixture tests an NFLOG
codec and generated default-deny instrumentation. Its `--service` variant adds
actual build-allocated accounts, generated systemd wiring and the bounded spool.
The candidate has no current release or full-image admission. Run it only in an
offline disposable container with separate mount/network namespaces, read-only
source and one writable result directory. The fixture checks both namespace
identities against controller-supplied `LANRITH_FIXTURE_OUTER_NET` and
`LANRITH_FIXTURE_OUTER_MNT` values before changing its firewall or sysctls.

The fixed logging group supplies bounded packet headers to the core decoder;
only source/destination tuples, interfaces, original kernel time and bound rule
identity leave it. Kernel peer identity comes from `recvmsg`, not the message's
PID field. The nonroot receiver discards effective, permitted, inheritable and
ambient capabilities after its initial NET_ADMIN group bind. Its remaining
NET_ADMIN bounding bit cannot restore those capabilities under NoNewPrivileges;
the fixture checks that firewall writes and group reconfiguration fail.
The protocol follows the [Linux NFLOG interface](https://github.com/torvalds/linux/blob/master/include/uapi/linux/netfilter/nfnetlink_log.h).

IPv4/IPv6 TCP, UDP and ICMP tests reach the actual generated input/forward
default-drop paths. A bounded, nonterminal log statement is followed by an
unconditional counter/drop statement. Stalling or removing the receiver and
exhausting the sampler must leave denied packets blocked and explicitly allowed
UDP replies available. Sampling and startup gaps prevent a complete packet-count
claim. Earlier guards, explicit-owner rules, policy-agent and translator paths,
output and service namespaces are outside this fixture's observation coverage.
The service variant also checks reader write/credential denial, forced restart,
an invalid contract actually exiting and the real global boot checker, and
disabled endpoint removal. Its rootless fixture masks only four known kernel
pseudo-filesystem mount units before testing; any other initial failure is
rejected. It never clears an observer or core failure to pass the boot check.
The generated unit keeps its 64 MiB, eight-task, 24-descriptor and 5%-of-one-CPU
bounds. The remaining NET_ADMIN bounding bit cannot restore cleared capabilities
under NoNewPrivileges. Consumer mapping and complete-image qualification remain
required before release.

`scripts/qualify/firewall/qualify_firewall.py` is a required base-build gate. It stages the exact
archived nft executable at its fixed native path and checks its complete loaded
shared-library closure against ordinary root-owned files in the same archive.
Missing, duplicate, linked or unsafe targets fail qualification. A broken
executable or mismatched library cannot fall back to a builder executable.
The container has no external network, and its source and subject mounts are
read-only. The runner checks both inputs again after execution and publishes
`firewall-qualification.json` only after removing its own container.

Base qualification requires this receipt within six hours, with current source
bindings, matching archive bytes and every generated-service check. Admission
authenticates its artifact digest and validates the receipt at the base's
original qualification time; a later security reassessment does not turn an
old native test into a fresh test. The receipt records the actual host kernel
and userspace versions. Tests using a component-only archive establish that
component boundary; they do not qualify a complete base, its image kernel,
translated paths or a signed owner image.

## Client NTP service

Boot the signed candidate on its isolated test network. From a client on each
NTP-enabled attachment, run the following command with the profile used to
build that candidate and the attachment's key under `networks`. A client
network namespace on the qualification station lets the profile stay on that
station.

```sh
python3 scripts/qualify/ntp/qualify_ntp_client.py --profile candidate.yaml --network home
```

The command uses the kernel's route to each advertised IPv4 or IPv6 listener
and checks its source address against the profile's admitted prefixes. Chronyd
`-Q` then has eight seconds per family to obtain an accepted offset measurement.
It leaves the client clock untouched. The JSON result includes the normalised
profile digest, attachment, time, source, target and acceptance for each family.
Archive it with the qualified image digest and deployment sequence. A failed
family returns a nonzero exit. A profile or attachment without client NTP service
returns `not-selected` and sends no packets.

In the disposable fixture, interrupt UDP/123 replies on the client path and
rerun the command. Verify failure for the affected families while the local
observer still records a successful tracking query. Restore the path and
verify client acceptance. Separately interrupt only the fixture’s upstream,
compare the reference timestamp and estimated error to the declared clock
objective, then restore the reference and wait for a newer reference update.
`tests/native/ntp/ntp_client_systemd.py` exercises this sequence against a clock-disabled
appliance daemon with synthetic LAN and upstream namespaces. Its `--timers`
mode stops the observer and collector timers independently and checks the real
textfile exporter through expiry and recovery.
