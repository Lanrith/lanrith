# File-by-file review of the remaining runtime

## Implementation after review

At the time of this review the tree contained **74 authored Python files**, down from 81. See the [current measurements](runtime-python.md#what-ships) for local fallback. Five installed implementations and three empty package initializers were removed. The external installer gained one module for first-time policy enrollment. The default router still selects nine implementations and its installed initrd selects zero. [Current profile inventory](runtime-python.md)

| Area | What the image now uses |
| --- | --- |
| Service networks | Generated networkd veth definitions for both topologies, with one controller to attach the verified peers and apply the private firewall before activation. |
| Translation and hardware | Networkd applies the addresses and routes to the marked TUN. An exclusive creator retains ownership because networkd reassigned a foreign TUN in the collision test. Route verification lives in qualification. Hardware diagnostics require explicit selection. Firmware controls cooling on the currently supported boards. |
| Metrics and logs | The Chrony exporter, node_exporter and server-side recording rules supply clock, mount and link metrics. Alloy is the service process. Observed log profiles retain the component-health and delivery receipt. Directory profiles use one verified OpenSSL connection per endpoint and read trust-anchor expiry from the signed image. |
| DNS and policy | Static zones are compiled. The external maintenance command handles retained-zone transitions. A policy-selected installer provisions native first-install records. The packaged status command replaces the Python adapter when the selected component release provides it. |
| Installation and recovery | Build tools validate static media policy and generate operation menus. External media retain device binding, operator authorization and interrupted-write recovery. |

## Inventory at the time of review

**The default installed router ships nine runtime implementations.** Six handle updates. The other three manage the service network namespace, retained SSH host identity and reads from protected records. The default installed initrd contains zero runtime implementations. The external USB installer contains seven, including one it shares with the router.

The checkout contains **81 authored Python files** under `lanrith/runtime`. Of these, 63 contain implementations and 18 are package initializers. There are 17 service directories plus the package root. The table counts each path once. Python creates `__pycache__` directories locally. Image launchers, shared contracts and packaged programs such as systemd live outside this source tree. Counting the authored launchers, contracts and package initializers brings the default image to 24 authored Python files. [Image inventory](runtime-python.md)

| Where to look | Files | What the count covers |
| --- | ---: | --- |
| [Default router](#default-router) | 9 | Present in the minimal first-install overlay. I compared every implementation with the current source byte for byte. |
| [Other installed profiles](#other-installed-profiles) | 29 | Additional implementations the installed-router builder can select across different profiles. |
| [Provisioning, recovery and the optional initrd console](#provisioning-recovery-and-the-optional-initrd-console) | 25 | Only selected outside the installed root. Four of these implement restore, whose build restrictions are described below. |
| [Package initializers](#package-initializers) | 18 | One docstring per file, with no imports or startup actions. |

## Decisions for the next refactor

| Order | Change to make | What the evidence supports |
| ---: | --- | --- |
| 1 | Remove the unused translation route verifier from installed images. Remove custom fan control and its survey. | The three route functions have only test callers. Debian fancontrol accepts a final image-supplied configuration. Select it only for supported boards. |
| 2 | Generate networkd files for the service and VPP veth pairs, and for translation TUN addresses and routes. | Both pairs stayed down before firewall activation. VPP attached and detached. A name collision left the wrong peer in place, and stopping networkd left the TUN present. Keep ownership, namespace attachment and teardown explicit. |
| 3 | Move direct directory TLS probes, generic host metrics and log processing into generated monitoring configuration. Add a Chrony exporter only on NTP-observation profiles. | Alloy reported direct TLS success, expiry, mount state, carrier and log queue size. The Chrony exporter reported all tracking inputs and removed them on socket failure. LDAP StartTLS needs the packaged OpenSSL client. |
| 4 | Keep pre-storage filtering for DNS, firewall and IDS observations. Move BIND's explicit retained-zone transition to external maintenance. | The packaged observation candidates emitted extra fields or lacked the input transport. BIND replayed an acknowledged transition and preserved an unrelated dynamic record. |
| 5 | Use the existing image-supplied SSH identity on private per-device images. Fold policy readiness into the packaged status client. | The SSH option already brings the default from nine runtime implementations to eight. The current native status client has a socket timeout and peer check. Adding the operator's wait and readiness semantics removes a 2,302-byte wrapper on policy images. |

These recommendations and counts describe the pre-implementation baseline. The results record identifies each binary, input, observed failure and limit of the test. [Replacement trial results](runtime-trial-results.md) · [Recorded measurements](runtime-trial-results.json)

## Default router

### [update/update.py](../lanrith/runtime/update/update.py)

Discovers the running disk, the partitions backing the active root and the EFI system partition. The slot planner compares the four signed payload sizes with the baked limits, free EFI space and inactive partition sizes. The module also provides the file-copy, boot-selection and EFI write operations used by staging. The external installer and the basic recovery console import this same file.

**Keep the live disk operations.** Assembly already supplies the layout and transfer rules. Space remaining at upload time, which slot is active and which device will receive a write can all change after assembly.

### [update/staging.py](../lanrith/runtime/update/staging.py)

Takes an operator upload, verifies its release and copies its admitted members into a protected inbox. At staging time it reopens that inbox, plans against the current disk under the transaction lock, invokes systemd-sysupdate with the four image-owned transfer files and verifies the result before scheduling the candidate boot.

**Keep admission and staging.** The two disk observations protect different operations, separated by a potentially interrupted boot or a delay. The signed VM exercised resuming from the inbox after a power cut with the original upload removed.

### [update/image_operation.py](../lanrith/runtime/update/image_operation.py)

Handles the operator socket, accepts a manifest digest, serializes competing requests and records promotion progress on persistent storage. After a reboot it reconciles the recorded intent, the bootloader selection and the last accepted image. A signed predecessor adds a separate rollback handler.

**Move one fixed check to assembly.** Validate the final operator name in the image's installed manifest there and remove the name-format check in `policy()`. Keep the socket peer UID check and the transaction records. They identify the actual caller and show which steps completed before an interruption.

### [update/operations.py](../lanrith/runtime/update/operations.py)

Implements the root-side boot commands. Status reads systemd's previous readiness result. Acceptance starts the readiness unit, completes the boot target, calls the packaged boot-blessing program and publishes the boot receipt. A watchdog-enabled profile can check who owns the live watchdog. The seed-refresh command delegates to the packaged systemd service.

**Keep the acceptance and status interfaces.** The service dependencies already express boot readiness. The receipt still has to identify the boot that actually succeeded. Further reductions should preserve both the public receipt and recovery after an interrupted promotion.

### [update/slot_state.py](../lanrith/runtime/update/slot_state.py)

Provides the common directory lock and durable JSON writer. The writer creates a temporary file, sets its mode, synchronizes it, renames it and synchronizes its parent. Promotion state is private. Boot receipts that status consumers need are published readably.

**Keep the shared writer.** These records describe operations that have happened on this installation. Both automatic and operator-requested promotion need the same interruption and permissions behavior.

### [update/state_contract.py](../lanrith/runtime/update/state_contract.py)

Reads and updates the inventory of formats previously written to encrypted state. When admitting an update, it checks whether the candidate can read a prior component's state, including an SSH identity left by an earlier rotation. The inventory can span a release in which that component was disabled.

**Split the validation by input.** Validate each immutable image's own contract at assembly. Keep the compatibility comparison and validation of the merged inventory on the device, where the actual `/var` history is available.

### [network/service_runtime.py](../lanrith/runtime/network/service_runtime.py)

The service unit uses this controller to create the private network namespace and one veth pair, apply generated iproute2 configuration and bring the attachment up. It records link and namespace identities so a retry or stop can clean up resources it created without deleting another interface of the same name.

**Generate the veth configuration with systemd-networkd.** Bake both endpoint names and MACs into the `.netdev` and match the intended name and MAC in the `.network` file. Set `ActivationPolicy=manual`. In the guest, all four ends stayed down when networkd restarted after moving the first peer. The moved peer kept its interface index. A name-only match changed an unrelated veth’s MTU to 1370. A MAC match preserved its original MAC and MTU of 1500, but networkd still could not create the intended peer.

Keep one small attachment operation for the namespace. Recognize both owned ends before moving or deleting either. Apply the baked firewall inside that namespace before raising the links. Networkd 257 created the pair and preserved it across restart, while an explicit peer move was needed for this topology.

### [host_access/ensure_ssh_host_key.py](../lanrith/runtime/host_access/ensure_ssh_host_key.py)

On images with a retained device identity, this helper verifies the private and public Ed25519 pair and can resume a partially applied, signed identity rotation on encrypted storage. Under the default retain policy, initial key creation uses OpenSSH. The helper remains available for recovery of a pending rotation.

**Use the existing image-supplied key option for private per-device builds.** Assembly installs the final key and omits the launcher and this module. The measured minimal profile falls from 130,292 to 113,877 bytes. Devices that generate and retain their own identity still need the rotation path.

### [records.py](../lanrith/runtime/records.py)

Shared file reader used by boot status and several observers. It opens a bounded regular file, checks its owner and permissions, and decodes JSON while rejecting duplicate keys. Callers can also require an exact set of fields.

**Keep for mutable records.** A receipt in `/run` can change after the image boots. Build admission can validate fixed manifests, but it cannot tell a reader who wrote today's receipt.

## Other installed profiles

### [update/steady_recovery.py](../lanrith/runtime/update/steady_recovery.py)

On a failed operator update, the recovery handler verifies the local slot's signed manifest, actual EFI image and partition bytes, retained state and the staging receipt. A separate path handles legacy images with an embedded predecessor.

### [update/slot_evidence.py](../lanrith/runtime/update/slot_evidence.py) and [boot/trial.py](../lanrith/runtime/boot/trial.py)

The updater and signed initrd share the manifest and partition checks. Before state unlock the initrd can return only to the verified persistent default of a counted trial. Once state is available, the updater additionally binds fallback to the durable operation record.

### [translation/translation_runtime.py](../lanrith/runtime/translation/translation_runtime.py)

The generated NAT46 and NAT64 units call three actions. Start creates the owned TUN interface and installs its addresses and routes. Stop removes the owned link. Reset removes matching connection-tracking entries for the translator's prefixes. The file also contains a separate verifier that enumerates forwarding cases and asks the kernel which routes it would use.

**Move the verifier to qualification and give the TUN configuration to networkd.** Move `status()`, `effective_routes()` and `forwarding_cases()` to the tests that call them. This removes 5,462 source bytes on translation profiles. Bake the TUN owner into `[Tun]` and the addresses and dedicated routes into a matching `.network` file. The guest got owner 65534, the configured /32 and the routed /24.

Keep explicit teardown of the owned TUN and the prefix-scoped conntrack reset. The route remained link-down without a translator holding the TUN. The device survived stopping networkd. Neither event proves an active translator or clears stale flows. [Generated unit commands](../lanrith/compiler/translation/translation.py) · [Native TUN test](../tests/native/translation/tun_policy_systemd.py)

### `network/service_namespace.py`

The explicit VPP acceleration topology has two veth pairs, one for the host service attachment and one for VPP. This controller records and configures both pairs and their namespace, restores incomplete starts and tears down only matching links. A profile that selects PCI ownership alone does not trigger this controller.

**Use the same attachment operation for the VPP topology.** Generate the second veth from the compiled topology. The packaged VPP AF_PACKET plugin attached to the networkd-created host link, brought it up and detached it. Its peer survived inside the namespace.

Consolidate the two controllers around the ownership and cleanup operation described for the default router. Delete this 20,118-byte implementation when the VPP unit uses that common entry point. The net saving depends on the size of the shared operation.

### [hardware/hardware.py](../lanrith/runtime/hardware/hardware.py)

The hardware helper takes the compiled PCI ownership policy and finds the physical function, its kernel driver, network interface and IOMMU group. It records ownership around a change to the VFIO driver and supports verification of the resulting binding. The diagnostic command also calls its status routines.

**Retain the PCI transition and recovery record on VFIO profiles.** Native driver override and reprobe moved a guest PCI function in a one-member IOMMU group from virtio-pci to vfio-pci and back. Interrupting the sequence immediately after unbind left the function driverless. Generate the intended PCI identity and driver in the image. Keep the live group check, previous owner and interrupted-handoff recovery in the writer. Physical board behavior is a separate qualification.

### [hardware/hardware_diagnostics.py](../lanrith/runtime/hardware/hardware_diagnostics.py)

The privileged maintenance command samples PCI drivers, IOMMU group members, hugepages, VFIO character devices and the processes holding them. This is an operator inventory. The binding service calls its own implementation in the preceding file.

**Offer this as a diagnostic image choice.** Assembly already omits it when root access is disabled. A separate diagnostics selection would remove 10,501 bytes from eligible hardware images where operators can use maintenance media. It would also withdraw the on-router diagnostic command from those images.

### `fancontrol/fancontrol_runtime.py`

On software-controlled boards it opens the selected hwmon outputs, drops privileges, samples temperatures and fan feedback, and writes PWM demand from the compiled curve. It also supports full-speed fallback and a read-only hardware survey.

**Remove the custom controller and its inspect command.** For a board with a supported native fancontrol mapping, bake the final /etc/fancontrol into the image, select the Debian package and enable its unit. Render the sensor-to-PWM mapping and native temperature and PWM limits from the board profile. Reject curves or fail-safe requirements the package and board cannot implement. Firmware-managed boards omit the package and unit.

The packaged configuration check accepted complete mappings, including paths to absent hardware, and rejected missing required fields. It checks the file shape. Thermal response, fan stall and sensor loss require physical board evidence before declaring a board supported. Reject a request for software cooling on an unsupported board at generation. [Fan control results](runtime-trial-results.md#fan-control-and-serial-access)

### [host_access/verify_serial_passphrase.py](../lanrith/runtime/host_access/verify_serial_passphrase.py)

PAM invokes this helper on the configured serial login. It checks the user, PAM context and terminal, verifies the supplied passphrase against the image-supplied hash and, when configured, serializes updates to the login cooldown.

**Keep the current serial verifier for the existing credential and cooldown contract.** On the packaged PAM stack, two failures on ttyS0 denied the same account on ttyS1 until the cooldown expired. The module recorded one tally for the account. The existing verifier limits the tally to the configured terminal and verifies an image-supplied scrypt value. A direct substitution of the tested PAM stack changes both the tally interface and the credential path.

### [host_access/serial_idle_watchdog.py](../lanrith/runtime/host_access/serial_idle_watchdog.py)

Follows the serial getty's systemd invocation, identifies its login child and reads the UART receive counter. It expires an authenticated session after the configured period without input, including a session occupied by a foreground command.

**Keep the UART input timer on serial profiles.** With a one-second shell TMOUT, an idle foreground command was still running after its deadline. The supported behavior expires a logged-in session while a foreground process owns the terminal. Shell prompt inactivity cannot supply that result.

### [dhcp/kea_observer.py](../lanrith/runtime/dhcp/kea_observer.py)

The directory reader asks this restricted endpoint for a client's current leases within the declared subnet. The statistics path reports pool use and recounts older leases that lack pool IDs. Both use fixed requests to the local Kea control service. Plain DHCP service can run without the observer.

**Keep the pool recount and restricted lease lookup.** Kea 2.6.3 loaded two lease rows without pool IDs. Both addresses were inside pool 7. Kea reported two assigned to the subnet, zero to pool 7 and two to pool 0. The native counters would under-report pool 7. Stopping Kea made the control request fail. Preserve an unavailable result on that path and keep the subnet-limited lookup for directory admission. Plain DHCP images need neither operation.

### [dns/dns_migration.py](../scripts/maintenance/dns_migration.py)

A selected dynamic-zone transition starts a private BIND primary against the retained zone and journal. It checks fixed RRsets and uses DNS update prerequisites to move image-managed records from their previous to desired values. It accepts an already completed transition and stops on a conflicting change.

**Remove the router pre-start migration and select it on external maintenance media.** Static records belong in the built zone. Use an explicit maintenance operation only when a retained writable zone must undergo a declared transition. Against a real BIND journal, killing the server after its acknowledgement, restarting and reapplying the transition preserved the desired RRset and an unrelated dynamic record. A conflicting prior value was refused.

Package the existing reconciler with the external operation, mount the bound state volume there and complete the transition before booting the new image. This run exercised the journal and reconciler. Booting that signed medium belongs to implementation acceptance.

### [policy/policy_runtime.py](../lanrith/runtime/policy/policy_runtime.py)

One command initializes the policy helper's persistent records and recovers interrupted enrollment. Two worker modes obtain the current managed cohort, collect directory bindings and publish a complete snapshot or an explicit collection failure. The helper consumes that distinction when enforcing policy.

**Move first enrollment to the external provisioner.** Use the packaged helper's existing initialization interface and supply an explicit maintenance operation for enabling policy on an already-installed router. Keep live binding collection with the policy consumer while it requires fresh observations.

### [policy/status.py](../lanrith/runtime/policy/status.py)

Runs the packaged status client against a fixed socket as the policy operator. It interprets enforcement mode, helper readiness, the pinned policy, recent directory data and the absence of a reported failure. Its optional wait loop retries and its exit status tells callers whether enforcement is ready.

**Add readiness and waiting to the packaged client, then delete this wrapper.** The installed client exposes the status socket, expected server UID and per-query timeout. Its help contains no wait or enforcement-readiness option. Port the existing readiness predicate, operator identity requirement, JSON shape, overall wait deadline and exit codes. Point the installed command at the native client. This retires 2,302 bytes on policy images.

### [directory/directory_runtime.py](../lanrith/runtime/directory/directory_runtime.py)

The directory health job connects to each configured address using TLS or LDAP StartTLS. It checks the certificate against the configured name and CA, then writes the number of verified endpoints and the earliest peer certificate expiry. The probe uses no directory bind credential. This is telemetry for a live remote service.

**Use Alloy for direct TLS reachability and OpenSSL for StartTLS and exact leaf expiry.** Emit one blackbox TCP/TLS target per configured IP. Bake the CA, expected server name, minimum TLS version and two-second per-target timeout. Alloy verified IPv4 and IPv6, rejected a wrong name and failed a stalled peer after two seconds. It reported the earliest certificate expiry in the verified chain. The current program reports the peer leaf. With a CA expiring two days before the leaf, both Alloy expiry gauges returned the earlier date. On profiles that require exact leaf expiry, use the same successful OpenSSL session for reachability and leaf expiry to avoid probing twice.

Use packaged OpenSSL’s LDAP StartTLS negotiation in a narrowly selected observation adapter. The tested Alloy TCP exchange added a newline to the binary request and accepted a refusing peer which subsequently offered TLS. OpenSSL accepted both valid reply forms and rejected both refusal cases. OpenSSL also returned the verified leaf on direct IPv4, direct IPv6 and StartTLS peers. The adapter owns the bounded endpoint group and metric publication. Bake both the per-address two-second limit and the 16-second group deadline into the observation service. The wire-protocol parser can go.

### [observations/directory_health.py](../lanrith/runtime/observations/directory_health.py)

The producer uses this library to read the baked endpoint manifest. Metrics uses it to read the baked CA expiries and the observation from the previous file. It checks who published the sample, which boot it belongs to, its 90-second age limit and whether the endpoint counts agree with the reported result.

**Move direct TLS health aggregation to the monitoring rules.** Have the compiler emit the expected endpoint count and CA expiry. Count fresh successful targets for that directory and require all expected addresses before publishing aggregate expiry. Age out missing series at 90 seconds. Preserve the existing leaf-expiry meaning when migrating consumers. The unequal-expiry fixture confirmed that relabeling the chain metric would change alerts.

Remove the JSON reader from profiles whose consumers use the new series. Keep the reader where the file is still a public observation or a selected StartTLS producer publishes it.

### [logs/logs_runtime.py](../lanrith/runtime/logs/logs_runtime.py)

Observed logging profiles use this program to prepare local files, start Alloy, wait for its component graph, sample queue and delivery counters, publish health and notify systemd. Plain export already runs Alloy directly. Only the observed path needs the extra supervision.

**Give Alloy the log pipeline and systemd the service process.** The generated local path redacted and rotated 16,000 synthetic records without a Python supervisor. Generate the protected directory with tmpfiles, launch Alloy directly and scrape its component states and exporter metrics. A successful HTTP readiness response preceded a healthy graph. For graph health use the root controller’s component metrics.

The writer created rotated files as 0644, including with a default ACL. The current startup logic admits these files behind a protected directory and restores their owner, group and 0640 mode on restart. Preserve protected traversal and admitted-reader behavior. Keep only the ownership or lifecycle adapter required by installed readers, current-boot receipts or the systemd watchdog until those consumers are migrated.

### [observations/log_health.py](../lanrith/runtime/observations/log_health.py)

Consumers read Alloy's published health record through this library. It checks the writer, current boot and 15-second age limit and extracts queue sizes, failed deliveries and optional local delivery counters. It handles a producer restart through an optional epoch field.

**Move queue and component telemetry to Alloy metrics.** Select the logs exporter’s queue size and capacity by exporter and data type. The idle remote leg showed zero queued and 67,108,864 capacity. Failure counters were absent before a failure. Scope any zero default to a successful, fresh scrape. Use graph component states for graph health.

Keep the file reader on profiles exposing the current 15-second receipt or producer epoch. Remove it together with that interface when those consumers use scrape freshness and process restarts. Local file counters and an end-to-end delivery receipt cannot be inferred from an empty remote queue.

### [metrics/router_metrics_runtime.py](../lanrith/runtime/metrics/router_metrics_runtime.py)

Collects the router-specific Prometheus textfile for node_exporter. It samples mounts, interfaces, service state, firewall and policy state, client and DHCP inventory, and selected observations. It publishes per-query success alongside the measurements so an unavailable backend can be distinguished from a real zero.

**Use the existing node_exporter scrape for generic host measurements.** The exporter exposed mountpoint, device and filesystem labels, link operational state, carrier and received bytes. Generate recording rules for read-only status on the exact configured mountpoints and reuse native carrier and traffic metrics. Keep the explicit configured-interface inventory, administrative IFF_UP flag, missing-device behavior and combined usability where the public series require them. The fixture had a root mount and no separate /var mount.

Keep image, policy, DHCP and client measurements with their actual sources. On profiles with node_exporter, reuse that exporter to avoid starting another copy through Alloy.

### [metrics/metrics_runtime.py](../lanrith/runtime/metrics/metrics_runtime.py)

Serves HTTP metrics requests at the configured listener and forwards them to a fixed backend. It enforces a total scrape deadline, bounds concurrency and aggregate buffering, and frames responses for both HTTP/1.0 and HTTP/1.1.

**Keep the existing metrics proxy and omit HAProxy.** HAProxy is absent from the minimal signed root and the package list. It was an offline comparison. With 15-second client/server timeouts, HAProxy 3.4.9 allowed an 18-second active scrape. It also forwarded a chunked backend response to an HTTP/1.0 client without Content-Length. These both differ from the existing proxy contract. [Proxy and image results](runtime-trial-results.md#metrics-proxy-and-measured-boot)

### [metrics/query.py](../lanrith/runtime/metrics/query.py)

Runs subprocesses used by metrics collectors under a shared deadline, limits output and cleans up the process group. It also parses chronyc tracking output into synchronization, reference time and a clock-error bound.

**Remove the Chrony parsing path when its callers switch to exporter metrics.** Keep the bounded process runner for other router-specific queries. Move the tests for the one-value tracking convenience function to the supported metrics interface and remove the re-export and wrapper with those callers.

### [metrics/readers.py](../lanrith/runtime/metrics/readers.py)

Provides the name-to-module lookup used by the router metrics collector. The checkout version imports all four observation readers. Assembly writes a profile-specific version containing only the readers selected for that image. Importing the generated version starts no workers.

**Keep the build-generated selection.** Deleting it by adding unconditional imports to the collector would bring optional readers back onto minimal metrics images. It can disappear when the collector has no optional record readers left. [Assembly of the reader list](../lanrith/build/assembly.py)

### `ntp/ntp_health_runtime.py`

Runs chronyc as the Chrony service account inside the service namespace. It reads the private control socket and publishes a bounded sample of synchronization, reference time and clock error, tied to this boot and namespace. It supplies NTP telemetry to readers that lack access to the control socket.

**Replace the Python producer with a profile-selected Chrony exporter.** In the guest, chrony_exporter 0.16.0 ran as _chrony against chronyd’s private socket in the service namespace. It reported reference timestamp, leap state, stratum, system-time correction, root delay and dispersion. After chronyd stopped, chrony_up fell to zero and the tracking series disappeared.

Package this extra native binary only with NTP observations. It weighs 18,916,788 bytes uncompressed and replaces two Python files totaling 7,939 source bytes on profiles that would otherwise select both. This trades image space and a daemon for less custom code. Bind its scrape endpoint inside the service namespace, grant Alloy access to that endpoint and preserve exclusive socket access for the Chrony account. Bake the unit, scrape target and recording rules into the image.

### `observations/ntp_health.py`

Verifies the ownership and mode of the Chrony sample, checks its age and matches its boot ID and network namespace inode. It understands both supported record versions and returns the clock-error and reference-time fields when available.

**Retire the file and its reader with the switch to fresh exporter samples.** Generate the existing synchronization predicate from leap status, stratum and reference identity. Derive the error bound from absolute system-time correction plus root dispersion plus half root delay. Gate both reference time and bound on an eligible synchronized source, a successful query and a fresh scrape. Expire results after 90 seconds. Tie exporter lifetime to the namespace and discard samples from its predecessor.

A guest chronyd synchronized to a second isolated NTP server. The exporter and chronyc reported the same reference timestamp. Its derived bound of 137.46 microseconds fell between chronyc readings of 132.39 and 138.24 microseconds bracketing the scrape. The socket-loss case removed all tracking series. Namespace replacement and the dashboard transition remain integration work.

### [observations/dns_metadata.py](../lanrith/runtime/observations/dns_metadata.py)

Decodes Frame Streams, dnstap messages and DNS wire fields into client-edge metadata. It reads compressed names, selected answer types, result codes and transaction identities. The reduced record can be written to the observation spool without storing the raw packet or TXT payload.

**Keep DNS decoding at the observation socket.** Packaged dnstap-read handled a compressed response. Its default summary omitted the answer data required for the reduced record. Both detailed formats emitted the fixture’s TXT content. On a truncated stream it printed the complete earlier message and exited successfully. None of the tested modes supplies this feed’s bounded field projection and loss reporting.

### [observations/dns_observations_runtime.py](../lanrith/runtime/observations/dns_observations_runtime.py)

Consumes the socket passed by systemd, checks the connecting Unbound identity, handles framing and reconnects, and sends decoded records to the bounded spool. It reports disconnections and bad input separately from successful observations.

**Keep the systemd socket and receiver only on observed resolver images.** Bake the socket, permissions and selected Unbound identity into the profile. The bundled Alloy rejected a dnstap exporter component. Keep peer authentication, stream framing and disconnect accounting at this ingress. Feed downstream systems only the already-reduced events.

### [observations/firewall_metadata.py](../lanrith/runtime/observations/firewall_metadata.py)

Opens and configures the NFLOG subscription and decodes kernel messages for generated firewall log rules. It extracts selected IPv4/IPv6 addresses, protocol fields and rule metadata, rejecting malformed or unsupported packets. It drops the configuration capability once the socket is set up.

**Keep the NFLOG field filter before persistence.** A real nftables drop sent an event to ulogd2. Its stock JSON writer included addresses and ports as well as UID, GID, packet mark and checksums. Filtering this JSON after it lands on disk is too late. Keep the existing parser on observed firewall profiles.

### [observations/firewall_observations_runtime.py](../lanrith/runtime/observations/firewall_observations_runtime.py)

Runs the optional firewall observer. It checks the local account, verifies the incoming kernel sender, resolves interface indexes, associates records with the generated rules and writes allowed events to the shared spool. It counts overruns and sequence gaps.

**Keep the kernel receiver and its loss counts. Generate downstream Alloy processing.** The nftables drop remained effective in the guest. Alloy projected selected tuple fields and discarded the fixture UID after receiving JSON. This exercised a trusted loopback test input. It did not authenticate a kernel sender or measure netlink overruns. Keep those responsibilities with the receiver and send only approved fields onward.

### [observations/ids_observer.py](../lanrith/runtime/observations/ids_observer.py)

Receives local Suricata datagrams with sender credentials. For an alert it emits only the signature ID, interface and event time. For statistics it selects capture, drop and reassembly counters, computes deltas when samples are comparable and publishes a snapshot for metrics.

**Keep the credentialled Unix datagram receiver and do the downstream projection in Alloy.** Suricata 8.0.8 still emitted flow ID, source and destination endpoints and signature text with payload, packet, alert metadata and tagged packets disabled. Alloy emitted only the requested signature ID, interface and event time from a synthetic input. Its syslog component rejected Unix datagram input. Retain sender attribution and filtering before any journal or disk write. Baking the projection into Alloy applies to the downstream path.

### [observations/ids_health.py](../lanrith/runtime/observations/ids_health.py)

Reads the IDS statistics snapshot for metrics. It checks the observation directory owner, validates the totals and optional deltas, and compares both timestamps against a 75-second age limit. The IDS producer also uses its counter definitions.

**Keep the IDS counter snapshot and reader on profiles that export those metrics.** The tested Alloy graph had no registered Suricata exporter. Projecting an alert demonstrated field selection only. The receiver still supplies the comparable counter deltas, producer resets and 75-second sample age that its metrics consumer uses.

### [observations/observation_spool.py](../lanrith/runtime/observations/observation_spool.py)

Shared by DNS and firewall observations. It appends bounded records, rotates files at the configured limit, counts overwritten or failed writes and publishes a per-boot health record identifying the producer epoch.

**Keep one bounded spool for the two observation producers.** DNS and firewall both retain an ingress worker. Alloy demonstrated log rotation and exporter queue metrics. These describe a different queue from the per-producer sequence, overwrite and write-failure counts consumed here. Keep this file selected only alongside those producers.

## Provisioning, recovery and the optional initrd console

The external provisioner writes an already-built image to a confirmed disk. Image assembly and signing run on the builder. Five implementations supply the basic independent recovery medium with its console, terminal authentication, verified boot device discovery, slot inspection and shared updater disk helpers. Extra readers and writers depend on the recovery policy. [Provisioner and basic recovery inventory](../lanrith/build/runtime_files.py) · [Recovery feature selection](../lanrith/build/recovery/recovery_build.py)

### [factory/installer.py](../lanrith/runtime/factory/installer.py)

The external installation command discovers eligible disks, obtains physical confirmation, installs and verifies the signed image, initializes encrypted state and tests the offline recovery key. It applies the baked DNS seed to the new writable volume during provisioning where configured.

**Keep on external installation media.** Partition definitions, allowed target policy and seed files belong in the built image. The identity of the plugged-in target and the success of writing it are properties of this installation.

### [factory/factory_console.py](../lanrith/runtime/factory/factory_console.py)

Makes installation progress visible on the allowed physical consoles. One terminal takes ownership of each prompt, and only that terminal handles private input. A separate function constructs the console list and normalizes terminal names and speeds.

**Move list construction to assembly.** Assembly already writes `factory_consoles`. The fallback expression in `allowed()` evaluates `specifications()` even when that list exists. Read the compiled list directly on freshly built media. All 11 console tests passed, including dual-console selection, disconnect and confirmation ownership. Keep prompt ownership and terminal handling on the installer.

### [factory/deadline.py](../lanrith/runtime/factory/deadline.py)

Bounds the wait for operator input and tells systemd how much longer an installation step may take. Its alarm expires before the manager deadline so the installer can unwind a failed step and restore console handling.

**Keep with the installer.** A unit timeout can cap the entire process. To remove this helper, the installer must still time out individual unanswered prompts while leaving time for cleanup during long disk operations.

### [boot/device.py](../lanrith/runtime/boot/device.py)

The installer and independent recovery environment use this library to locate the read-only, verity-backed root and identify its backing disk and partitions. It reads the firmware's current Secure Boot and setup-mode flags when required.

**Keep at the point where external media selects a disk.** The image declares what boot mode it requires. The firmware state and actual boot medium are only observable on the machine.

### [boot/measured_boot.py](../lanrith/runtime/boot/measured_boot.py)

Parses the sections of a unified kernel image (UKI), checks its signed measurement data and calculates the initrd measurement for comparison with the approved TPM policy. Assembly uses it too. External provisioning and selected repair profiles include it.

**Move the test-only measurement-budget wrapper into qualification and use systemd-measure for build calculation.** GNU objcopy extracted all seven measured sections independently and matched the project reader byte for byte. On the signed sequence-12 UKI, the packaged calculator’s SHA-256 PCR 11 value at enter-initrd produced the same policy digest as the Lanrith calculation and an embedded signed entry. Keep the checks for the permitted section layout, measurement authority and policy when admitting or repairing an image. Matching a digest for one genuine UKI does not qualify malformed layouts. The installed router does not need this calculator.

### [recovery/recovery_key.py](../lanrith/runtime/recovery/recovery_key.py)

A thin wrapper asks packaged cryptsetup whether a supplied offline key opens the specified LUKS keyslot. It passes the key through standard input and returns a match result. The external installer and selected recovery operations use it.

**Keep as a shared call while both paths need it.** The check proves that the key the person has actually supplied works on this volume. Removing the Python file by duplicating its invocation in each caller would save no operation.

### [recovery/console_auth.py](../lanrith/runtime/recovery/console_auth.py)

Used by independent recovery and the optional authenticated initrd failure console. It checks protected files, reads the passphrase from the selected terminal without echo and verifies the configured hash. It also contains a terminal-name validator whose callers are the build and CLI layers.

**Move `require_build_terminal()` into build admission.** Leave the actual terminal and session authentication in each selected environment. The default installed initrd already omits this module.

### [recovery/recovery_failure_console.py](../lanrith/runtime/recovery/recovery_failure_console.py)

The optional installed-initrd failure menu authenticates the physical user, reports predecessor availability, asks systemd to verify the bound predecessor and lets the operator confirm a reboot. Its input is a fixed list of commands.

**Keep only when the authenticated failure console is selected.** Move the schema and terminal-name check for the baked `failure-console.json` to assembly. Retain the systemd result and operator confirmation for the actual predecessor. Choosing firmware or external recovery already avoids this program.

### [recovery/recovery_console.py](../lanrith/runtime/recovery/recovery_console.py)

The independent recovery entry point authenticates the session, loads the bound disk and policy, presents the menu and calls the selected handlers for inspection, backup, repair, restore or firmware work. Its `policy()` function also validates the static operation combinations, disk name and UUID grammar during both build and startup.

**Compile the menu and validate those static fields once.** Have the builder emit the allowed operations and include only their handlers. Preserve the checks against the connected devices, the active session and the separate confirmation for a write.

### [recovery/recovery_authority.py](../lanrith/runtime/recovery/recovery_authority.py)

Each offline writer calls this library to check that its operation appears in the signed recovery policy, the supplied binding matches that policy and the process is in the intended verified initrd. This is the common authorization point for writes.

**Keep the point-of-use decision.** Once the builder owns static schema checking, this path can read the approved fields directly. It still needs to establish which environment is running and which operation is being requested.

### [recovery/recovery_inputs.py](../lanrith/runtime/recovery/recovery_inputs.py)

Resolves separately bound target and release disks, matches partition identities against observed geometry and mounts the specified inputs read-only. It also checks that devices stay distinct and stable while reading an offline release.

**Keep only for operations using those inputs.** Plain inspection of the already-bound slot can dispatch directly to the slot inspector. Optional media readers must establish which removable storage is actually connected.

### [recovery/recovery_state.py](../lanrith/runtime/recovery/recovery_state.py)

Opens the policy-bound encrypted state volume read-only with cryptsetup, verifies the resulting mount and reads retained state compatibility information. It can combine those records with slot inspection to assess a predecessor.

**Keep off basic media unless a state binding or selected operation needs it.** The retained records can reflect releases and device state written since the recovery medium was made.

### [update/repair.py](../lanrith/runtime/update/repair.py)

Despite its filename this is the read-only slot inspector. It compares the actual GPT layout, partition digests and EFI files with an independently authenticated release. Recovery can also use it to inspect the slot's state contract. It is absent from the installed updater.

**Keep on basic inspection media.** A successful build signature establishes what was published. An offline readback establishes what survived on this particular disk. The writer is a separate file described next.

### [recovery/recovery_slot.py](../lanrith/runtime/recovery/recovery_slot.py)

The offline repair writer maps a signed release to the explicitly bound slot, limits writes to the selected partitions and UKI, and verifies the result. It protects the other slot, partition table and encrypted state while it works.

**Keep on media that selects repair or needs its repair helpers.** Generate the list of allowed source artifacts and slot identities in the recovery policy. Preserve the immediate target match and readback when repairing the connected disk.

### [recovery/firmware_recovery.py](../lanrith/runtime/recovery/firmware_recovery.py)

Coordinates an approved TPM re-enrollment after a firmware transition. It compares the live firmware measurement, volume and token inventory with the approved old and destination states, then uses the packaged enrollment tools for the change.

**Move validation of the signed transition's field names, UUIDs and digest grammar into the builder.** Keep comparison with the actual firmware and volume immediately before enrollment. Ordinary recovery images omit this handler.

### [recovery/token_inspection.py](../lanrith/runtime/recovery/token_inspection.py)

Reads the bound LUKS header, enumerates current recovery and TPM token slots and, where required, tests the installed token through libcryptsetup. It also observes whether the measured early-unlock window is still open.

**Keep with offline repair and TPM maintenance.** A signed plan identifies the expected token inventory. Inspecting the actual header prevents operating on a different or changed volume. The installed router's normal unlock uses the native initrd path.

### [recovery/recovery_backup_preflight.py](../lanrith/runtime/recovery/recovery_backup_preflight.py)

Interprets the backup policy, resolves the target and backup devices, and checks their identities, mount state and capacities. It can protect devices read-only before use. The restore preflight can identify a state partition from the disk and GPT even when its encryption header is damaged.

**Move the signed binding's grammar to recovery assembly.** Keep inspection of the connected devices and the checks that source, destination and boot media are distinct. A correctly generated binding can still point at absent hardware during maintenance.

### [recovery/recovery_backup_device.py](../lanrith/runtime/recovery/recovery_backup_device.py)

Orchestrates backup creation. It establishes that the encrypted source is quiescent and read-only, checks the offline key, opens the bound source, mounts the separately bound backup destination and publishes and reopens the backup for verification.

**Select only for backup creation.** The existing selector can omit this writer from a restore-only module set. A read-only inspection console has no use for it.

### [recovery/recovery_backup_auth.py](../lanrith/runtime/recovery/recovery_backup_auth.py)

Implements authentication for the offline backup format. It binds the ciphertext byte stream to its image ID, volume UUID, size and salt, and verifies that binding on read. Backup creation and restore both use it.

**Keep with this backup format.** A signed OS image cannot authenticate a backup taken months later. Replacing the format requires a tested reader for backups already held by operators.

### [recovery/recovery_backup_files.py](../lanrith/runtime/recovery/recovery_backup_files.py)

Publishes the payload and metadata into a private directory and completes the filesystem transaction. On read it checks file identity, holds the opened payload across verification and returns the authenticated backup to the caller. The backup writer also reopens its own output through this code.

**Keep in backup-capable media.** Its filesystem transaction is distinct from authenticating the stream and from authorizing a disk operation. A format replacement must handle an interruption during publication and a file replacement during verification.

### [recovery/recovery_backup_verity.py](../lanrith/runtime/recovery/recovery_backup_verity.py)

Enables fs-verity on the backup payload, reads the kernel measurement from the open file and checks that the same file stays pinned during authentication. The resulting digest is used by the restore workflow and the separate operator receipt.

**Keep with measured backups.** Verification applies to a backup file created on external storage. The kernel already performs fs-verity enforcement. This adapter can go if a packaged backup format supplies an equivalent pinned-file and receipt interface.

### [recovery/recovery_restore.py](../lanrith/runtime/recovery/recovery_restore.py)

The top-level restore coordinator authenticates the selected backup, checks the offline recovery key and asks the operator to match the independently retained receipt. Only then does it prepare the state partition for writing, call the lower-level writer and restore read-only protections.

**Keep behind the explicit recovery operation.** The current build guard rejects offline-backup input without a qualified build or an explicit operation list containing backup. A list containing both backup and restore can pass that guard and still requires the separate runtime authorizations. The presence of these source files alone does not enable restoration. [Recovery build guard](../lanrith/build/recovery/recovery_build.py)

### [recovery/recovery_restore_layout.py](../lanrith/runtime/recovery/recovery_restore_layout.py)

Interprets the LUKS2 metadata from the authenticated backup, derives the data offset for supported layouts and uses a sealed in-memory copy to test the recovery key. It rejects unsupported layouts before the target is touched.

**Keep with restore.** The layout belongs to the backup selected at the console. Image generation cannot establish how that future backup's metadata and encrypted payload are arranged.

### [recovery/recovery_restore_target.py](../lanrith/runtime/recovery/recovery_restore_target.py)

Opens the exact offline state partition exclusively for the duration of the write. It ties the open descriptor back to the signed disk and partition binding and supplies a recheck for changes during the transaction.

**Keep with the writer.** This is a live claim on a block device. It can only be made on the machine that will receive the restore.

### [recovery/recovery_restore_transaction.py](../lanrith/runtime/recovery/recovery_restore_transaction.py)

Copies the authenticated backup to the claimed device, flushes and reads back the copied ranges, and writes the LUKS headers last. It rechecks the target and source measurement as the transaction progresses.

**Keep the header-last writer on restore media.** All ten transaction tests passed, including interrupted body copy, readback corruption and a real LUKS interruption before primary-header publication. The operation belongs on an explicitly selected recovery medium.

## Package initializers

Each source below is a docstring-only `__init__.py`. The image builder copies the package markers required by its selected modules. Removing all 18 from the checkout would change Python packaging and shave no service, probe or startup action. Some docstrings still mention retired behavior, including DHCP listener verification and early unlock. The implementations above and the image selectors determine what runs. [Package installation](../lanrith/build/runtime_files.py)

| File | Package it identifies |
| --- | --- |
| [__init__.py](../lanrith/runtime/__init__.py) | Root namespace for device modules |
| [boot/__init__.py](../lanrith/runtime/boot/__init__.py) | Verified boot device and UKI inspection |
| [dhcp/__init__.py](../lanrith/runtime/dhcp/__init__.py) | Kea lease and capacity observation |
| [directory/__init__.py](../lanrith/runtime/directory/__init__.py) | Directory transport observation |
| `dns/__init__.py` | Writable-zone transitions |
| [factory/__init__.py](../lanrith/runtime/factory/__init__.py) | External installation and its consoles |
| `fancontrol/__init__.py` | Software fan control |
| [hardware/__init__.py](../lanrith/runtime/hardware/__init__.py) | PCI ownership and diagnostics |
| [host_access/__init__.py](../lanrith/runtime/host_access/__init__.py) | SSH identity and serial login |
| [logs/__init__.py](../lanrith/runtime/logs/__init__.py) | Observed log export |
| [metrics/__init__.py](../lanrith/runtime/metrics/__init__.py) | Metrics collection and HTTP serving |
| [network/__init__.py](../lanrith/runtime/network/__init__.py) | Service network namespaces |
| `ntp/__init__.py` | Chrony observation |
| [observations/__init__.py](../lanrith/runtime/observations/__init__.py) | Metadata producers, spools and sample readers |
| [policy/__init__.py](../lanrith/runtime/policy/__init__.py) | Policy enrollment, live bindings and status |
| [recovery/__init__.py](../lanrith/runtime/recovery/__init__.py) | Authenticated recovery consoles and offline media operations |
| [translation/__init__.py](../lanrith/runtime/translation/__init__.py) | TUN, routes and translator lifecycle |
| [update/__init__.py](../lanrith/runtime/update/__init__.py) | Installed A/B updates and external slot inspection |
