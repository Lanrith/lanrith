# Results of the runtime replacement trials

The trials ran on 4 December 2026. Networkd can take over link configuration. Alloy can take over direct TLS probes, generic host telemetry and log processing. Several proposed drop-in replacements changed observable behavior. The cases below identify the part of each Python implementation that can go and the part still needed. [File-by-file recommendations](runtime-file-review.md) · [Recorded results](runtime-trial-results.json)

## Implementation checks

| Implemented change | Result using the replacement |
| --- | --- |
| Shared service namespace controller | With the compiled networkd definitions, the QEMU guest attached both VPP pairs, checked the private drop policy and stopped cleanly. The default service plane also survived repeated start, stop and recreation. |
| TUN ownership and network configuration | A native same-name TUN definition changed the owner of a foreign persistent TUN. The implemented exclusive creator left the foreign address intact, resumed an empty owned TUN and allowed networkd to install its compiled IPv4 and IPv6 routes. The forwarding verifier runs in qualification. |
| Native NTP monitoring | The built 0.16.0 exporter ran in its generated unit. Through the generated namespace firewall and the `/chrony` proxy, a live daemon returned `chrony_up 1`. Stopping the daemon returned `chrony_up 0` and withdrew tracking metrics. Promtool exercised the exporter’s labelled leap state, the clock-error bound, missing devices and ambiguous mounts. |
| Reduced event feeds | The router’s Alloy binary validated both generated configurations. Synthetic IDS and firewall events retained their selected fields and dropped an extra input field. The firewall component runs under the declared reader’s access to the reduced spool. |
| Retained DNS zones | The external maintenance command ran twice against a read-only target and a separately mounted writable volume. BIND changed the managed address and preserved an unrelated TXT record. |
| First policy enrollment | The pinned helper generated its initial records using the image’s admitted profile. The external writer recovered a partially written staging directory and refused a second enrollment over the completed store. |
| Signed root integrity | OpenSSL verified the sequence-12 root hash signature against the certificate shipped in its initrd. A complete offline `veritysetup verify` passed for the original EROFS partition. The same check rejected a disposable copy with one changed byte at offset 1,048,576 and identified that offset. |
| Operator readiness | CLI tests passed with the change applied to the v0.1.19 source. The PR branch pins v0.1.20. The operator CLI and integration tests also passed against that revision with the companion change applied. Images select the Python adapter until the pinned helper package supplies the alias. |

These checks used disposable guests, namespaces and assembled overlays. The signed sequence-12 image supplied the PCR comparison. No new release image was signed or deployed during this refactor.

## Test environment

- The network, driver, PAM, DHCP, BIND, dnstap, NFLOG, Chrony and fancontrol cases used disposable state in a QEMU guest with kernel 6.12.118+deb13-amd64 and systemd 257.13. The guest used an emulated PCI NIC on an isolated network. All zone, lease and credential data were fixtures.
- The directory and logging cases ran the router build of Alloy, v1.20.1+lanrith.1, on loopback. The test inputs entered the generated processing stages through a test-only listener. The Suricata case replayed a synthetic capture with 8.0.8. The proxy test used a separate HAProxy 3.4.9 binary.
- Image inspection used the existing signed minimal sequence-12 root and UKI. The guest included extra candidate packages for qualification. The runs measured feasibility against real programs. They did not publish a new router image or exercise physical PWM outputs.

## Networkd, VPP and translation

| Case | Observed | Change to make |
| --- | --- | --- |
| Fresh service and VPP pairs | Networkd created two veth pairs. With manual activation, all four ends were down before firewall installation. An explicit peer move put each in the service namespace. After installing an nftables input chain with drop policy, both links reached LOWER_UP. | Generate the veth definitions in the image. Keep manual activation and express the firewall dependency in the generated service units. Move each peer and raise the links only after the corresponding prerequisite succeeds. |
| Networkd restart | A restart after creation preserved interface indexes. Restarting again with one peer already moved preserved its index and left both pairs down. After both moves, a restart recreated neither peer in the host namespace. | Let networkd own creation. Keep the namespace attachment step idempotent. |
| Name already occupied | With a name-only match, networkd changed a foreign veth’s MTU from 1500 to 1370 and retained its wrong peer. With a fixed MAC and a name-and-MAC match the original MAC and 1500 MTU survived. The intended peer remained absent. | Generate deterministic MAC matches. The attachment step must identify both ends before use and refuse a conflict. Use the same ownership information for teardown. |
| VPP on the second pair | The packaged AF_PACKET plugin created host-qavpp, set it up and deleted its VPP interface. The moved Linux peer survived the detach. | Generate the second pair with networkd and use one shared namespace attachment operation across both profiles. |
| TUN owner, addressing, routes and stop | Networkd set owner 65534, address 192.0.2.1/32 and route 198.51.100.0/24. The route showed linkdown without a translator attached. Stopping networkd left the TUN in place. | Generate the TUN, addresses and routes. Retain owned teardown and prefix-scoped conntrack cleanup. Move the uncalled production route-verification functions to qualification. |
| PCI driver ownership | With one function in the emulated IOMMU group, driver override and reprobe moved virtio-pci to vfio-pci and restored virtio-pci. Interruption immediately after unbind left the function without a driver. | Use the kernel mechanism with the existing recovery record. Keep the live group and ownership check on PCI handoff profiles. |

The veth fixture used a v257 `[Peer]` section, a `.network` match on the endpoints, `ActivationPolicy=manual` and a separate `ip link set … netns …` operation. The TUN used `[Tun] User=`, `ConfigureWithoutCarrier=yes` and a static `[Route]`. These are files and commands the compiler can emit directly. [systemd.netdev 257](https://www.freedesktop.org/software/systemd/man/257/systemd.netdev.html) · [systemd.network 257](https://www.freedesktop.org/software/systemd/man/257/systemd.network.html)

## Directory TLS and LDAP StartTLS

| Case | Bundled Alloy blackbox TCP probe | Packaged OpenSSL |
| --- | --- | --- |
| Direct TLS over IPv4 and IPv6 | Both targets reported success. A wrong expected name failed. A stalled target failed after two seconds. | Verified TLS and returned the expected leaf on both address families. A two-second process deadline bounded the stalled target. |
| Leaf and chain with different expiries | With the test trust anchor expiring two days before the leaf, both exported expiry gauges reported the earlier date. | Reading the first returned certificate after successful verification recovered the later leaf expiry. |
| Valid LDAP StartTLS | The configurable TCP send appended byte 0a. A strict peer rejected it. A tolerant peer succeeded with and without the optional LDAP response name. | Succeeded with the strict peer and with the optional response name. Rejected the wrong host name. |
| LDAP refusal | A peer that refused StartTLS and then offered TLS produced probe_success=1 with the generic response match. A refusal followed by disconnect failed. | Rejected both refusals. |

Generate the direct TLS probes in Alloy. Use chain expiry for a chain-expiry metric. For existing consumers of the exact leaf expiry, one packaged OpenSSL observation can supply both reachability and leaf expiry, including for direct TLS. For StartTLS, use `openssl s_client -starttls ldap -showcerts -verify_return_error -verify_hostname … -servername … -CAfile …` with a minimum TLS version, a process deadline and successful certificate verification before publishing the first certificate’s expiry. The tool supplies the verified session and certificate. A narrow adapter supplies the metric.

Generate the expected address count, separate trust-anchor expiry, and per-target rules from the image configuration. Preserve the production limits of two seconds per address, 16 seconds per group, and a 90-second freshness limit. The two-second timeout was exercised here. The full eight-target aggregate and its dashboard were outside the fixture. [Alloy blackbox exporter](https://grafana.com/docs/alloy/latest/reference/components/prometheus/prometheus.exporter.blackbox/)

## Alloy logging and host metrics

| Case | Observed | Change to make |
| --- | --- | --- |
| Redaction and rotation | Pushed 16,000 synthetic journal records through the generated local privacy stage. The withheld-message text appeared, the private fixture marker was absent, and the writer rotated three files. Reapplying tmpfiles succeeded with 3,044,916 bytes retained. | Make Alloy the main process. Bake the local processing graph and tmpfiles directory into observation-enabled images. |
| File access | The writer created rotated files with mode 0644 behind the protected directory, including with a precreated 0640 file, umask 0027 and a default directory ACL. Existing startup code tolerates 0644 and resets existing file ownership and mode to 0640. | Keep the protected, setgid parent and admitted-reader behavior. A tmpfiles create rule on one name cannot enforce the mode of future rotated files. |
| Readiness and queue | A basic graph returned HTTP 200 from /-/ready while the current graph predicate was false. The observed graph later reported 11 healthy components. For the idle remote log leg, queue capacity was 67,108,864 bytes and occupancy zero. Failure counters were initially absent. | Scrape the root controller’s component states and the logs exporter’s queue. Keep freshness, current-boot or watchdog behavior where existing consumers rely on it. An empty queue does not establish that a receiver accepted events. |
| Generic host measurements | The Unix exporter returned read-only state for the root mount, per-device carrier, operational state and receive bytes. It also returned kernel timex synchronization and maximum error. The fixture had no separate /var mount or Chrony reference timestamp series. | Use the existing node_exporter scrape where present. Generate rules for the configured mountpoints. Keep the configured-but-absent device and administrative-up semantics that the native operational-state series does not express. |

The tests used the bundled exporter and the generated local logging graph. A previous run with the same Alloy binary also exercised a remote collector outage, recovery and queue overflow. Its result applies to the earlier supervised configuration. The direct-process run above specifically exercised the local pipeline and idle remote queue. [Alloy Unix exporter](https://grafana.com/docs/alloy/latest/reference/components/prometheus/prometheus.exporter.unix/)

## Chrony

The embedded Alloy Unix exporter exposed the kernel timex series, and Alloy rejected a requested chrony exporter component. A separate upstream chrony_exporter 0.16.0 successfully queried the private chronyd socket as the existing _chrony account in the service network namespace. The socket directory was mode 0700. After chronyd stopped, chrony_up changed from one to zero and the number of exported tracking series fell to zero. [Chrony exporter](https://github.com/SuperQ/chrony_exporter)

Use this extra native binary only on NTP-observation profiles. Bind its scrape listener within the service namespace. Generate the synchronization, reference-time and clock-error rules alongside the scrape. The router’s error bound is `abs(system time correction) + root dispersion + root delay / 2`. A second guest chronyd served NTP on isolated loopback. Once the client was synchronized, chronyc and the exporter returned the same reference timestamp. The derived bound was 137.46 microseconds between chronyc readings of 132.39 and 138.24 microseconds taken either side of the scrape. During initial convergence successive queries crossed clock updates, which is why the settled comparison also recorded the reference timestamp. Apply the existing reference, leap-status and stratum rules and expire stale scrapes. The tested exporter binary is 18,916,788 bytes uncompressed. It replaces 7,939 bytes of Python producer and reader source on a profile selecting both, and adds a daemon. Its benefit is the reduction in custom telemetry code. Namespace replacement and end-to-end dashboard migration were outside the fixture.

## DNS, firewall and IDS observation inputs

| Source and replacement tested | Observed before storage | Decision |
| --- | --- | --- |
| BIND dnstap-read on a query, compressed response, TXT response and truncated stream | The default summary contained the name but omitted selected answers and transaction identity. Both detailed outputs printed the fixture TXT body. A truncated stream returned exit zero after printing the earlier complete record. | Keep the observation-only dnstap decoder, authenticated socket and spool. Give downstream Alloy only the reduced record. |
| nftables NFLOG into Debian ulogd2-json 2.0.8-3 | A real drop rule produced a kernel event. The JSON writer emitted addresses, ports and a sequence number alongside UID, GID, mark and checksums. The test packet’s payload marker was absent. | Keep the allowlist before any file or journal write and retain sender attribution and loss counters. This run did not induce an overrun or a disappearing interface. [Debian ulogd2-json](https://packages.debian.org/trixie/amd64/ulogd2-json) |
| Suricata 8.0.8 EVE alerts from a synthetic packet capture | Even with payload, packet, alert metadata and tagged packets disabled, EVE emitted source and destination endpoints, a flow ID and signature text. | Keep the authenticated local send/receive boundary. Persist only the selected alert fields. |
| Alloy projection and transport | A generated loki.process pipeline emitted SID, interface and time from a test alert, and the selected tuple from a firewall event. The excluded body and UID were absent. The syslog source rejected unixgram. The bundled graph also rejected the proposed dnstap, NFLOG and Suricata exporter component names. | Use generated Alloy stages downstream. The HTTP test input supplied no kernel or Unix peer identity. Keep that responsibility and the per-source loss counters at ingress. |

## Fan control and serial access

- **Fan control.** Debian fancontrol 1:3.6.2-2 accepted a complete native config whose declared sensor paths were absent. It rejected a file containing only the sampling interval. Keep the final config in the image and select the package only for a supported board. Remove the Python worker and survey. Physical PWM response, tachometer stall and sensor loss need evidence for each board that is to be declared supported. [Debian fancontrol](https://packages.debian.org/trixie/fancontrol)
- **Serial cooldown.** The tested pam_faillock stack recorded two failures on ttyS0 in a single per-account tally. A permitted login by that user on ttyS1 then returned PAM code 7. After the cooldown, the same call returned zero. The current serial policy has a terminal-scoped counter and an image-supplied scrypt credential. Keep the existing verifier for this contract.
- **Idle expiry.** A shell with TMOUT set to one second continued running its foreground command more than two seconds after the last input. Keep the selected UART receive-based timer for a session occupied by a foreground program.

## Kea and retained BIND data

- **Kea 2.6.3.** Loaded two older memfile rows without a pool ID into a configured subnet. Both addresses fell inside pool 7, and one row had passed its wall-clock expiry without reclamation. Kea returned subnet assigned=2, pool 7 assigned=0 and pool 0 assigned=2. After stopping Kea the control request failed. Keep the bounded per-pool recount and restricted directory lookup. Recount uses lease state and address range. Expiry time alone does not establish a row’s assigned state.
- **BIND.** Applied an image-managed RRset transition in a temporary authoritative primary and journal. Killed named after its acknowledgement, restarted against that journal and reran the same reconciler. The transition completed idempotently, an unrelated dynamically added record survived, and a conflict was refused. Move this operation to external maintenance for retained-zone upgrades. Bake the original zone and all static user records at build time. The mounted journal and reconciliation were exercised here. Signed maintenance-media boot remains an integration step.

## Metrics proxy and measured boot

- **HAProxy.** Inspected the actual signed minimal root under /usr/bin, /usr/sbin and /usr/lib/systemd/system, and checked the image package list. HAProxy is absent. Offline, HAProxy 3.4.9 accepted an 18-second steadily active scrape despite 15-second inactivity timeouts. An HTTP/1.0 client also received a chunked-backend response without the required Content-Length. Keep the existing metrics proxy.
- **UKI measurement.** GNU objcopy independently extracted seven measured sections and the embedded signature section from a copy operation on the signed sequence-12 UKI. Every measured section matched the project reader byte for byte. With `systemd-measure calculate --phase=enter-initrd --bank=sha256`, the native PCR 11 value yielded the same policy digest as the project code and an embedded signed entry. Use the packaged calculation on the builder. Keep authority and allowed-layout validation for external media. This case covered one genuine UKI. [UKI digest and section list](runtime-trial-results.json)

## External console and restore

The factory console’s 11 tests passed, including selection between monitor and serial console, owner disconnect and confirmation. Move console-list generation to the builder and keep terminal handling on the installation medium. The restore writer’s ten transaction tests passed, including an interrupted body copy, corrupt readback and a real LUKS interruption before publishing the primary header. Retain that writer on restore media. [Console tests](../tests/unit/runtime/factory/test_factory_console.py) · [Restore transaction tests](../tests/unit/runtime/recovery/test_recovery_restore_transaction.py)
