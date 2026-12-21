# Reducing the remaining router Python

The measurements in this review predate [local fallback](runtime-python.md#what-ships). The default first installation at the time shipped nine runtime implementations, down from ten. They total 130,292 bytes of source. A build with a per-device SSH key ships eight and 113,877 bytes. The source tree contains 63 implementations. [Profile and directory counts](runtime-python.md) · [Current recommendations and trial evidence](runtime-file-review.md)

Six of the nine files belong to the updater. They total 98,715 bytes and now include the boot observation previously shipped as a separate module.

The minimal image lost 4,514 bytes of Python implementation source. The seed service drop-in grew from 74 to 852 bytes, including its shell guard. Counting both changes gives a net reduction of 3,736 uncompressed bytes.

## Implemented changes

### Offline updates

| File | What changed |
| --- | --- |
| `compiler/update/transfers.py` | Renders four complete files. Each protects the installed sequence and reads from the admitted offline source. Each partition transfer contains its role GUID and GPT label pattern. The final transfer writes a counted UKI with three tries under `/EFI/Linux` on the ESP. |
| `build/assembly.py` | Writes the files under `/usr/share/lanrith/sysupdate` while building the slot. The finalizer compares their hashes with the merged root. The packaged update timer cannot discover this private definitions directory. |
| `runtime/update/update.py` | The device-side text renderer is gone. The module discovers the running disk and protected ESP, checks available capacity and identifies the inactive partitions. |
| `runtime/update/staging.py` | Verifies the incoming release and rechecks the device geometry under the existing transaction lock. It binds the selected disk to a root-only link for the transfer, passes the admitted inbox and verified ESP to sysupdate, and removes the link afterward. The image's four definitions stay read-only throughout. |

On a disposable GPT image, Debian systemd-sysupdate 257.13 wrote the three successor partitions and counted UKI. The predecessor partition contents, labels, UUIDs and previous boot entry survived the transfer. The regression also checks that all four transfer files stay byte-identical. A signed software-TPM VM also booted the staged successor, survived an interrupted inactive-slot write, resumed staging from its authenticated inbox and fell back from a successor with a failed required service.

### Boot seed, capacity and acceptance

| File | What changed |
| --- | --- |
| `build/update/boot-seed.conf` | The image installs this drop-in on the packaged seed service. A short shell command checks that the mounted ESP is the partition systemd discovered on the boot disk. It locks the directory and runs `bootctl random-seed` with the service's own writable mount. The operator's `refresh-boot-seed` command requests the unit and waits for its result. [Packaged seed service](https://www.freedesktop.org/software/systemd/man/257/systemd-boot-random-seed.service.html) |
| `compiler/update/transfers.py`, `runtime/update/update.py`, `runtime/update/staging.py` | The compiler writes limits for the UKI and three partition payloads. The same planner checks these limits, the actual inactive partition sizes and the ESP reserve before copying an upload and again before staging it. The separate upload capacity calculator is gone. |
| `runtime/update/operations.py`, `runtime/update/slot_state.py`, `runtime/update/image_operation.py` | The updater reads PID 1's readiness result and publishes the boot receipt. The separate boot-observation module and duplicate record writers are gone. Publishers lock the directory, synchronize the file, rename it and synchronize the parent. Private records keep mode 0600. Consumers can read the two public boot receipts at mode 0644. |

### First installation and recovery media

| File | Image selection |
| --- | --- |
| `build/runtime_files.py`, `build/assembly.py` | An image with a signed predecessor installs the rollback implementation and a launcher that selects it. An unbound image launches the update command directly. The installed-router package check still checks all selected imports. |
| `runtime/update/image_operation.py`, `runtime/update/steady_recovery.py` | Signed installations authenticate the previous slot from local evidence and check its compatibility with retained state. Explicit legacy bindings remain supported. |
| `build/recovery/recovery_build.py`, `runtime/recovery/recovery_console.py` | Basic recovery installs slot inspection. A state UUID adds the encrypted-state reader. A separate release source adds the removable-input reader. Repair, backup and firmware profiles select their transitive dependencies. The basic console drops from seven implementations to five. |
| `host_access/ensure_ssh_host_key.py` | An image-supplied Ed25519 key already removes this helper. The default key policy still supports a device-generated identity and an unfinished rotation across slot changes. |

### Static service checks

| Service | Where the decision lives | What the device still does |
| --- | --- | --- |
| PCI handoff | The compiler resolves the ownership graph from the supplied facts, checks bindings, groups and hugepages, and emits the ownership digest used by retained handoff records. Image finalization pins `ownership.json`. | Checks the installed PCI devices, drivers, IOMMU peers and allocated resources before binding. |
| Translation | The compiler renders the TAYGA configuration and its metadata. Image finalization checks the exact bytes for each selected translator. | Manages the TUN and routes and handles actual connection state during teardown. |
| Directory health | The compiler checks the TLS endpoint, address count, hostname, port and CA path. Image finalization checks the selected metadata and supplied trust file and derives certificate expiry from the final CA. | Connects to the actual peer and verifies TLS or StartTLS. Consumers enforce the freshness of the resulting observation. |
| Fan control | Fan curve, channel policy and selector validation live in `compiler/fancontrol/settings.py`. The finalizer pins the compiled policy. The shared contract contains the channel grammar and numeric ranges used with sysfs. | Reads sensors, detects duplicate physical outputs, verifies PWM writes and applies full-speed fallback on failure. |

### Inherited shell helpers

The signed EROFS fixture contained `configure-nat46`, `configure-nat64`, `configure-nat64-internal` and `network-checks.sh` from the base. The finalizer removes the three obsolete setup scripts and any inactive translator units. A selected translator runs its compiled service and TUN configuration. Only the VPP hardware helper still sources `network-checks.sh`, so the finalizer also removes that file from profiles without the hardware helper.

### Files removed from the runtime tree

None of these 26 programs were selected by a current image. Retiring them reduced the runtime source review by 26 files. The installed-image savings above come from changing profile selection and removing code from modules that actually ship.

| Previous runtime paths | Disposition |
| --- | --- |
| `boot/boot_health.py`, `host_access/verify_ssh_listeners.py`, `journal/verify_flush.py` | PID 1 readiness inspection survives as a native test fixture. The old SSH and journal verifiers were removed. |
| `boot/early_failure.py`, `boot/early_unlock.py`, `boot/tpm_enrollment.py`, `boot/tpm_migration.py` | Historical fault-injection and enrollment tests use test-side fixtures. Production build admission imports the shared release contract directly. |
| `factory/disk_layout.py`, `factory/grow_var.py`, `factory/factory.py`, `factory/legacy_slots.py` | The growth helpers were removed. The old combined dispatcher and slot-record reader are historical fixtures. Fresh installation uses the external provisioner. |
| `recovery/enrollment_records.py`, `recovery/recovery_enrollment.py`, `recovery/fallback_state.py`, `recovery/recovery_select.py` | Historical enrollment, retention and selection fixtures moved under tests. The old gated-fallback, failed-boot observation and serial-selection VM experiments depend on the previous initrd layout. Firmware preparation uses the current offline token inspector. |
| `credentials/activation.py`, `credentials/credential_operation.py`, `credentials/credential_store.py`, `credentials/systemd_credential.py`, `extensions/extension_credential_operation.py`, `network/systemd_service.py` | Removed the credential store, mutation commands, service-stop helper and tests specific to the retired protocol. Private image assembly supplies the native files and systemd credentials. |
| `dns/dns_runtime.py`, `radius/radius_runtime.py`, `routing/routing_runtime.py` | Removed the boot-time seed, key and configuration stagers. Previews and signed builds use native service paths. Initial writable DNS data is seeded during external provisioning. |
| `snmp/command.py`, `snmp/service.py` | Removed in-place SNMP credential writes and startup staging. Net-SNMP reads the slot's credential file and retains its engine history. |

## Earlier file-by-file decisions for deployed profiles

This section records the proposals at the end of the updater reduction. The subsequent replacement trials resolved the open comparisons below. Use the current file-by-file review for implementation decisions. [Current recommendations](runtime-file-review.md) · [Measured results](runtime-trial-results.md)

### Minimal first installation · 9

| File | Responsibility and decision |
| --- | --- |
| `update/update.py` | Handles disk and ESP discovery, target planning and inbox limits. Checks the compiled payload limits against the upload and live device. Preserve active-slot exclusion, device identity, free space and bounded copies of newly supplied data. |
| `update/staging.py` | Admits the upload, pins its files, invokes sysupdate and checks the candidate before scheduling it. Reads the immutable transfer files. Keep rechecks that bind an irreversible write to the disk observed during admission. |
| `update/image_operation.py` | Serves operator requests and reconciles interrupted changes to the accepted image, boot selector and receipts. Use the static transfer configuration and conditional fallback handler. Keep one transaction owner across automatic and manual promotion. |
| `update/operations.py` | Blesses healthy counted boots, reports PID 1 readiness and publishes acceptance and heartbeat records. The seed command delegates to the packaged service. Readers use the boot ID and committed receipt to identify the accepted deployment. |
| `update/state_contract.py` | Compares the candidate to component formats previously written under `/var`, including SSH identity generations. Compare image pairs on the builder. Retain the device comparison for state surviving skipped releases or disabled components. |
| `update/slot_state.py` | Locks state directories and publishes private promotion records and public boot receipts with the required permissions. Interrupted writes leave a complete previous or replacement file. |
| `host_access/ensure_ssh_host_key.py` | Completes pending identity transactions and supports signed pin/rotation policies. Select the private per-device key option where appropriate. The measured saving is 16,415 bytes. |
| `network/wan_runtime.py` | Verifies networkd leases against kernel links, addresses and routes. Refreshes timed firewall entries, the boot-clock policy snapshot and LAN RA fragments on configured WANs. |
| `network/service_runtime.py` | Owns the private namespace, veth pair, firewall ordering and interrupted teardown. The compiler already writes two iproute2 files. A networkd trial must leave both links down until the namespace firewall is active and must leave a same-name foreign interface alone. networkd can adopt existing interfaces by name and kind. Keep the lifecycle helper until the trial passes. [systemd 257 netdev behavior](https://www.freedesktop.org/software/systemd/man/257/systemd.netdev.html) |
| `records.py` | Bounded reads of mutable receipts and observations with ownership, size and duplicate-key checks. Keep for the updater and selected readers. Moving this code into each reader would increase the deployed size. |

### Other installed-router profiles · 29

| Files | Responsibility and decision |
| --- | --- |
| `update/steady_recovery.py` | Checks the accepted slot's signed evidence, operation receipt and surviving state on a failed candidate. |
| `hardware/hardware.py`, `hardware/hardware_diagnostics.py` | The compiler supplies the verified ownership manifest. Keep binding against the actual device. Diagnostics also enumerate live holders and IOMMU peers. Offer those through a diagnostic profile if the operator command may be withdrawn from standard VPP images. The diagnostics module accounts for 10,501 bytes in that profile. |
| `network/service_namespace.py` | The explicit acceleration topology configures a second veth pair for VPP. Retire its 20,118-byte controller once that topology is represented by the current namespace implementation and both VPP attachments, discovery and teardown pass. The measured VPP **ownership** fixture already omits this file. |
| `translation/translation_runtime.py` | Image finalization checks the selected files. Trial a networkd TUN with the declared user and generated addresses/routes. Keep the selective connection cleanup until native teardown demonstrates the same behavior on restart and rollback. |
| `dhcp/kea_observer.py` | Serves restricted lease lookup and capacity requests. Let Kea statistics replace pool recounts only if subnet/pool scope, lease expiry and unavailable-backend results match. Keep the restricted identity lookup for admission. |
| `dns/dns_migration.py` | Uses DNS update prerequisites to reconcile image-owned records with writable BIND zones. Put the explicit transition tool on signed maintenance media when that medium can access the correct retained journal and finish or retry a partial transition. A build cannot know the later journal contents. Static zones already omit it. |
| `policy/policy_runtime.py` | Enrolls retained policy state and continuously collects live bindings. Seed the initial ownership epoch on the new external provisioner using the packaged helper’s initialization interface. Recover existing state using the native recovery command. Test the first addition of policy to an existing v3 device with empty state before dropping enrollment from the router. Keep source failure distinct from a complete empty binding set. |
| `policy/status.py` | Wraps the packaged status client with a specific operator UID, timeout, readiness predicate and exit status. Add those to the packaged client, run existing wait/timeout tests and point the public entry at it. Removes a 2,302-byte module on policy images. |
| `directory/directory_runtime.py`, `observations/directory_health.py` | Producer establishes LDAP TLS/StartTLS and records verification and expiry. The compiler checks the fixed endpoint manifest. The reader checks freshness and the endpoint counts in each live sample. Compare a packaged TLS client on IPv4/IPv6, hostname mismatch, StartTLS refusal and total deadline before replacing the producer. |
| `fancontrol/fancontrol_runtime.py` | The compiler checks the fan curves. Keep live control and full-speed fallback on software-managed boards. Move the read-only hardware survey to qualification or a diagnostic image if operators no longer need it in production. Firmware-managed boards already omit the worker. |
| `host_access/verify_serial_passphrase.py`, `host_access/serial_idle_watchdog.py` | The first authenticates a real terminal and maintains a cooldown. The second tracks getty invocation, login child and UART input. Evaluate PAM per-terminal rate limiting separately from idle expiry. Compare two consoles, concurrent attempts and an active command that produces no terminal input. Plain shell idle timeout does not cover that contract. |
| `logs/logs_runtime.py`, `observations/log_health.py` | The supervisor starts Alloy, samples component health and prepares local observation files. Generate directory ownership with tmpfiles and run Alloy directly. Trial a separately selected observer that reads Alloy’s local metrics. Preserve readiness, restart behavior, file rotation, loss counters and reader permissions before deleting supervision. Keep the reader for metrics consumers. |
| `metrics/router_metrics_runtime.py`, `metrics/query.py`, `metrics/readers.py` | Move equivalent host series to node_exporter and same-name recording rules where dashboards allow it. Compare unit, interface and storage labels and missing-sample semantics. Retain router-specific policy, client and DHCP measurements. Keep bounded subprocess reads and the tiny generated reader list for the remaining collectors. |
| `metrics/metrics_runtime.py` | Enforces scrape concurrency, aggregate buffering, total deadline and HTTP response framing. Keep it for the existing interface. The earlier packaged-proxy trial failed the deadline and HTTP/1.0 cases. |
| `ntp/ntp_health_runtime.py`, `observations/ntp_health.py` | The producer queries chronyd with its own identity and writes a sample bound to boot and namespace. The reader verifies freshness. Remove the pair only if a packaged collector matches clock-error and reference-time series without exposing the chrony control socket to the general collector. |
| `observations/dns_metadata.py`, `observations/dns_observations_runtime.py` | Parse dnstap and DNS wire data, attribute the live producer and emit bounded metadata. Keep on observed resolvers. Replace both when a packaged consumer can emit the same fields without persisting packet contents. |
| `observations/firewall_metadata.py`, `observations/firewall_observations_runtime.py` | Subscribe to NFLOG and extract the selected fields and gaps from authenticated kernel messages. Keep on observed firewalls. Trial a packaged NFLOG consumer against sender attribution, field suppression and loss reporting. |
| `observations/ids_observer.py`, `observations/ids_health.py` | The producer filters live Suricata events and the reader validates the published health counters. Keep them with their consumers until native output matches the allowed fields, sender identity and freshness. |
| `observations/observation_spool.py` | Maintains bounded event files, epochs and loss counts shared by DNS and firewall observers. Remove it with the last producer requiring those semantics. |

### Provisioning, recovery and optional initrd · 25 additional files

These files contribute zero bytes to the minimal installed root. Review them as a separate change so a smaller recovery image cannot be mistaken for a smaller production router.

| Files | Responsibility and decision |
| --- | --- |
| `factory/installer.py`, `factory/factory_console.py`, `factory/deadline.py` | Keep on external media. Repart definitions, seed files and expected target policy belong in the image. The selected physical disk, private confirmation, timeouts and recovery-copy check belong to the installer. |
| `boot/device.py`, `boot/measured_boot.py`, `recovery/recovery_key.py` | Identify the running verified disk, inspect signed UKI measurements, and test a supplied recovery key on the bound slot. Keep device and key checks external. Compare packaged UKI inspection output with the exact evidence required by assembly and repair before retiring the measurement parser. |
| `recovery/console_auth.py`, `recovery/recovery_failure_console.py` | The optional serial failure console authenticates the physical operator and exposes a fixed menu. Move the build-terminal grammar into build admission. Keep physical TTY binding and authentication on the selected image. The normal installed initrd already omits both. |
| `recovery/recovery_console.py`, `recovery/recovery_authority.py` | Compile the immutable menu policy once. Both the builder and the console currently run its schema validation. Keep authentication of the current session and operation authorization at the point of use. Assemble handlers for the selected capabilities. |
| `recovery/recovery_inputs.py`, `recovery/recovery_state.py` | The first locates and mounts separately bound source media. The second opens the encrypted state read-only. The builder selects these readers from the signed inputs, state UUID and transitive requirements of repair, backup, restore and firmware commands. Basic inspection already has a direct path to the slot inspector. |
| `update/repair.py`, `recovery/recovery_slot.py` | The first inspects a slot against an independent signed release. The second can write a bound repair target. Preserve read-only inspection on the basic console and select the writer only where the operation requires it. |
| `recovery/firmware_recovery.py`, `recovery/token_inspection.py` | The firmware tool delegates enrollment actions to packaged programs. Its token reader checks the actual header and the eligibility of the operation. Move fixed policy-shape checks to media generation. Keep device-bound observations on the external medium. |
| `recovery/recovery_backup_preflight.py`, `recovery/recovery_backup_device.py` | Bind distinct live source and destination devices and create an authorized backup. Keep the creation command on backup media and share preflight only with operations that need the same device checks. |
| `recovery/recovery_backup_auth.py`, `recovery/recovery_backup_files.py`, `recovery/recovery_backup_verity.py` | Authenticate the backup stream, publish and reopen the selected files safely, and measure immutable contents. Keep with readers/writers of this backup format. Replacing the format needs a proven importer for existing offline copies. |
| `recovery/recovery_restore_layout.py`, `recovery/recovery_restore_target.py`, `recovery/recovery_restore_transaction.py`, `recovery/recovery_restore.py` | Inspect supported layout, claim the target, order and verify writes, and coordinate operator confirmation. Keep the existing restore qualification gate. Ordinary media should carry none of these four. |

## Remaining qualification

The image inventory lists the assembled profiles and their measured source bytes. The signed VM exercised interrupted updates and fallback. PCI handoff and fan fail-safe behavior still require trials on the corresponding hardware. Regenerate qualification evidence for the exact image before publication. [Image inventory](runtime-python.md) · [Qualification](qualification.md)
