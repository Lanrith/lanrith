# Reduce the Python deployed on Lanrith routers

The runtime tree contains **59 implementations and 15 package initializers** in 14 service directories plus the package root. The installed-router builder can select 33 implementations. External media and the optional console account for the other 26. The minimal first-install router uses nine. [File-by-file review](runtime-file-review.md) · [Replacement trials](runtime-trial-results.md) · [Image selection](../lanrith/build/runtime_files.py)

## What ships

Changing a configured service credential now means deploying a new private image. Its slot contains the final FRR, FreeRADIUS, BIND, directory reader, Alloy and SNMP inputs. The daemons can restart with the signed filesystem mounted read-only. User-supplied SSH host keys follow the same rule. Leases, dynamic DNS updates, generated device identities, SNMP engine history and update transactions have their own persistence rules.

On a production router with Secure Boot enforced, the firmware authenticates the signed boot image and the installed system mounts its EROFS root through dm-verity. A write to a regular file on that root fails, including a write by root. Changing the file for a deployment requires building and signing a new image.

If the underlying storage changes, dm-verity checks each affected block when the kernel reads it. Damage to a block needed for boot can stop that slot from starting. Damage confined to an optional service file can first appear when the service starts later. Persistent service data under `/var` and transient data under `/run` are outside the signed root. A privileged process can also change live kernel or service state. [Image assembly](../lanrith/build/assembly.py) · [Security model](security-model.md#guarantees-after-root-compromise) · [Kernel dm-verity documentation](https://docs.kernel.org/admin-guide/device-mapper/verity.html#theory-of-operation)

| Assembled environment | Runtime modules | Source bytes | Python entry points |
| --- | ---: | ---: | ---: |
| Minimal first installation | 9 | 133,643 | 4 |
| Metrics fixture with NTP disabled | 14 | 186,943 | 7 |
| Same metrics fixture with NTP enabled | 14 | 186,943 | 7 |
| Credentialed routing, DNS, directory, RADIUS, logging and SNMP fixture | 12 | 164,555 | 7 |
| Minimal router with a VPP-owned PCI port | 10 | 153,801 | 4 |
| Same hardware with diagnostics enabled | 11 | 164,302 | 5 |
| Default installed initrd | 0 | 0 | 0 |
| Default external USB provisioner | 7 | 74,785 | 1 |

These counts come from freshly generated overlays. The minimal router still has nine implementations. Sharing the namespace controller across the two network topologies increased its total by 3,351 bytes. The VPP fixture drops one implementation and 7,150 bytes against the reviewed overlay. Selecting a per-device image-supplied SSH host key removes the retained-key helper. Selecting directory policy adds the offline policy-store writer to the USB provisioner.

The byte column counts uncompressed implementation source in the assembled overlay. The minimal overlay also contains four shared release contracts, seven package initializers and four Python launchers, bringing its total to **24 authored Python files**. Entry points include shebang-based Python commands under `/usr/bin`, `/usr/lib/lanrith` and its package root. Package-provided Python and shell launchers are outside the table.

The updater reduction removed 4,514 bytes from the preceding minimal image, which had 10 implementations and 134,806 bytes. The review before that measured 11 and 138,590 bytes. The earlier baseline, before service configuration moved into the image, was 27 implementations and 400,924 bytes on the router and 14 implementations in its initrd.

On the minimal router, the service namespace uses `service_runtime.py start` and
the SSH identity service runs OpenSSH’s `ssh-keygen` on first use. For the default
retain policy, `ensure-ssh-host-key` runs only when a pending rotation needs recovery.
The seed service runs packaged `bootctl` in a private mount namespace. Counted boot blessing and the acceptance receipt use `lanrith-runtime`.
The image completion service uses `lanrith-image`. A required watchdog profile
adds a PID 1 ownership check. Credentialed policy adds retained-state enrollment
and live binding collection. The DNS observation decoder starts on socket activity.
The VPP handoff runs for declared hardware. The installed initrd invokes packaged
systemd programs for normal boot. Provisioning calls `lanrith-factory provision`
on USB, and independent recovery starts `lanrith-recovery`. [Image selection](../lanrith/build/runtime_files.py)

## Where the 59 source files go

The columns give each implementation one primary home. Code shared by the router and a recovery medium appears in the router column. The final column includes the optional initrd console, external provisioning and independent recovery. [Router and provisioner](../lanrith/build/runtime_files.py) · [Recovery media](../lanrith/build/recovery/recovery_build.py)

| Directory | Source files | Minimal first installation | Other installed profiles | Boot or external media only |
| --- | ---: | ---: | ---: | ---: |
| `runtime/ itself` | 1 | 1 | 0 | 0 |
| `boot/` | 2 | 0 | 0 | 2 |
| `dhcp/` | 1 | 0 | 1 | 0 |
| `directory/` | 1 | 0 | 1 | 0 |
| `factory/` | 4 | 0 | 0 | 4 |
| `hardware/` | 2 | 0 | 2 | 0 |
| `host_access/` | 3 | 1 | 2 | 0 |
| `logs/` | 1 | 0 | 1 | 0 |
| `metrics/` | 4 | 0 | 4 | 0 |
| `network/` | 1 | 1 | 0 | 0 |
| `observations/` | 9 | 0 | 9 | 0 |
| `policy/` | 2 | 0 | 2 | 0 |
| `recovery/` | 19 | 0 | 0 | 19 |
| `translation/` | 1 | 0 | 1 | 0 |
| `update/` | 8 | 6 | 1 | 1 |
| **Total** | **59** | **9** | **24** | **26** |

The source tree also has 15 package initializers. The retired boot and enrollment implementations that historical tests still exercise are under `tests/support/legacy`.

### The 9 files in the minimal first installation

| Location under `lanrith/runtime` | Implementation files in the assembled overlay |
| --- | --- |
| Package root | `records.py` |
| `host_access/` | `ensure_ssh_host_key.py` |
| `network/` | `service_runtime.py` |
| `update/` | `image_operation.py`, `operations.py`, `slot_state.py`, `staging.py`, `state_contract.py`, `update.py` |

From the checkout, these commands enumerate the two sets using the same rule.
Set `overlay` to the generated assembly's `mkosi.extra` directory.

```sh
rg --files lanrith/runtime -g '*.py' -g '!__init__.py' | sort
rg --files --no-ignore "$overlay/usr/lib/lanrith/lanrith/runtime" -g '*.py' -g '!__init__.py' | sort
```

## Service configuration removed from routers

| Former runtime files | What the device used to do | What the built image provides |
| --- | --- | --- |
| `routing/routing_runtime.py`, `routing/headscale_frr.py` | Substituted peer passwords into a staging file. Headscale read a password from retained device state. | Private assembly writes `/etc/frr/frr.conf`. Built-in markers must occur exactly once. An admitted Headscale integration identifies its 64-hex-digit build credential. Assembly rejects unresolved markers and the build checks the finished file with `vtysh -C`. |
| `radius/radius_runtime.py` | Rendered NAS clients, shared secrets and upstream proxy configuration on startup. | The compiler renders the native client and proxy stanzas into `/etc/freeradius/3.0/proxy.conf`. FreeRADIUS loads the slot’s signed file. Assembly runs its configuration checker. |
| `credentials/credential_operation.py`, `credential_store.py`, `activation.py`, `systemd_credential.py` | Served operator provisioning requests, staged generations under `/var`, gated startup and rolled consumers back on failure. | The private builder checks the full active reference set and each input’s contents and permissions. Consumers use a private native file or a required systemd credential. The previous image supplies the fallback credential. |
| `extensions/extension_credential_operation.py`, `network/systemd_service.py` | Maintained extension stores and checked stopped service control groups during credential replacement. | Each extension unit receives only its declared credentials. Optional credential consumers check accepted-boot state on direct activation too. |
| `snmp/command.py`, `snmp/service.py` | Applied an SNMPv3 user in place and prepared a daemon config from retained credentials. | The unit starts `snmpd -c` with its slot’s credential. Net-SNMP retains engine state in `/var/lib/snmp`. A slot change selects the user configuration while engine boots continue to increase. |
| `dhcp/kea_listeners.py`, `dhcp/kea_runtime.py` | Walked interfaces, packet-socket inodes and daemon descriptors, then inspected and changed control-socket permissions. | Kea receives its interface list, subnets, retry policy and network ordering. A private `_kea` runtime directory and umask protect the control socket on profiles that use it. Address and packet checks live in qualification. |
| `firewall/firewall_activation.py` | Inspected the running rules and wrote a stamp to avoid flushing live rules on restart. | A boot-lifetime oneshot loads the signed host tables. The operational unit applies sysctl settings and releases the early recovery table. Stopping it reinstates the recovery table. There is no global ruleset flush. |
| `host_access/verify_ssh_listeners.py`, `journal/verify_flush.py` | Checked or repaired SSH listeners and verified a journal marker during boot. | PID 1 binds exact management addresses using `lanrith-ssh.socket` and `FreeBind=yes`. Native journal flushing is ordered after the state mount. Boot acceptance consumes native unit results. |

### Authoritative DNS

**Static zones.** The compiler emits the zone, including YAML records, references and delegations, under `/usr/share/lanrith/zones`. A zone without an authorized update grant reads that file directly, including when the declaration specifies persistence. Transfer credentials can still authenticate a secondary. BIND validates the configuration and zone contents at build time. No seed or record migration service runs for a static-only image.

**Zones with update grants.** External provisioning installs the signed seed in
the new writable volume. Named owns later journals. For records on a retained volume, run the external DNS maintenance command before the cutover. [Offline zone transitions](configuration.md#offline-zone-transitions)

**Why the PowerDNS cutover is on hold.** I tested PowerDNS Authoritative 5.1.7 and its generic SQLite backend in an isolated network namespace. One test zone allowed two source addresses in `ALLOW-DNSUPDATE-FROM` and two keys in `TSIG-ALLOW-DNSUPDATE`. Each intended pair published a record. The first key also published from the second source, while a third source was refused. These built-in lists cannot express Lanrith’s per-writer source/key pairing. A future backend or update policy must preserve that pairing before it can take over a writer-enabled zone. [PowerDNS update authorization](https://doc.powerdns.com/authoritative/dnsupdate.html)

**Cutover criterion.** Qualify a replacement authority using a retained dynamic database and two signed images. Publish a previously undeclared name, claim it in the second image, then query the primary and secondary and perform an authorized transfer before and after rollback. Exercise conflicting CNAMEs, DNAMEs, delegations, independent RR types, explicit withdrawals, source/key pairing, subtree grants and transfer-only clients. Preserve a rollback copy during migration. Until those answers and grants agree, existing writer-enabled installations retain BIND’s current behavior. [DNS compiler](../lanrith/compiler/dns/authoritative.py)

## Remaining service code

The file-by-file review describes every runtime implementation, its image selection and the recommended change. Its default-router and optional-profile sections cover networkd, translation, DHCP, policy, directory observations, logging, metrics, hardware and serial access. The trial record gives the measured behavior of the replacement binaries. [Default router](runtime-file-review.md#default-router) · [Other installed profiles](runtime-file-review.md#other-installed-profiles) · [Trial results](runtime-trial-results.md)

## Boot, update and recovery

| Files | Retained responsibility and packaging |
| --- | --- |
| `records.py` | Bounds reads from mutable state, including the current boot receipt. |
| Installed initrd | Uses native verity, crypttab, mount, PCR extension and EFI predecessor checks. Optional authenticated serial failure access adds only its console and authentication modules. |
| `factory/installer.py`, `factory_console.py`, `deadline.py` | Only the external provisioner selects, confirms, copies and partitions a physical target. The console owns private input. The deadline helper bounds operator input and communicates with PID 1. |
| `boot/device.py`, `boot/measured_boot.py`, `recovery/recovery_key.py` | External environments identify the verified boot disk and validate the release and selected recovery keyslot before an authorized operation. |
| `update/image_operation.py`, `operations.py`, `slot_state.py` | Authenticate selection, serialize changes, bless counted boots and reconcile interrupted promotion. The same atomic writer publishes private promotion records with mode 0600 and public boot receipts with mode 0644. Status reads PID 1’s latest readiness result. |
| `update/update.py`, `staging.py` | Verify incoming bytes, select the actual inactive partitions and apply the signed sysupdate definitions on the installed router. |
| `update/repair.py` | External recovery media use this module to inspect the selected disk and slot. The builder derives the signed predecessor identity in `build/release/fallback.py`. |
| `update/state_contract.py`, `steady_recovery.py` | Check retained formats against a candidate and its signed predecessor before writes or rollback. |
| `recovery/console_auth.py`, `token_inspection.py` | Authenticate physical recovery sessions. TPM token inspection is selected only on media authorized for repair or firmware re-enrollment. |
| `recovery/recovery_authority.py`, `firmware_recovery.py`, `recovery_console.py`, `recovery_failure_console.py` | Recovery media bind operations to an authenticated session and a signed purpose. Firmware-transition and failure-console media select their own capabilities. |
| `recovery/recovery_inputs.py`, `recovery_state.py`, `recovery_slot.py` | Recovery media recheck removable-media identity, inspect encrypted state read-only and, on repair-enabled media, repair a bound slot. |
| `recovery/recovery_backup_preflight.py`, `recovery_backup_device.py`, `recovery_backup_auth.py`, `recovery_backup_files.py`, `recovery_backup_verity.py` | Keep source and destination distinct and bind authenticated backup data to the actual device. Regular-file backup creation moved to a test fixture. |
| `recovery/recovery_restore_layout.py`, `recovery_restore_target.py`, `recovery_restore_transaction.py`, `recovery_restore.py` | Validate the backup and the exclusive target before writing. Publish headers in recovery order and verify the restored body. Preserve the existing restore qualification gate. |

## Evidence and release work

- Reopening the signed minimal EROFS filesystem confirmed byte-for-byte matches for all 21 package files, the boot-seed service drop-in and all four compiled update definitions. The retired boot-observation package directory was absent. The three retired NAT setup scripts, the unused network check and the VPP verifier were absent.
- Debian's native update suite passed 76 tests. On a disposable GPT disk, packaged systemd-sysupdate wrote all three successor payloads and the counted boot entry. The previous partition UUIDs, labels, data and boot entry survived. [Native update test](../tests/unit/runtime/update/test_update.py)
- The signed VM refreshed the real boot seed, held an interrupted writer inside the private mount namespace, and verified that a write through the host mount failed. Substituting another block device in the service’s discovery result left the seed unchanged. [Boot-seed qualification](../tests/vm/platform/vm.py)
- A software-TPM VM installed and read back the signed factory image, accepted sequence 9 and staged sequence 10 with the image-owned transfer files. The successor booted with its populated state and SSH identity intact. It refused a further upload while awaiting explicit acceptance. The VM then recovered from a power cut during an inactive-slot write, resumed staging and returned to the accepted slot after a successor failed its required service. All three VM profiles passed, covering TPM-backed A/B updates, manual unlock across reboot and rootless administration. [VM qualification](../tests/vm/platform/vm.py)
- The native directory fixture passed 13 checks, including LDAP StartTLS over IPv4 and IPv6, certificate expiry and hostname verification, and withdrawal of observer access. [Directory qualification](../tests/native/directory/directory_native.py)

- The cached Debian tools parsed generated FRR, RADIUS, Kea, BIND, Unbound and chrony configuration. In an isolated network namespace, replaying the operational firewall sequence preserved a live set element and a chain in the host table.
- A disposable Debian container with no external network applied the two compiled service-network files. IPv4 and IPv6 default-route lookups and the logging destination route selected the declared sources. A second start reused the namespace inode and stop removed the namespace handle.
- A disposable systemd VM started OpenSSH before its configured management addresses existed. IPv4 and IPv6 each returned an OpenSSH banner after the address appeared, with the original daemon PID and exactly the declared listening sockets.
- A separate systemd guest received three named policy socket descriptors with the observer available. With the observation socket deliberately blocked, the fixture process still started with its request and status descriptors.
- FreeRADIUS used read-only native configurations across A → B → A. Both NAS identities received authenticated replies through the upstream fixture, and inactive credentials failed.
- Packaged FRR daemons established an IPv6 BGP session with TCP MD5 authentication using each compiled configuration in an A → B → A sequence.
- Kea renewed the same retained DHCPv4 lease across three starts with read-only A → B → A configurations. The second image changed the pool boundary. Each DHCPACK supplied the original address and expected router and DNS options. The lease database retained the client hardware address and subnet ID. [DHCP qualification](../tests/native/dhcp/dhcp_native.py)
- A no-NIC QEMU guest switched Net-SNMP across read-only A → B → A credential files. The selected credential read the name of a host interface, the inactive credential failed, and the same engine ID survived with increasing boot counts. Withdrawing a poller's permission also blocked its established UDP traffic. [SNMP qualification](../tests/native/snmp/snmp_native.py)
- A scrape of the packaged node_exporter returned both the generated image identity and a sample from the live textfile directory, with zero textfile scrape errors.
- Full production acceptance still requires a signed read-only A/B boot with live routing and DHCP leases across slot changes, observation privacy and joins, and hardware trials for PCI, TPM and fans. The static-DNS change can be qualified independently of the writer-enabled cutover. [Qualification gates](qualification.md) · [Operator cutover](operations.md)
