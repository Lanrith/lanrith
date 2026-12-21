# Recovery and operations

A deployment sequence belongs to the owner and increases independently of the
platform semantic version. Never reuse a sequence, including after restoring a
repository, recreating a workflow or rebuilding with different configuration.
A rollback is a new deployment of reviewed inputs with a higher sequence; the
accepted boot entry remains a fallback until the candidate is accepted.

The installed boot menu shows the owner image ID and deployment tag first.
For example, `edge-router deployment-10 (Lanrith 0.1.0)` and
`edge-router deployment-9 (Lanrith 0.1.0)` identify two builds of the same
platform. In `os-release`, `IMAGE_VERSION` holds the deployment sequence and
`VERSION_ID` holds the platform version.

Each device also needs a permanent `hardware.machine_id`, generated once in its
private configuration. Preserve the installed ID when migrating an existing
router. The signed root and initrd use the same ID, and repartitioning uses it
as its seed. The builder derives the encrypted state partition’s GPT UUID from
this ID. The installed initrd’s udev rule matches the UUID, the provisioned
size and the configured disk by-id when present. Its crypttab entry opens the
matching partition as `var`.

The v3 layout requires a fresh installation from the owner’s signed USB medium.
Before erasing a v1 or v2 disk, export the service data you intend to keep and
verify that you can read the export. Prepare new media when changing the image.
For a router and candidate that support [local fallback](recovery.md#an-update-with-a-usable-fallback),
any higher compatible owner deployment can be staged directly. Check the
[legacy installation limits](recovery.md#existing-installations) before
trying this on an earlier updater.

The USB installer enrolls direct SHA-256 PCRs 7 and 15, plus signed PCR 11 for
the installed UKI’s `enter-initrd` phase. On installed boot, systemd-cryptsetup
opens the existing LUKS volume and systemd-pcrextend closes PCR 15 before
switch-root. The passphrase profile prompts through the native systemd password
agent. Keep the offline recovery key available before changing firmware or
Secure Boot policy.

The signed manifest declares purpose, image identity, platform version,
sequence, effective configuration/integration digest, architecture and the
exact artifact names, lengths and SHA-256 digests. Unknown fields, extra files,
linked files, wrong trust, replay and incomplete sets fail admission.

On the router, an operator uploads to the unprivileged staging area and triggers
the fixed image-operation interface. Its privileged service authenticates private
copies of the manifest and signature before opening the payloads. It checks
each copied payload against the signed size and SHA-256 digest. The operator can do this with
`administration.root_access: disabled`, without root login or sudo.
The admitted files and publication directories are flushed before staging, so
the authenticated inbox survives a power cycle after admission.
The updater identifies the actual mounted dm-verity dependency graph and both
slots; it does not guess a disk from device naming. Undersized, mounted,
ambiguous or foreign targets fail. The inactive signature/hash/root are written
before the boot-counted UKI. The accepted default is retained and only a
one-shot boot is selected. Staging does not itself reboot.
The admitted pending UKI and its directory are flushed before the boot choice
is published. One-shot selection resolves the bootloader's reported entry ID
for that exact pending file and checks the resulting firmware choice. The
pending file keeps its boot counter until a successful boot is blessed.

The EFI partition is discovered from the running boot, verified as a FAT
partition on the verified-root disk, and accessed through its mounted filesystem.
Either `/boot` or `/efi` is supported, including systemd automounts. Distribution
automatic update and reboot timers are masked; the approved staging and
deployment workflow owns those actions.

The ESP is mounted `ro,nodev,nosuid,noexec` during ordinary operation. The
authenticated staging helper opens a writable mount while
`systemd-sysupdate` copies the admitted boot entry and the helper stores the
inactive slot's signed manifest and signature. Boot blessing opens its own
window when committing a successful counted boot. Each helper flushes the ESP
and restores the read-only mount before reporting success. Update verification
and EFI one-shot/default selection occur with the ESP read-only. A failure to
restore it is a failed operation and a health fault. This protects against
ordinary services and accidental writes; unrestricted root can remount it and
remains inside the trusted boundary described in `security-model.md`.

If the operator worker stops during a transfer, its stop hook verifies the ESP,
restores its mount flags and reads back the accepted one-shot entry. A new
trigger can proceed once `lanrith-image status` reports the interrupted
operation as `failed`. An unresolved selection keeps the operation pending.

The signed file patterns, partition roles and UKI attempt limits live in
`/usr/share/lanrith/sysupdate/`. After verifying the release and identifying
the inactive slot, the staging worker adds the source directory, target device,
ESP path and protected version. It passes those definitions privately to
`systemd-sysupdate`.

Staging also requires the running slot to be the explicitly accepted persistent
default. Accept a healthy candidate before staging another update, so its
previously accepted fallback cannot be overwritten prematurely.

The operator upgrade command requests a reboot and automatic health-based
acceptance. For manual staging, reboot separately and verify the boot observation,
Secure Boot, dm-verity, encrypted state, selected interfaces, required services
and recovery enrollment before accepting the deployment as default. A failed
candidate must return automatically to the previously accepted entry. Keep the
matching factory image, public trust, recovery key and previous configuration
offline. Exercise recovery with populated state before a production cutover.

Boot promotion reads the native status of every required unit in the signed
health plan and verifies the current boot, slot and storage evidence. Use
`systemctl --failed` and `journalctl -u lanrith-health.service -b` to diagnose
a failed attempt. Interface, listener, DNS answer and lease checks run during
image qualification.

Run `lanrith-status` to read the latest whole-boot health check. Its `health`
object reports `passed` or `failed` for a completed check within 60 seconds
of its start. `age_seconds` measures time since that start. A missing, stale,
interrupted or still-running check has an unavailable result. To refresh it,
run `systemctl start lanrith-health.service` as root. The separate `boot`
object records the historical boot event. Its `accepted` field stays true
after a failed refresh if promotion committed the running image.

Advisory observation timers continue to run independently. Check the monitoring
results and `systemctl --failed` to inspect failures on an accepted boot.
Staging starts a fresh health check before writing the new slot.

## Qualifying network recovery

Check policy separately from core health. The router monitors policy units
when metrics are enabled. Use `systemctl show lanrith-policy-helper -p StatusText`
to distinguish an unsynchronized clock from a ready helper. A running Chrony
service can serve local clients while it is still acquiring time. An accepted
boot alone says nothing about directory grants or upstream reachability.

Exercise these failures in an isolated candidate VM with a client on each
network class and a controllable WAN. Use a fresh query name for each
forwarding test so a cached answer cannot hide an outage.

1. Cold boot with the WAN disconnected, no synchronized time and no policy
   helper. Check configured DHCP, local DNS over IPv4 and IPv6, and the NTP
   listener. Check that the configured core units reach readiness.
2. Restore WAN access while keeping the clock unsynchronized and policy
   unavailable. Verify allowed internet traffic and fresh DNS answers. Check
   explicit denies, managed networks without bindings and directory-only
   rules remain blocked. Include NAT64 where configured.
3. Allow time and directory synchronization. Check fresh bindings and grants,
   then stop policy. Repeat the positive and negative client checks.
4. Disconnect all DNS forwarders until queries fail. Reconnect them and
   require a new answer within 45 seconds with the same resolver process.
   Repeat after a WAN flap and after removing the private host link-local
   address and flushing dynamic neighbours in the VM.

Keep the accepted fallback available. Investigate any failed client probe
before a hardware rollout.

## WAN checks and recovery

Start with the [WAN configuration](wan.md). Check the hardware port, then
the optional `wan-vlan<ID>`, then the IP interface. A PPPoE connection puts
addresses, routes and CAKE on `ppp-wan`. An Ethernet connection uses the
VLAN device when tagged and otherwise the port itself. For PPPoE run

```sh
networkctl list
networkctl status ppp-wan
ip -details link show ppp-wan
ip -4 route show default
ip -6 route show default
tc qdisc show dev ppp-wan
systemctl status lanrith-pppoe.service
```

If PPP cannot connect, check the original hardware selector, ISP VLAN,
registered MAC and at least eight bytes of MTU headroom on the port. The
service retries after disconnect. The daemon's streams are suppressed to
avoid logging authentication data. Check service restart counts and peer
status without enabling PPP debug logs or printing the credential file.
A changed login requires a new image. Keep the old account usable until
the rollback window closes where the ISP permits it.

For prefix delegation and directory profiles using live WAN state, check
the monitor, selected provider lease and firewall together.

```sh
systemctl status lanrith-wan.service
journalctl -b -u lanrith-wan.service -u systemd-networkd.service
cat /run/lanrith-wan/state.json
nft list set inet lanrith wan_pd_owned
nft list set inet lanrith wan_pd_1022
nft list map inet lanrith wan_pd_out
```

The last three objects require delegation. `wan_pd_1022` is the example
Untrusted LAN's provider ID in hex. The outbound map is present when
managed services use IPv6. Treat the status file as private network
information. Its deadline uses microseconds since boot. The monitor
normally refreshes every three seconds. Timed firewall entries expire
after ten seconds without refresh.

Compare `ipv6` with the ISP WAN address and `pools` with its separately
routed prefixes. For a prefix-only uplink, `ipv6` may be empty. Check that
`delegated` lists the expected /64 for each enabled LAN. A missing entry can
mean an undersized or overlapping allocation, an expired lease, missing
carrier or a gateway still undergoing duplicate-address detection. Check
the LAN with `networkctl status`. Keep the service subnet ID reserved.
Changing `gua_subnet_id` preserves the LAN's ULA when moving to a smaller
allocation.

On upstream loss, check that LAN ULAs remain reachable and the default
router lifetime returns to zero. On recovery, solicit a fresh RA and test
a new connection from an allowed client. Verify managed IPv6 clients
against their current RADIUS session, exact reported address and reachable
neighbour on the correct VLAN. Avoid manually adding live set entries or
clearing unrelated connections.

## Service credential provisioning

A basic Lanrith installation needs no service credentials. Supply a credential
only when an enabled integration uses it; disabled integrations and unused
directory declarations need no values. Static DNS zones also need no TSIG keys.
The optional `credentials` map connects each active service's reference to an
environment variable or a private file on the build controller.

```yaml
credentials:
  directory_bind: "${LANRITH_SERVICE_DIRECTORY_BIND}"
  vpn_bgp: {file: /run/private-build/bgp-password}
```

For an environment source, have your secret manager launch the build with that
variable set. In GitHub, rotate the same-named signing environment secret and
dispatch Build router on main. For a file source, have your secret manager materialize the files in private temporary
storage for the build. Files must be ordinary, singly linked files owned by the
build user, with mode `0400` or `0600`. For active references, symlinks, missing
files, invalid native formats and incomplete sets fail the build. Unused
references are not opened or embedded, so disabling a feature does not require
removing its file references or keeping those files available. Values do not belong
in YAML, command arguments or logs. The local builder checks the set again
against preflight and passes it to the offline container through private tmpfs.

The configured router root, private build workspace, and prepared update directory contain
the embedded credentials. Anyone with raw read access to these can recover their values.
Unprotected release downloads and copies of their installer USB also contain them.
Keep the release passphrase separately from protected media and track copies of decrypted
files, snapshots and backups.

For offline retention, encrypt the release for a separately held restore key.
For example, on a controller using Bash and GnuPG, verify the recovery
certificate fingerprint with its custodian, then write to a new file in a
private archive directory.

```bash
set -euo pipefail
umask 077
archive=$(mktemp "$archive_directory/.lanrith.XXXXXXXX.gpg")
tar -C "$private_output" -cf - . |
  gpg --no-options --batch --recipient-file "$recovery_public_certificate" --encrypt > "$archive"
```

Record the archive location only after the pipeline succeeds. An authorized
operator can restore it with `gpg --decrypt "$archive" | tar -xf - -C "$private_restore"`
in a new mode-`0700` directory, using the same pipeline failure handling.
Verify both restored release signatures and artifact hashes with the
independently trusted boot certificate before using either image. Rehearse
restore with synthetic media and check that an unrelated user cannot open a
raw copy or decrypt the archive. Retire plaintext staging copies and snapshots
under the owner's retention policy.

Private assembly writes the FRR and FreeRADIUS configurations and BIND's TSIG
include. Alloy and PPPoE receive their private inputs through systemd. The directory reader
reads its private image configuration, and SNMP opens its image credential
while retaining its engine identity and boot counter on encrypted state.
Assembly rejects a missing or malformed active input before signing.

An installed image has no credential provisioning socket or stage/commit
command. Supply each reference to the private builder. For an extension,
replace calls to the former provisioning tools with its declared
`LoadCredential=` binding. Keep the predecessor's credentials available at the
peer while that slot remains an authorized fallback.

Rotate credentials by building a new image. Each slot retains its own
credentials. Before cutover, generate a plan from the mounted, verified roots.

```bash
tool=scripts/qualify/credentials/qualify_credential_rotation.py
slots=(--candidate "$candidate_root" --fallback "$fallback_root")
python3 "$tool" "${slots[@]}" plan > rotation.json
```

For each slot and reference, fill its `peers` object with all endpoints using
that identity. For example, `{"log-a":"overlap","log-b":"reversal"}` describes
an ingest peer that accepts both accounts and a peer that must reverse its
single active credential. Use `unchanged` when the same identity remains valid
after retirement. Compare the secret manager's version identifiers and
peer inventory for both deployments. Two equal catalogs can bind different
secret values. For BGP listen ranges and RADIUS client prefixes, include
each deployed peer that uses the reference.

FRR starts with the selected image's routing configuration. Its systemd unit
disables live reload. For a BGP peer that accepts one TCP MD5 key, coordinate
the peer change at cutover and reverse it before testing the fallback slot.
On each slot, record the time to a fresh established session and check that
the expected prefix uses that peer as its next hop.

Supply an owner-controlled executable through `--probe`. It receives one JSON
request on standard input with the expected slot identity, phase, reference,
peer label and a new challenge. Obtain the observed identity from the booted
router, authenticate the peer and perform a fresh operation using that slot's
identity. Return a JSON object containing the observed `identity`, the
`challenge` from this request and an `outcome` of `authenticated` or `denied`.
Report `denied` only for explicit rejection of that credential by the
authenticated peer. For protocols that silently drop a bad credential,
correlate the attempt with peer-side authentication evidence obtained via an
independent management account. Exit nonzero on transport failure, timeout
or ambiguous protocol results. Keep values, peer transcripts and secrets out of the reply.

```bash
python3 "$tool" "${slots[@]}" check --plan rotation.json --phase candidate --probe "$peer_probe"
```

Repeat with `fallback` after booting the predecessor and `restored-candidate`
after returning to the candidate. Before each boot, coordinate single-identity
peer changes and verify the operator can reverse them during recovery. Record
any recovery constraint before cutover. While fallback remains supported,
keep overlap identities valid. Once the owner retires the predecessor, test
`retired-fallback` in an isolated rehearsal and `retired-candidate` against the
current identity. Keep the returned slot identities and per-peer outcomes.
Suspected compromise calls for immediate revocation and a recovery image with
trusted credentials.

## SNMP polling and fallback

The monitoring owner maintains the list of poller egress addresses. Record the
IPv6 source **as seen on the router attachment** during both a normal poll and
a failover poll. A pod address can differ from the address sent by its node.
For each entry record the poller or shared workload, attachment, CIDR and
reason for access. Give every temporary prefix a retirement condition, such
as successful polls from both reserved addresses after a workload migration.

Compare that list with `observability.snmp.clients` and the verified release.
The unit's `IPAddressAllow=` lines include the host listener and loopback.
The UDP/161 request and reply rules in `/etc/nftables.conf` show which remote
CIDRs may use each interface. Account for every admitted subnet, including
infrastructure and workload ranges, even when no dedicated poller address lies
in them. Remove a range from the declaration once its retirement condition is
met, and review the fallback image separately. It can still admit an older
scope.

On the poller, use its private Net-SNMP profile for the selected slot. Set
`clientaddr` in the profile when the host has multiple egress addresses. Get
the IF-MIB name and 64-bit receive counter for the same router interface.
Supply its current ifIndex in `index` and the image's IPv6 listener in `server`.

```bash
SNMPCONFPATH="$profile_dir" MIBS= snmpget -v3 -l authPriv -r0 -t2 \
  "udp6:[$server]:161" ".1.3.6.1.2.1.31.1.1.1.1.$index" \
  ".1.3.6.1.2.1.31.1.1.1.6.$index"
```

Require the expected interface name and a Counter64 value from each retained
poller. In a disposable rehearsal, check that a source inside the retired
range loses access on its existing UDP tuple while the retained pollers still
read the counter. Record the source, slot sequence, interface, value and poll
time. For LibreNMS, also confirm a fresh completed device poll updates that
port's counters through the normal and failover paths.

For an image with `credential_delivery` set to `image` in
`/etc/lanrith/integrations/snmp-runtime-policy.json`, build the candidate
with the new protected `credentials` input. The agent reads the image file
named by its unit's `-c` argument. Editing a retained Ansible credential cannot
rotate this image. Keep the old and new poller profiles in the monitoring
owner's secret store and list both pollers as peers with the `reversal` policy
in the [rotation plan](#service-credential-provisioning).

| Rehearsal boot | Poller action |
| --- | --- |
| Accepted predecessor | Read the interface with its profile. Record the engine ID and boot count. |
| Candidate | Select the new profile, poll from both paths and confirm the old profile receives an authentication rejection. |
| Fallback | Restore the predecessor profile, repeat the reads and confirm rejection of the candidate profile. |
| Restored candidate | Switch the pollers back, repeat the checks and record the completed poll before retiring fallback. |

Keep the same encrypted `/var/lib/snmp` throughout. Restoring an old copy can
rewind the SNMPv3 replay counter. After each agent start, read only the two
engine fields through an authorized local console or management session.
Net-SNMP's persistent file also contains localized authentication material.

```sh
sudo awk '$1 == "oldEngineID" || $1 == "engineBoots" {print $1, $2}' /var/lib/snmp/snmpd.conf
```

Require the same engine ID and a strictly increasing count. Count a wrong
profile as rejected only after an explicit USM authentication failure or
independent agent-side authentication evidence. A UDP timeout alone could
indicate a route, filter or listener failure. Keep profiles and full daemon
state out of the qualification record.

## Extension credential provisioning

An admitted extension declares its JSON credential slots and service readers in
its manifest. Supply each active slot under `EXTENSION/NAME` in the same build
configuration:

```yaml
credentials:
  example-addon/bootstrap: {file: /run/private-build/addon-bootstrap.json}
```

Lanrith validates the bounded JSON object at build time and installs it under
`/usr/lib/lanrith/credentials/extensions/EXTENSION/NAME`. The declared consumers
receive it through `$CREDENTIALS_DIRECTORY/NAME`; an unrelated service receives
no read grant. Extension credentials follow the same image rotation and fallback
rules as core credentials. Optional extension startup remains subject to normal
core boot acceptance. A required extension must pass its configured health
checks before the image is accepted.

## Credential recovery after compromise

After any suspected root compromise, do not treat a successful reboot as
credential recovery. Isolate the router, preserve external evidence, build from
independently verified inputs, set a fresh `administration.host_key_rotation`,
and rotate every reusable authority that was readable on the device: directory
bind, BGP authentication, DNS update/transfer, RADIUS client/proxy, log ingest,
SNMPv3 and private extension/console credentials. Revoke old values at their
remote systems before reconnecting the router, distribute the new SSH host
fingerprint independently, invalidate directory grants/enrollment and RADIUS
fallback data, and reauthorize devices. Treat forwarded SSH-agent use during
the compromise window as exposed session authority; remove affected keys from
the administrator allowlist if its security-key confirmation history is not
conclusive. Encryption at rest does not undo disclosure after `/var` was
unlocked.

Restore only explicitly inventoried data. Leases and DNS journals need native
parser validation; policy history and grants must retain freshness/epoch checks;
translation allocations must retain unique source mappings; credentials and
SSH identity must come from the new recovery generation. Never restore update
inboxes, executable content, service-manager overrides, old enrollment markers
or a complete `/var` snapshot from the compromised system. Private extension
state needs an owner-specific migration and withdrawal test.

The signed image places hard memory, process and descriptor ceilings on its
DNS, DHCP, NTP, directory-policy and translation services. Exhausting a ceiling
is an availability event, never an authorization fallback: firewall defaults
and directory terminal-deny behavior remain installed while the affected
service restarts or stays failed. Update subprocesses also have bounded
deadlines and report only the public tool name. Durable policy and translation
writers flush a complete temporary file before replacement, so an exhausted
filesystem retains the last complete record or no new record. These controls
do not qualify storage exhaustion by themselves. Before production, run the
candidate-specific resource, malformed-state and clock campaign in
`qualification.md` and retain its external alarms in the signed evidence
bundle.

## Prepare an installer or update

### Upgrade from one file

Download `update.tar.gz.age` from the owner's release. For an unprotected
release use `update.tar.gz`. Each contains a full system, its signed manifest
and signature. You can jump directly to a higher compatible deployment, even
when both use the same platform version. A jump from 4 to 12 keeps 4 as the
fallback until 12 passes its boot checks. Machine identity, signing trust,
partition capacity and state compatibility in both directions still apply.

Copy the file as the configured operator, replacing `admin@router` with your
SSH destination. Keep only one update in the upload directory.

```sh
scp update.tar.gz.age admin@router:/var/tmp/lanrith-update/
ssh -t admin@router lanrith-image upgrade
```

Enter the release passphrase at the hidden prompt, check the displayed image
and deployment numbers, then confirm the reboot. The router uses its installed
owner certificate. The operator streams decryption into a private directory,
authenticates the manifest before unpacking system files and verifies their
hashes. The privileged service independently verifies its own copy, checks
the accepted boot and retained state, and stages the inactive slot. The
operator removes the uploaded file on receipt of a successful reboot request.
An SSH disconnect can interrupt cleanup. Check the result before retrying.

After reconnecting, run `lanrith-image status`. Check that
`accepted.deployment_sequence` is the intended deployment and
`operation.phase` is `accepted`. A `fallback` result means the previous
deployment is running. Investigate a failed or pending operation before
starting another one.

- Run `lanrith-image inspect` for verification without staging or reboot.
  Inspection leaves the original upload in place. The final disk, health
  and retained-state checks run only during the upgrade.
- For automation, `--yes` approves the reboot. Use `--passphrase-stdin`
  with a private pipe for a protected update. Keep the passphrase out of
  shell arguments, logs and the upload directory.
- For split assets, concatenate all parts of the **update** in numeric order
  into one `update.lanrith` file before copying it. This name also works
  for a complete update. The installer image is for USB provisioning.
- If the installed `lanrith-image --help` lacks `upgrade`, use the
  workstation process below once to install a compatible release containing
  the new command.

### Prepare USB media or update an older router

Download the release assets to one directory. Obtain the owner's boot certificate from your
existing trust store. The Python helper ships in the platform's verified `tools.tar.gz`
and runs directly from a matching Lanrith checkout. On Linux, macOS or Windows,
use Python 3.11 or later with OpenSSL on your path. A protected update also
needs the upstream `age` command on your path. On Windows you can substitute `py -3` for
`python3` in these commands.

```sh
python3 scripts/release/lanrith_release.py prepare-installer downloads --certificate trust/boot.crt --output installer.img
python3 scripts/release/lanrith_release.py prepare-update downloads --certificate trust/boot.crt --output verified-update
```

Use a new output path. The helper verifies the signed distribution and joins split parts in
order. For an update it prompts privately if needed, verifies the inner manifest and checks
every payload file. For a custom image identity, add `--image-id NAME` to `prepare-update`.
Treat the decrypted directory as private. For an older router supporting the
digest-based operator interface, use the SHA-256 of the verified manifest as
the upload directory name. The last command requests a reboot.

```sh
digest=$(sha256sum verified-update/release.json | cut -d ' ' -f 1)
scp -r verified-update "admin@router:/var/tmp/lanrith-update/$digest" &&
  ssh admin@router "lanrith-image trigger $digest"
```

### Write the installer

Write the verified `installer.img` to USB with a raw-image writer. On Linux, Lanrith's
optional writer checks the USB target before erasure and reads the written image back.

```sh
sudo python3 scripts/build/make_media.py downloads --certificate trust/boot.crt --target /dev/disk/by-id/usb-selected-device
```

Boot the USB in UEFI mode with Secure Boot enabled. Follow the
[first-install enrollment steps](recovery.md#first-install-with-factory-keys)
when using shim on a new machine. With Secure Boot disabled the installer
stops before it prompts for a passphrase or offers a disk.
The installer opens on the monitor and configured serial
ports. Use either to unlock protected media with its release passphrase. The console
where you submit the first dialog handles the rest of the installation.
The installer verifies the media, checks the firmware and any required TPM, and matches the
configured network ports against attached devices. If a port is missing or matches more
than once, check the cabling, hardware and selectors, then choose **Rescan**.

Without a TPM, the generated recovery key also unlocks encrypted state at boot. To
use a separate passphrase, choose **Boot passphrase** in the disk menu. **Back** lets
you change it before erasing the disk. Select the target disk and review its identity
and capacity. **Back** is selected initially. Select **Erase and install** to confirm the disk.

When reinstalling over an older deployment, systemd-boot can retain a
firmware preference even after erasing the SSD. The installer asks separately
before changing that preference. Check the old entry, replacement and target
disk. **Cancel** stops before any disk writes. **Clear after install** removes
only the reviewed preference, after disk read-back, state enrollment and a
second check of the signed boot image on the selected EFI partition.
The first boot must still pass the normal health checks for acceptance.

If the preference points elsewhere, another installation disk is attached,
or a trial or one-shot is pending, resolve the conflict before proceeding.
If a firmware write fails, verify the selected disk and boot preference
before retrying. Keep the recovery key and the verified backup available.
No boot order, Secure Boot key or one-shot setting is changed.

After read-back, save the displayed offline recovery key and choose **I saved the key**.
Remove the USB after power-off. A fresh install erases the selected disk and its local state.

For boot-key rotation, first enroll and qualify the new trust while retaining
the old accepted fallback. For evidence-key rotation, review the new public
certificate separately. Revoke compromised artifact digests in the reviewed
revocation policy and publish a fresh signed assessment. Do not silently fall
back to an older vulnerable release when admission fails.

Seal a completed security campaign only after its report and evidence are
final. Prepare the strict `campaign.json` binding described in
`qualification.md`, retain the evaluation key outside the campaign workspace,
and run:

```sh
python3 scripts/release/evidence_bundle.py seal /absolute/path/to/campaign \
  --key /independent/evaluation.key
python3 scripts/release/evidence_bundle.py verify /absolute/path/to/campaign \
  --certificate /independent/evaluation.crt
```

Do not edit the bundle after sealing. A correction is a new campaign ID and
seal, not an overwritten manifest or an exception recorded outside the signed
inventory.


## WAN sensor logs

When the sensor is enabled, `lanrith-ids-rotate.timer` checks EVE size every
minute. At 16 MiB, logrotate renames the file and signals the sensor to reopen
its output. The service verifies a write to the successor within 65 seconds and
retains four archives with delayed compression. Check
`journalctl -u lanrith-ids-rotate.service` after a rotation error and check free
space on `/var`. Size checks permit overshoot between runs. Set a site retention
objective from measured EVE bytes per second and available space. A guaranteed
storage ceiling requires a dedicated quota or allocation.

For a configuration with inline NAT64 reservations, run the handover against the
verified root of the accepted deployment and review the resulting config diff.

```sh
python3 -m lanrith.build.update.translation_history --accepted-root /mnt/accepted --owner-config config.yaml
```
