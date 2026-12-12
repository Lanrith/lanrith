# Boot recovery for fresh installations

Lanrith keeps two verified root slots and one encrypted state volume. A failed
candidate can return to the accepted image while keeping that state. Recovery
does not offer a shell, package installation or configuration editing. Normal
changes are delivered through an operator-triggered signed image update.

Moving from a v1 or v2 installation requires an external export of any data
you need to keep, followed by a fresh installation. Between compatible v3
releases the router retains its encrypted volume and both A/B update slots.

## Build inputs

Owner YAML is read by the builder. Images contain generated JSON and native
service configuration; they do not load owner YAML at boot or during recovery.
Signing keys remain on the build controller.

For TPM installations, the external installer enrolls the physical TPM against
direct PCRs 7 and 15 and signed PCR 11. It confirms the operator’s offline
recovery key before handoff. The installed initrd opens the bound state volume
with native cryptsetup, mounts it at `/sysroot/var` and extends PCR 15. A failed
extension blocks switch-root. The second unseal attempt belongs to qualification.

The stable PCR signing authority authorizes its signed images, including the
compatible fallback. This policy does not implement TPM NV anti-rollback or
revoke older owner-signed images. Boot-authority revocation and trust transitions
need separate qualification; a higher deployment sequence alone does not revoke
an old TPM unlock policy.

PCR signing requires an RSA-2048 key with exponent 65537. Supply its key and
certificate with `--pcr-key` and `--pcr-certificate` on every build. Keep this
authority stable across updates. If these arguments are omitted, the builder
uses the image signing authority only if it meets those requirements. It
rejects an unsuitable key rather than falling back to PCR 7 alone.

For a fixed-command serial recovery menu, select a serial port such as
`hardware.boot.recovery_console: ttyS0` and provide
`--recovery-passphrase-hash /private/recovery.hash`. The file must be owned by
the build user, mode `0600`, and contain the existing Lanrith scrypt hash format.
This credential is separate from root login and works with
`administration.root_access: disabled`.

## Firmware trust and maintenance

New installer media install owner-signed systemd-boot at both
`EFI/BOOT/BOOTX64.EFI` and `EFI/systemd/systemd-bootx64.efi`. Enroll the
image signing certificate in the target firmware's allowed image database
(`db`). PK and KEK authorize database changes. The PCR signing authority
authorizes the UKI measurements used for encrypted-state unlock. Keep the
offline state recovery key available independently.

For a target that needs vendor shim, set `hardware.boot.removable_shim_sha256`
to the SHA-256 digest of the exact approved signed shim binary. This selects
shim at the removable entry. The builder checks that pin and verifies the
owner signatures on the installed systemd-boot, shim's second stage, and UKI.
The target must authorize shim in firmware and the owner-signed second stage
through shim. If the target must also boot the canonical systemd-boot entry
directly, authorize its signer in firmware db. Test the planned db, dbx, MOK
and SBAT state on each required entry before installation or maintenance. A/B
staging writes the candidate UKI to the ESP. Changing an existing loader
chain requires a separately qualified maintenance step.

Firmware changes can change PCR 7 and prevent TPM unlock. Rehearse firmware and
trust changes on disposable hardware, retain your offline state recovery key, and
export the local data you need before changing firmware.

## An update with a usable fallback

Build one signed update per deployment. A router running deployment 7 or 9
can take the same deployment 10 archive if both the installed updater and
the candidate support `local-v1` and the two slots can read each other's
retained state. The base version can stay the same. The sequence must increase.
Use the same owner signing and PCR authorities, image ID and machine ID.

The following example uses synthetic paths.

```sh
lanrith build owner.yaml \
  --base /admitted/lanrith-base.tar.gz \
  --initrd-base /admitted/lanrith-initrd-base.tar.gz \
  --platform-lock /admitted/platform-lock.json \
  --platform-bundle /admitted/bundle \
  --workspace /build/router-12 --output /releases/router-12 \
  --version 0.1.0 --sequence 12 \
  --certificate /private/owner.crt --key /private/owner.key \
  --pcr-certificate /private/pcr.crt --pcr-key /private/pcr.key \
  --recovery-passphrase-hash /private/recovery.hash
```

The hosted build needs no previous release download, disk serial or ESP UUID.
Keep the PCR certificate in the owner's public trust inputs. Preserve all
signing authorities across runs. The manual `--fallback-release`,
`--fallback-disk-by-id` and `--fallback-esp-uuid` options still select the
legacy binding together. They are unnecessary for normal builds.

```mermaid
flowchart TD
    Build[Sign deployment 10 once] --> A[Accepted deployment 7]
    Build --> B[Accepted deployment 9]
    A --> Check[Check both signatures, target, state and storage]
    B --> Check
    Check -->|Valid| Stage[Record fallback and write inactive slot]
    Check -->|Rejected| Hold[Keep accepted default]
    Stage --> Trial[Boot candidate once]
    Trial -->|Health passes| Commit[Commit deployment 10]
    Trial -->|Failure| Verify[Verify local default and prior slot]
    Verify -->|Valid| Hold
    Verify -->|Missing or corrupt| Recovery[Stop in recovery]
```

The installer carries the signed update manifest and signature on the EFI
system partition. The root partition number selects two short names under
`EFI/`, for example `lr002.jsn` and `lr002.sig`. Treat these files as
untrusted. The signed boot image supplies the owner certificate. Never copy
a signing key or the decrypted update archive to the ESP.

Under the update lock, the router refreshes health and checks that the
running accepted slot is still the persistent default. It authenticates its
manifest, hashes its UKI and three partition payloads, and checks the GPT,
ESP and encrypted state identities. It records both manifest digests and the
local disk identities in `/var/lib/lanrith/slot-fallback.json`. Only the
inactive slot's proof is replaced. Partition and UKI readback and signature
verification must succeed before setting the one-shot selector.

Both images must have compatible state formats and unchanged trust authorities.
New platform builds carry reviewed reader/writer declarations from
`lanrith/build/update/state_formats.py`. Compatible package updates can keep those format
identifiers; persistent-format changes require updated readers and qualification
of upgrade and rollback. Older archives without declarations are conservatively
tied to their exact base digest. Authority changes still require a separately
implemented transition; a version number alone does not establish compatibility.

The bootloader displays a five-second menu containing the installed UKIs.
Command-line editing is disabled. Select the earlier image there for manual
rollback. Firmware serial redirection determines whether this menu appears on
the physical serial port.

For a deliberate manual rollback, systemd-boot's `d` key sets the selected entry
as the persistent default. An automatic fallback preserves the existing accepted
default and needs no manual change.

Before state unlock the signed initrd checks Secure Boot, the counted trial,
the selected entry, the persistent default and the boot ESP. It verifies the
two owner signatures and the prior UKI and partition bytes. It can reboot
only to the earlier persistent default on this disk. Missing evidence, an
outstanding one-shot or an unrelated selector stops automatic recovery.
After unlock the operator transaction also checks its private receipt, the
retained state and the durable promotion record. An interrupted promotion
can restore the recorded prior default after those checks succeed.
The default timeout for the predecessor checks is 900 seconds. Set
`hardware.boot.fallback_timeout_seconds` for the target storage.

## Existing installations

An unchanged 0.1.55 updater requires a bound predecessor. A download cannot
replace the updater that decides whether to accept it. Keep an unaccepted
installation available for diagnosis. Start a fresh lab on separate media
when testing this change. Never edit acceptance records or force a selector
to bypass a failed health check.

A state-preserving transition for healthy legacy installations still needs
qualification. The maintenance image must boot under the enrolled authority,
verify the original signed update against the accepted UKI, GPT and verity
payloads, and confirm the retained encrypted volume and its recovery key.
It must install a verified reader on the inactive slot, preserve the existing
default, and prove TPM unlock and recovery on a copy before committing.
The ordinary factory installer erases its selected disk. It cannot perform
this transition.

## Serial recovery

When automatic fallback is unavailable, the configured serial menu prompts for
its recovery passphrase. Three incorrect attempts close the session. After
authentication, the menu shows the commands available for the current boot.

- `status` shows fallback eligibility or the one-shot selected this session.
- `fallback` verifies the prior slot while it is still the persistent
  default. Enter its exact deployment number to confirm a return to that default.
- `reboot` boots the fallback confirmed in this session.
- `exit` closes the session.

The menu has no arbitrary command, filesystem path or root-login action.
The serial menu preserves the persistent default. After acceptance the new
release is the default. The serial menu then offers `status` and `exit`.
For manual rollback, use the firmware console to reach the bootloader.

## Reinstall after hardware failure

Use the latest owner-signed installer and its release passphrase, if protected.
Boot it, review the replacement target disk, install, and record the new offline
recovery key. Reinstallation erases existing state on the selected disk, including
local logs, leases and keys. Restore any required data from your independent
backups. [Installer instructions](operations.md#prepare-an-installer-or-update)
