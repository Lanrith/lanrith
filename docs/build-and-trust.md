# Build and trust

There are three distinct authorities: public build provenance, the owner's
boot/verity/manifest certificate, and private deployment evidence. Trust is
supplied independently. Never trust a certificate only because it accompanies
a downloaded image.

Public build jobs run on fresh GitHub-hosted runners without OIDC signing
permissions. The trusted reusable workflow passes immutable artifact IDs to a
fresh attestation job. That job does not check out source, run caller commands,
or execute downloaded artifacts. The publisher receives already-attested
files. The builder is addressed by OCI digest and attested separately. Actions
and tool/source inputs are pinned. Review the
[SLSA assessment](../security/slsa-assessment.json) alongside actual run evidence;
a signature alone does not establish Build L3.

The assessment records every requirement in
[SLSA v1.2](https://slsa.dev/spec/v1.2/build-requirements), including separate
signing authority, fresh hosted jobs, cache isolation and enumerated caller
parameters. Its workflow hashes must match the reviewed files. The native
runner must pass against the exact filesystem and initrd before a hosted
main release can record eligibility. Local and PR builds cannot enable it.
Consumers then verify the signed qualification record, its native subjects
and both file and OCI provenance. This is a project assessment, not a
third-party certification. Current qualification scope is the x86-64 UEFI
VM core with TPM2 and manual state encryption; other hardware and enabled
advanced integrations require their own qualification.

After changing a release workflow, reassess its controls and update the hashes
in `security/slsa-assessment.json`. A stale assessment blocks publication.

GitHub Actions caches the mkosi builder image with BuildKit's inline
cache metadata. It does not retain
owner inputs, signing keys, test VMs, filesystem output or security reports.
Each compressed cache handoff is limited to 5 GiB; cache storage remains subject
to GitHub's repository quota and eviction policy. No paid storage is enabled by
the workflow. The first build and an evicted cache require a full build.

The fresh package runner verifies the cache subjects against GitHub provenance for
the exact hosted main producer. An identical mkosi input set can reuse its
recorded image. A cold build reconstructs the builder. Each build
downloads the reviewed vendor artifacts and scans the binaries it will install.

Package compilation runs without privileged containers on its own VM. It seals
and uploads package and cache data by immutable artifact ID. Image assembly and
VM qualification run on a different fresh VM, which cannot change the compiler
job's artifact or its control-plane output. The attestation job receives cache
data directly from the compiler job, and signs it only after production
qualification succeeds. It then saves that authenticated data to Actions caching.
Build jobs have no cache-write capability; PRs receive read-only cache access
and cannot publish cache entries. Every release still assembles new filesystems,
fetches current vulnerability data, scans the actual binaries, runs native
boot and update qualification, and signs the resulting subjects independently.
Missing, corrupt, unverifiable or unavailable cache data causes a clean build.
Cache export failure does not block an otherwise qualified release.

The manual Package qualification workflow accepts `cold_build: true` to ignore
cross-run data. Use it to compare a clean qualification with a warm run. The
release's `build-cache.json` records cache admission. Cache hits alone are not a performance
measurement; compare completed hosted runs before reporting a time saving.

`platform.lock` pins the Lanrith repository, release, source commit, signer
workflow commit, security workflow commit, manifest, all selected files and the
matching builder digest. `gh attestation verify` enforces the repository,
trusted workflow, exact source/signer commits, GitHub OIDC issuer and hosted
runners. Replacing a mutable tag does not replace those trusted bytes.

The package stage installs Grafana's Alloy Debian release, FD.io's VPP Debian
packages and the PAM-RSSH Trixie package. The exporters ship as upstream Linux
amd64 archives. Packaging puts their published binaries, licenses and available
notices at the paths used by the image. Debian's signed Trixie snapshots supply
Unbound. All translators use the same upstream Linux amd64 TAYGA executable.
The package stage verifies its digest and wraps it with the upstream license
for installation at `/usr/lib/lanrith/tayga-internal`. The package job publishes the check
name required by the PR base revision so a policy rename can qualify its own change.

The reviewed artifact URLs, sizes and SHA-256 digests are in
`builders/published-packages.json`. The VPP install disables the package's
immediate sysctl reload, and image finalization removes the vendor hugepage
reservation. Each PR runs the TPM2 A/B update sequence, the independent TPM2 provisioning-failure
probe, manual encryption, rootless administration and console provisioning on separate
runners against the same filesystem and initrd.
The admission job checks every profile, input digest and report timestamp.

Vendor Go binaries and Alloy's embedded Beyla executable are scanned each run.
The SBOM includes their actual Go modules, Alloy's UI, the embedded Java agent's
dependencies and PAM's Cargo dependencies. The build and retained-release scans
record third-party dependency findings for vendor follow-up. When a dependency has findings and the publisher ships a newer release, the
gate requires review of the newer package. Scanner outages and Lanrith component findings
still block qualification. Vendor package changes require human review.
Security proposals continue to cover Debian, project toolchains and Lanrith's
own published components.

A separate restricted App inspects the actual PR bytes and fresh GitHub
qualification results. The initial rollout is report-only. Once the pilot is
verified, both the protected policy and repository flag must enable commit-bound
approval. Neither App bypasses protection. See [security maintenance](security-maintenance.md)
for setup, rollout, validation evidence and audit verification.

Release assets include the merged PR, exact successful validation attempts and
commit-bound approvals. The publisher stages a draft, seals it as an immutable
prerelease, verifies its source tag and every asset digest, then promotes it to
stable. A separate attested publication record binds the released bytes to that
history. Actions artifacts are temporary one-day handoffs; audit records and
release assets remain in immutable releases.

Admission requires complete scanner coverage, inventory-bound evidence within
24 hours, no selected revoked digest, and passing native and SLSA qualification.
The watchdog alerts on the latest maintenance failure and scan age above 18 hours.
Unavailable or malformed advisory data blocks approval and publication.

Debian packages resolve from the reviewed immutable archive snapshot and use
the authenticated archive's actual source versions for backport checks. Custom
packages have separate exact source and artifact pins. Avoid treating ordinary
archive packages as local overrides: that would freeze security revisions and
misidentify the source examined by the vulnerability gate.

The pinned mkosi tool download uses HTTPS with certificate validation, HTTPS-only
redirects and HTTP/1.1. Each transfer has a 20-second connection limit and a
60-second total limit; at most three retries start within a 180-second retry
window. Interrupted transfers are retried, then the unchanged exact SHA-256
must pass before extraction. Exhausted retries, untrusted TLS and complete but
corrupt content fail the build. The recipe digest is bound in `build-inputs.json`.

Owner builds run network and provenance checks before keys are materialized.
Assembly runs offline in the admitted builder with keys in private tmpfs.
Compiler inputs cannot install packages or execute owner hooks. GitHub owner
boot signing and evidence signing use separate keys and fresh runners. The
default `protected` profile requires main-branch reviews/checks and separate
environments restricted to protected branches. The `solo` profile requires a PR
and passing Configuration checks and limits each deployment environment to main.
The repository owner can merge their own PR. An explicit `repository`
profile uses repository Actions secrets. It trusts every repository writer; a writer can change a
workflow to request those secrets. There is no automatic fallback from the
protected profile. All three profiles permit signing only for a main-branch push or
manual run, and bind the chosen profile into the admitted request and private
provenance. The evidence job validates the owner signature and request identities
without executing an image or builder. A public owner repository requires a
`LANRITH_RELEASE_PASSPHRASE` signing and evidence secret. Private owners can opt in.
Service credential references such as `${LANRITH_SERVICE_DIRECTORY_BIND}` resolve
on the signing step using the active inventory. The updater installs the qualified
platform's signing and evidence jobs into the owner workflow so environment
secrets resolve in their repository. The public platform verifies the admission
request, and each owner job checks out the same immutable tooling revision.
Existing file-based owners can supply `LANRITH_SERVICE_CREDENTIALS` as a JSON
map of logical references to base64-encoded bytes. Anyone with repository access can still read the committed network intent.

Preflight passes a request digest to the signing job, which verifies the inputs again.
The signing job seals protected payloads before the first artifact upload. A protected
release contains the bootable installer, an age-encrypted update and encrypted deployment
metadata. Its signed distribution index binds the lengths, hashes and order of each product's
parts. The evidence job checks the decrypted inner releases against the reviewed owner
configuration and records the hashes of the distributed files in the DSSE statement.
Keep the independently trusted boot certificate and the release passphrase for offline use.

The statement records whether protected signing was required. It does not
certify the owner image's SLSA level. Public platform Build L3 evidence remains
independently verified. See the [template signing profiles](https://github.com/Lanrith/config-template#signing-profiles)
and GitHub's [secret scopes](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets).

For a local build, authenticate the compiler using the release's pinned file
provenance. Download the platform files and their verification bundles into
`platform/`. Install GitHub CLI and rootless Podman (or select `--engine docker`).
Use existing keys from your established secret-management process:

```sh
python3 scripts/build/build_local.py preflight \
  --owner /private/config --platform /private/platform \
  --request /private/build-request.json --sequence 1

python3 scripts/build/build_local.py assemble \
  --owner /private/config --platform /private/platform \
  --request /private/build-request.json \
  --work /private/work --output /private/release \
  --boot-certificate /private/owner.crt --boot-key /private/owner.key
```

Review the exact request before assembly. If serial administration is enabled,
supply `--serial-hash /private/serial.hash` to both commands. The hash is bound
to the request; pass only its path. Preflight authenticates the files, security
qualification and OCI builder. Assembly repeats those checks before reading
keys, snapshots owner inputs, then runs mkosi with networking disabled. It
writes the signed distribution to `--output`. The local `installer.img` is one complete
image ready for a raw-image writer. Add `--protect` to the assemble command
for a hidden passphrase prompt, or supply `--release-passphrase-file PATH` with an
owner-only regular file. Use 16 to 1024 printable ASCII characters. Keep the build
workspace private because it contains the configured router image. See the
[installer and update commands](operations.md#prepare-an-installer-or-update).

The owner directory can also contain `hardware-facts.json` and
`translation-allocations.json`. The first supplies verified target facts for
ownership declarations; the second preserves explicitly selected translator
source assignments. Each is a strict JSON object of at most 1 MiB. Preflight
validates its meaning, records its bytes and digest, and binds the resulting
configuration identity. Local and hosted assembly use the same input contract.
Changed, missing or substituted companion files invalidate the request before
signing. Independent private evidence checks them again. The signing snapshot
contains these build inputs; the deployed root and initrd do not.

After accepting a private NAT64 release, mount its verified, read-only root and
advance the owner's private allocation file. Run this command in the platform
checkout, using the same history file for each release of this image and pool.

```sh
python3 -m lanrith.build.update.translation_history --accepted-root /mnt/accepted --history /private/owner/translation-allocations.json
```

Review and retain this file with the next build inputs. If a preparation script
regenerates the build directory, copy the latest reviewed file into it. The file
records the accepted image and machine IDs, deployment sequence, configuration
digest, pool and all reserved aliases. The first handover can extend the original migration map. If the
owner has never had a map, add `--initialize` on the first run. Later
handovers must preserve every binding. Keep the newest file across a boot
rollback and use it when building a new release from older configuration.
The build calculates callback eligibility from that configuration and the
current grants. A pool migration needs its own reviewed allocation history.

The shared snapshot helper opens each source through directory handles and
rejects file or parent symlinks, hard links, changed modes and changed bytes.
It copies only the admitted file sizes, preserves reviewed modes, and removes
its own partial destination on failure. Controllers revalidate the resulting
snapshot before opening signing material and mount that snapshot for assembly.

Signing uses private tmpfs and an owned container. Cleanup stops that container
before removing keys; an unavailable container engine retains the owned tmpfs
for recovery. The local path does not claim hosted SLSA qualification for the
owner image. Public platform provenance remains independently verified. Use a
separate owner evidence authority for any deployment-evidence signing.

Local signing is appropriate when hosted key storage or either profile's writer
trust model is unsuitable. Do not put keys, hashes, credentials or private configuration into
a public repository, command arguments or CI logs.

The template checks repository visibility and environment capabilities.
It does not assume GitHub Enterprise. Public keyless owner provenance would
expose repository identity and is outside the default private workflow.

The Debian appliance installs only explicit packages and their required
dependencies (`WithRecommends=no`). Build tools stay in the separate builder:
UKI creation, EROFS creation and container tools are not runtime requirements.
The deployed storage formats are EROFS, ext4 and FAT; Btrfs and alternative
partition editors are omitted. Runtime disk installation and recovery retain
`systemd-repart`, `sfdisk`, filesystem checks and encryption tools.

Finalization removes package caches and databases, package-manager executables,
manuals, examples, translations, Python bytecode caches and unused legacy
initramfs files. Copyright, license and third-party notices remain, as do the
C.UTF-8 locale, kernel modules, firmware supplied by the selected package set,
and operational diagnostics. Full supported router services remain installed
and inactive until selected; minimization does not remove optional features.
Authenticated APT metadata, inventories and scan subjects are release evidence
outside the deployed filesystem. The inventory describes the installed package
closure before file pruning; `image-footprint.json` records payload pruning.
Package and filesystem gates reject build tools and scan-only payloads, and
native qualification tests the pruned image before publication.

Debian's `freeradius-config` requires `make` to generate example certificates
during package installation. The package inventory retains that dependency,
but finalization removes the Make executable. Enabled RADIUS integrations
supply their own reviewed credentials; they do not generate shared example
certificates on the router. The filesystem gate checks this distinction.
