# Security maintenance

The updater proposes authenticated security fixes. A separate App approves only
changes that satisfy the policy on protected `main`, fresh advisory checks and
the exact required validation runs. With `automatic_minor_security_updates: true`,
an authenticated security fix may advance an existing Go or npm dependency within
the same major version. Go updates also include only the minimum versions required
by the fixed module's checksum-verified constraints. The reviewer independently
resolves that selection from the original manifest, checks the existing module
paths and roles, and verifies changed checksums against the Go checksum database.
npm changes need exact advisory reasons, registry integrity and unchanged package
coverage. Supported Node LTS majors can receive official minor security releases.
Every automatic update still needs fresh advisory evidence, the complete required
CI, independent App approval and immutable decision evidence.

Native source upgrades, compiler support-branch migrations, workflow changes and
changes to approval or security rules require human review. Adding dependencies,
changing module roles, major migrations, prereleases, installation hooks or scripts
remain outside automatic approval. If a safe proposal cannot be formed, its
attention issue is assigned to `mikenorgate`. Policies without the minor-update
opt-in retain the previous patch-only behavior until their reviewed rollout.

Ready PRs that need human input request review from `mikenorgate` through GitHub's
review-request API only after all required CI workflows and build jobs pass for
the current head and protected base. Missing, running, failed, cancelled, skipped,
stale or mismatched builds defer the request. PR events and build starts/completions
recheck readiness; the last successful build can release the request without
another push. New heads and reruns withdraw outstanding requests until CI passes
again. Current-head reviews and pending requests are not repeated. Drafts wait
until ready. If the owner authored the
PR and cannot review it, assignment records the need for another independent
reviewer. Blocked proposal and freshness issues also receive an owner assignment.

The PR event job only signals its GitHub-controlled head with no checkout or write
permissions. A separate notification job executes the trusted protected-main
workflow source. It reads build status and can request reviews and assign issues, but has no App keys,
release-writing or signing permissions. Notification routing never approves a
change; the independent reviewer still validates the actual candidate. GitHub's
review-request timeline and the archived admission decision retain the request
and the actual review identity.

Signed Unbound security-source updates can be proposed
automatically, but carry an explicit human-review requirement. The public Debian
source signing key is bundled with the reviewed tooling; the source lock still
requires its previously pinned fingerprint and the separate upstream signature.

The initial rollout is report-only. Both `security/update-policy.json` and
`LANRITH_SECURITY_APPROVALS_ENABLED` must enable approval before the reviewer can
submit an approving review. The merge check remains pending until the exact
approval decision is archived immutably and independently rechecked. Proposal
inputs are also archived before a PR can be created. The policy must contain the independent reviewer's
numeric App ID. Neither App has branch-protection bypass permission.

`Security update admission` waits while a required workflow has not started or
is queued or running. Its details link opens the prerequisite run, and the
archived decision records that run's identity and status. Completion triggers
another admission review, which finishes the waiting check. A failed,
cancelled, skipped or stale validation still fails admission. Pending validation
cannot grant an automated approval or permit a merge.

## Findings awaiting an upstream fix

Security admission blocks fixes that are available and coverage that cannot be
verified. A confirmed vulnerability with no published patched version does not
block merging independent fixes or publishing their qualified immutable release.
This is a recorded admission decision, not a claim that the dependency is free
of vulnerabilities.

The build, retained-release assessment and dependency resolver use authoritative
package-specific patch evidence. Go checks use the complete JSON symbol scan and
its advisory records; Debian uses the exact installed source version and suite;
OSV and npm checks retain full advisory records. An unavailable feed, malformed
response, incomplete scan, unsupported Debian suite, or a fix requiring a migration
still blocks. A textual `N/A` or missing patch field alone is insufficient.

When Debian marks a finding `undetermined` for a supported suite and lists no
fixed version, the scan records the CVE, suite, installed source version and
tracker record with state `undetermined`. Each run checks Debian again. A
published fix newer than the installed version blocks qualification. End-of-life
entries and malformed tracker responses also block.

Confirmed unfixed findings are recorded as `awaiting-upstream-fix`, alongside installed
versions, upstream evidence and observation time. The signed retained assessment
and its immutable diagnostics retain those findings even when admission passes.
Scheduled scans reassess them without a suppression list. Once an upstream fix
appears, the finding becomes blocking and the resolver proposes a verified update
within the existing version policy. Existing checks and independent approval still
apply; major or source migrations continue to need human review.

A Go patch only claims to resolve advisories absent from the selected version.
Another advisory remaining in the module inventory cannot cancel those fixes;
mandatory source and binary scans establish its actual applicability and patch
availability. The npm final-graph check applies the same admission rule as the
package builder and retained assessment.

Alloy, Node Exporter and Chrony Exporter use authenticated upstream releases.
Lanrith records findings in their bundled dependencies and advances the package
when the vendor publishes a fix.

Component CI uses the portable `component_go_scan.py` entry point, copied to
`packaging/check-go-security.py` in each component repository. It retrieves the
policy manifest and its complete source inventory from the exact qualified
controller commit in `security/maintenance-source.json`, verifies every digest,
and runs the same Go admission code. Source and binary scan output, the decision,
compiler version and policy receipt are retained as small CI artifacts for one
day; release assessments retain their own immutable security evidence.

An older qualified controller without this manifest keeps the existing strict
scanner gate. Only a missing manifest permits that compatibility path; unavailable
feeds, missing policy files and digest mismatches block. The new component policy
becomes active after the platform release is qualified and each component's
reviewed controller pin selects that release. No unqualified controller pin is
needed to bootstrap the rollout.

## WAN sensor package

The Lanrith release maintainer tracks OISF patch releases and Debian backports
for Suricata. The reviewed AMD64 package is `1:8.0.8-1~bpo13+2`. Its
Debian-signed backports metadata, package index and package hash bind the
builder and base to the same input. All dependency selection uses the existing
frozen stable and security suites. For an update, refresh the backports
InRelease and index record, package hash and locator, exact image/security pins,
and the native executable digest. Regenerate the builder recipe hashes and run
the base and IDS qualification gates. Review outstanding advisories against
the precise backported source. Debian's ordinary trixie tracker entry currently
describes 7.0.10. The scanner also checks every available Debian unstable source
advisory against the full backport version, including its packaging suffix.
Backports security updates are best-effort.
[OISF lifecycle](https://suricata.io/our-story/eol-policy/),
[Debian source status](https://security-tracker.debian.org/tracker/source-package/suricata),
[Debian Backports FAQ](https://backports.debian.org/FAQ/).

## Owner setup

Create a private App at
[the organization's App settings](https://github.com/organizations/Lanrith/settings/apps/new)
using `.github/apps/security-reviewer.json` as the permission specification.
Disable webhooks. Grant only Actions read, Checks write, Contents write, Metadata
read and Pull requests write. Install it on `lanrith`, `discovery-bridge` and
`router-policy-agent` using **Only select repositories**. Generate and download
its private key locally; never paste a key into a PR, issue or chat.

GitHub counts required approvals only from reviewers with repository write
access. The App therefore needs Contents write on its registration and accepted
installation permissions. A Contents-read App can submit an `APPROVED` review
that does not satisfy protection, including the last-push approval rule. When
updating an existing App, save the permission change and accept it on the
installation. Keep the three selected repositories and existing branch rules.

Review jobs still request only Contents read for their short-lived installation
tokens. They execute the reviewed workflow source from protected `main` and do
not push source changes. GitHub's `authorCanPushToRepository` field verifies the
exact approving review's write authority before its decision is archived, and
again before admission succeeds. Missing authority, changed review identity or
a GraphQL error keeps the merge gate closed. The signed decision records this
authority check alongside the actual review ID and commit.

Expand the existing `lanrith-dependency-updater` installation to the same three
repositories. Its dependency-only tokens request Contents write and Pull requests write.
Use an existing local updater key, or generate another key for that same App.

The complete workflow updater additionally needs Workflows write on the App and
its accepted installation permissions. The specification is
`.github/apps/dependency-updater.json`. Only the separate
`prepare-workflow-updates.yml` job requests this permission in its token. It
prepares human-reviewed changes; it has no approval or protection-bypass authority.
After the reviewed controller release is installed, set
`LANRITH_WORKFLOW_UPDATES_ENABLED=true` in each participating repository. Keep it
unset until the permission is accepted. Add `config-template` and `config-template-qualification` to the updater's
selected repositories when preparing the template repair and activating the
isolated consumer canary. The template itself still skips update execution.

From a checkout of this change, run:

```sh
python3 scripts/maintenance/setup_maintenance.py \
  --reviewer-id REVIEWER_APP_ID \
  --reviewer-key /path/to/reviewer.pem \
  --updater-key /path/to/updater.pem \
  --configure
```

The setup command authenticates each App, verifies the reviewer permissions,
creates protected-main-only environments and stores keys using secret input.
It never prints key or token material. Approval automation remains disabled.
After the implementation branches have been pushed, run the same command with
`--create-bootstrap-prs` instead of `--configure`. It creates bootstrap PRs as
the reviewer App so the owner can submit an independent human approval. Review
the bootstrap changes in all three repositories.

Bootstrap creation also uses the updater key to append a metadata-only commit
with the identical source tree. This makes the final push come from the updater
App, preserving GitHub's last-push approval rule when the owner reviews. The
non-forced reference update rejects concurrent branch changes. Both App keys are
required for this step; protection is kept in place.

Review the shared controls first, then merge and qualify the component compiler
fixes. Pin their newly attested immutable releases in the platform bootstrap PR
and rerun full platform qualification before merging it. A platform that still
selects the old vulnerable component binaries is not remediated.

Enable immutable releases before publishing through the new release workflow.
The publisher uploads all assets to a draft, publishes an immutable prerelease,
then verifies the source tag and each server-reported asset digest before
promoting it to stable. Retries accept only identical bytes and never replace
assets or repromote an already stable older release. It archives a separately
attested publication result because published immutable assets cannot be edited.

Complete a real pilot with human approval, qualification and verified immutable
publication. Then submit a human-reviewed PR setting `reviewer_app_id` and mode
`enforce` in each protected policy. After those policy PRs merge, run the setup
command with `--activate` instead of `--configure`. It requires the independent
App admission check, preserves existing required checks, requires up-to-date
validation, applies protection to administrators, and enables the repository
approval flag. The admission check enforces full qualification for build changes
and source checks for documentation-only PRs. Keep stale-review dismissal, last-push approval and up-to-date checks.
Keep default workflow permissions read-only and shared Actions PR approval off.

Merge the platform reviewer and enforcement-policy change first, with the
repository approval flag still `false`. Verify its immutable `main` release
before pinning the component workflows to that commit. Merge both component
enforcement policies and verify all three repositories before activation. This
keeps automatic approvals disabled while the repositories adopt the reviewed
implementation. Activation binds each admission check to the reviewer App and
applies branch protection to administrators.

The Debian gate maps versioned signed kernel packages to the `linux` advisory
source. Assembly requires matching `Built-Using` metadata for those payloads.
Retained assessments read the authenticated kernel package version from existing
signed source maps. Missing kernel feed data, ambiguous fields or conflicting
source metadata fail the check.

## Trace a change

Python security fixes now use the same candidate, reviewer and protected merge
path as Go fixes. The resolver selects the minimum stable advisory fix for an
existing exact requirement, rejects new dependency graphs and writes published
wheel hashes. CI installs those exact hashes without source builds. Routine
Dependabot version PRs are disabled for Python and Go; these settings do not
disable vulnerability alerts. After the security proposer is deployed in each
repository, disable GitHub's separate automatic security-PR creation there to
avoid duplicate proposals. Third-party Actions remain a Dependabot discovery
source and require human review.

Before reporting the platform current, the proposer authenticates the latest
published binary bundle and scans every Go binary at symbol level. A reachable
finding must be covered by a verified proposed fix or a new qualified component.
Otherwise the resolver records the binary, module and advisory in its assigned
blocker. An unlisted module cannot silently disappear from coverage. New embedded
module pins and major migrations remain human-reviewed changes.

The complete workflow updater prepares all controller references, the collector
checkout and `maintenance-source.json` together. It verifies immutable publication,
release authorization and a fresh passing retained assessment. Third-party Action
changes are limited to forward stable pins whose tags match their commits; their
upstream diffs and source PRs are recorded in `security/automation-update.json`.
Assessed workflow hashes accompany the changed bytes. The reviewer never approves
these control changes automatically.

Every candidate records its advisory or qualified-component reasons, base commit,
policy hash, trusted resolver commit and every changed input's before/after hash.
An unchanged candidate does not rewrite its open PR. The remediation issue links
the candidate, PR and audit run; opening a PR does not mean the issue is fixed.

Advisory reasons hash canonical JSON so upstream object key ordering cannot
invalidate an unchanged finding. Any advisory content change still requires a
fresh candidate. Public upstream responses, including advisory and package metadata, are retained
in `input-evidence.tar.gz` with their origin, retrieval time and digest. Registry
authentication responses, request headers and credentials are excluded.

Each review records the PR identity, exact head/base commits, latest workflow
attempts, required jobs and rejection reasons. Approval adds the GitHub review ID,
reviewer App identity, commit and policy decision. Candidate source data and
successful or blocked decisions are archived as attested `audit-*` releases.
Release `update-record.json` binds the merged PR, commit-bound approvals and
successful validation to the released source. Publication verification binds that
record to the immutable asset digests. A component pin includes the attested
component update record, linking its original fix and approvals into the platform
release. The remediation issue closes only after publication verification has
been archived immutably. Audit release notes and PR text are indexes;
the signed asset bytes are the evidence.

When the same proposal PR receives a replacement candidate, earlier remediation
issues are marked **superseded; remediation not yet proven** and linked to the
replacement. This does not mark their advisories fixed. A recovered resolver
closes only its operational incident; release completion still needs the exact
published candidate and immutable verification.

Before publication, a human approval must match the exact PR head and come from
an independent account with current write or admin access to the repository.
The publisher checks effective repository permissions directly because private
organisation membership can be hidden from an installation token.

### A repository with one human maintainer

The default release policy requires independent review. A repository can opt into
maintainer approval for manually merged changes by adding this field to its
protected `security/update-policy.json` (the example identity is synthetic):

```json
"release_authorization": {
  "mode": "maintainer-merge",
  "maintainers": [{"login": "example-owner", "id": 123}]
}
```

Both the account name and numeric GitHub identity must match the human who merged
the exact PR to `main`. The publisher also checks that this account still has
administrator access. An outstanding change request, a direct push, a bot merge,
or failed required validation prevents publication. Automated security proposals
continue to require independent review through their existing policy.

The release record keeps `approvals` empty for this path and records a separate
`maintainer_authorization` with the actor, policy digest, PR head and merge commit.
The publisher rechecks the live merge and permissions before creating any release.
Component admission verifies the attested record against the policy at the released
source. Build qualification, vulnerability scans, hosted attestation and immutable
publication still apply.

This option trades independent human review for explicit approval by a named
administrator. It does not change GitHub branch protection or authorize bypassing
required checks. Enabling it is a separate repository policy decision; omitting
the field keeps independent review mandatory. The Lanrith platform repository
explicitly names its administrator in this policy. Component workflows must pin a reviewed collector
and publisher revision that supports the option before an opted-in release can
publish. Re-running an older pinned workflow cannot pick up the new behavior.

For an audit bundle, download its files and `evidence.intoto.jsonl`, then verify:

```sh
gh attestation verify update-record.json --bundle evidence.intoto.jsonl \
  --repo Lanrith/lanrith --deny-self-hosted-runners
```

Also check the source/signer commits and workflow against the expected run and
reviewed tool revision. A valid signature alone does not establish a correct
policy decision. Do not infer runtime exploitability from a module-inventory
finding; release source and binary scans remain mandatory.

Each retained assessment release contains `security-assessment.json`,
`security-assessment.json.intoto.jsonl` and `diagnostics.tar.gz`. The signed report
binds the archive's size and SHA-256 in `diagnostic_archive`; its `diagnostics` map records each raw
file's hash. The archive preserves empty stdout and stderr files, which can fail
as individual release uploads. The publisher verifies every member before upload,
then checks immutability and the three server-reported asset digests. Verify the
report's provenance and archive hash before reading the diagnostics.

## Storage and failures

Large Actions artifacts are temporary job handoffs with one-day expiry. PRs keep
small scanner and qualification reports. Cleanup first publishes its attested
plan, then rechecks artifact identities and completed-run state before deletion.
It archives execution receipts too, distinguishing deleted artifacts from ones
GitHub expired in the meantime. A changed run or artifact blocks further deletion.
It excludes active runs, unknown artifact classes and durable release assets.
Cleanup skips empty inventories. Its own small audit handoffs expire after one day, so removing them does not generate another set of audit records.

Set `LANRITH_ARTIFACT_CLEANUP_ENABLED=true` after reviewing its first archived plan.

Scanner failures, unavailable advisory services, unsupported source migrations
and failed qualification block unattended approval. The resolver opens a tracked
attention issue when it cannot produce or publish a candidate. Paid AI services
are not used and workflows never raise spending limits.

Hourly reconciliation inspects bot PRs from trusted main code. It refreshes a
stale bot branch once per head/base pair, retries unfinished admission at most
twice, and can refresh expired successful validation once. Failed builds are
reported for repair rather than repeatedly rebuilt. Reservations are recorded
before dispatch in the reconciliation issue, so an interrupted job cannot reset
its retry budget. Recovery rechecks the current PR subject before writing or
dispatching. A failed retained scan also triggers the proposer. Verified component
publication sends a signal using a short-lived updater token scoped to the
platform repository; no release data or code from the signal is trusted. The
platform re-resolves qualified releases and coalesces pending proposal runs.
The six-hour schedule remains a fallback.

The isolated `config-template-qualification` repository can call
`consumer-qualification.yml` after adopting its qualified controller commit.
It validates configuration and assembles/verifies factory and update payloads
with disposable per-run keys. It uploads no images or private keys. Successful
main runs retain an immutable operational report bound to the source commit,
controller commit, run identity and input/output digests. The archive verifies
the published asset digest and rejects mutable releases. GitHub requires
[Enterprise Cloud for private-repository attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations),
so this private canary report explicitly carries no hosted attestation or
production release authorization. Production approval continues to require its
independent reviewer and attested evidence. The canary uses no production signing
secrets, paid agents or private-repository branch protection. The ordinary
configuration template keeps its separate owner deployment and signing behavior.

The watchdog reports the latest failed assessment, proposal or release immediately
on workflow completion and checks scan freshness every six hours. It alerts at
18 hours, before production evidence expires at 24 hours. Recovery requires a
healthy assessment and attested publication evidence for the stable immutable
release; opening or merging a PR does not close the alert.

Release, retained scanning, proposal, reconciliation and canary workflows also
call the watchdog directly after their main work. The report includes the
current workflow's result before GitHub marks that parent run complete. An
unrelated open incident does not turn an otherwise successful parent into a
failed build. Conditional downstream skips do not refresh the scan clock.
Cleanup and reconciliation cancellations are ignored only when the same
protected source has a newer successful or still-recent active replacement.

The independent `scripts/maintenance/heartbeat.py` monitor can run on existing
infrastructure. Every five minutes it checks the fixed maintenance workflow
allowlist in the three Lanrith repositories. It reserves a recovery on persistent
storage before requesting a main-branch evaluation. A lost response consumes
that reservation; repeated polls do not blindly dispatch again. It reports
disabled workflows, stale active runs and unresolved reservations. It requires
a dedicated App with Actions write and Contents read permissions, and refuses
an updater or reviewer App. Its allowlist contains no release or approval
workflow. Configure the notification host with
`LANRITH_HEARTBEAT_NOTIFICATION_HOST`; credentials are read from mounted files.
Cluster deployment and notification delivery must be validated separately.

Native macOS qualification selects the explicit standard `macos-15-intel` pool
and Python 3.12, avoiding the ARM pool selected by `macos-15` during its repeated
runner-allocation failures. The signed-download and real-terminal tests remain
required; GitHub documents this standard pool as free for public repositories.

Hosted-runner recovery accepts GitHub's exact capacity annotation only when the
macOS job ran no steps, its requested Intel or ARM label matches, no runner was
assigned, the workflow bytes match protected main and other jobs show no
independent failure. It archives the decision before rerunning that job
and its dependants, with at most three total attempts. A failed test or an
unexplained cancellation does not qualify. Download retries retain fixed error
categories, diagnostic length and digest without printing credential-bearing
URLs or response bodies.

Hosted Ubuntu tool installation selects only the runner's signed
`/etc/apt/sources.list.d/ubuntu.sources`, for both index refresh and installation.
Unused preinstalled vendor repositories cannot block CI, proposal, review or
consumer qualification. Three transport retries are allowed; missing Ubuntu
sources, failed refreshes and invalid signatures still fail the job. Workflow
checks reject unscoped installs and authentication bypasses. The frozen Debian
image sources are governed separately by their existing package policy.

Publication now archives an attested completion plan before closing remediation
issues. Older merged candidates qualify only when their exact changed inputs
remain in the published source, or their exact qualified component identities
and installed versions appear in the verified release inventory. The plan
includes the original candidate, approval and successful CI evidence. A higher
version alone is insufficient. Closure rechecks the immutable publication and
the unchanged issue body, then links the completion archive and its digest.

Cleanup records current nonexpired artifact count, bytes, oldest creation time
and active handoff bytes. These are observations of retained storage, not the
account's monthly bill. Existing retention and authenticated-archive requirements
still govern deletion.

Retained assessment always includes the latest stable release. A passing newer
release can explicitly supersede vulnerable older ones; their signed assessments
keep `result=fail`, their retirement reason and replacement version. An unsafe
latest release cannot retire itself. Incomplete scanner coverage remains blocking.

Qualification artifacts contain the flat public JSON and text reports in the output
directory. Workflow checks enforce that boundary, keeping collection independent
of the private VM and storage work directories and their access permissions.

## Networkd IPC on Debian 13

On 27 November 2026, Debian listed systemd `257.13-1~deb13u1` for trixie.
Its source retains the older sd-bus string-list reader used by networkd. The
broker policy limits runtime NTP-server and DNSSEC negative-trust-anchor
setters to root on both the manager and link interfaces. The compiled router
profile supplies those settings. Local accounts can still query link status.
[Debian systemd tracker](https://security-tracker.debian.org/tracker/source-package/systemd) · [Upstream advisory](https://github.com/systemd/systemd/security/advisories/GHSA-3jgj-3phh-hx5j) · [Shared library fix](https://github.com/systemd/systemd/commit/0d71d58da084a5548bcb762aa4b0fad9dc49fac9)

When Debian ships a trixie fix, qualify it with ordinary link status queries,
a networkd restart, and the unprivileged configuration checks in
`tests/native/network/networkd_native.py`. Other systemd components in the advisory require
their own package review.
