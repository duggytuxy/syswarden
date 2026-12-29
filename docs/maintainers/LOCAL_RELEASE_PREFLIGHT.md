# Local Release Preflight and Native Rehearsal

This procedure requires a complete local pre-push gate for every
repository-local check that can be reproduced safely before a GitHub push. It
also defines an optional hardware-dependent rehearsal of protected native
workflows. Neither phase replaces the required checks on the merged `main` SHA
or protected release acceptance.

For new releases, apply the November 4, 2026
[IVV policy](RELEASE_VALIDATION_POLICY.md) to every version transition. Required
native checks follow the reviewed change impact and supported claims. They do
not become optional because rehearsing an entire protected workflow is optional.
A separate full Qualification campaign is not a generation-change prerequisite.
Historical plans, evidence and literal workflow or environment identifiers below
retain their original meaning; they do not establish acceptance of a new release.

The current stable release is v4.10.4. Its
[publication record](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/releases/v4.10.4/README.md) records completed protected
Patch IVV and independent public asset verification. The sealed candidate
corrections below describe historical preparation boundaries. They do not
authorize changing the published tag, signed artifacts or original evidence.

## Authority boundary

The preflight and rehearsal phases are read-only with respect to GitHub and
release state. They must not create or update a remote branch, tag,
environment, deployment or Release. They may write only to ignored local
cache, evidence, package and test directories. The later push is a separate
post-preflight action governed by the release sequence below.

The workflow files in `.github/workflows/` remain authoritative. A gate may be
reported as reproduced only when it used the workflow's command, tool version,
working directory, environment and architecture. A translated command or
different tool is supplemental evidence, not a mirrored gate. GitHub service
controls and host-bound controls that the local runner cannot provide must be
listed explicitly as remote-only. They must never be reported as locally
passed.

Functional and race tests use `-count=1` to execute fresh results. Preserve the
shared Go compilation cache: the disabled cache is only the test-result cache.
File-heavy fixtures can generate large result-cache input logs, followed by
expensive filesystem validation after the test process has already exited.
Record the command wall time separately from the package duration printed by
Go. Keep all tests, race checks, vet and the existing job timeout in place.

## Entry conditions

Before starting:

1. Identify one full candidate commit SHA and verify its signature against the
   approved maintainer key.
2. Require exactly one recognized `Patch :`, `Minor :`, `Major :` or
   `Upgrade :` transition after the current reviewed release version. Any later
   candidate commits must form one linear, non-versioning chain, preserve every
   version target and keep `changelog.md` byte-for-byte identical, except for the
   sealed candidate correction described below. The release
   validator must trace that chain back to the exact transition. This generic
   chain contract validates v4.03.3 and later releases. Earlier immutable
   releases are revalidated from their published tag, asset and digest evidence,
   not replayed through the current release orchestrator.
3. Require a clean main repository worktree and a clean, explicit wiki
   checkout.
4. Confirm that no candidate tag or public Release exists.
5. Confirm the expected previous public tag and candidate version with
   `scripts/versioning.sh`.
6. Create fresh ignored cache and evidence directories bound to the candidate
   SHA. Never reuse a prior candidate's outputs.
7. Record the Go, Python, gosec, ShellCheck, Bubblewrap, nftables, package
   manager and container runtime versions before executing a gate.

Any failed entry condition stops the procedure without changing remote state.

## Sealed v4.10.3 change-record correction

The v4.10.3 change record may be completed once after reviewed commit
`703d767f3379056df52ac3f84307382ec9342b9a`. The policy in
`scripts/versionctl/candidate_changelog.go` binds that exact parent, the
unchanged version, the complete before and after SHA-256 digests, and the
unchanged historical suffix. It accepts only the subject
`Docs : complete the v4.10.3 correction record`, optionally followed by
GitHub's numeric squash-merge suffix. Different wording is rejected.

Commit validation accepts the prospective worktree at that parent or its
immediate, single-parent correction commit. It rejects an existing v4.10.3 tag,
changed committed bytes, another parent and replay after a later commit.
The release-chain validator can subsequently recognize that same correction,
including when verifying the eventual tag, without changing the original
Patch transition or authorizing another changelog update. Existing tag-to-HEAD,
review, signing and protected IVV requirements remain mandatory.

This is a reviewed content exception for one candidate, not a general
same-version changelog editing mechanism. If its exact parent is no longer the
integration base, stop and review the changed integration context.

## Sealed v4.10.4 change-record correction

The v4.10.4 candidate has a second exact change-record policy, independent of
the historical v4.10.3 policy. It permits only the immediate child of
`edf8b40a7bdd011ee788704ba30d8b355234e473` with the subject
`Fix : complete v4.10.4 security and mirror corrections`, optionally followed
by GitHub's numeric squash suffix. The policy binds the complete before and
after changelog hashes and the unchanged historical suffix. It records the
Go 1.26.9 security update and removal of the obsolete installation homepage
probe. Existing-tag refusal, version preservation, review and all release
gates still apply. Any further change requires a separately reviewed policy;
this does not grant general permission to edit candidate history.

### Sealed native-removal follow-up

A separate v4.10.4 policy permits only the immediate child of
`6ed6a52d021fc399bc18a4b913ae037c728a8ed1` with subject
`Fix : complete v4.10.4 native removal corrections`, optionally followed by
GitHub's numeric squash suffix. Its exact before and after changelog hashes
record the RHEL loader, durable retirement, generated feed and empty receipt
corrections. The entire historical suffix is unchanged. This narrowly bound
policy does not replace either earlier policy or permit replay on another
parent. Existing-tag refusal, unchanged version, review and fresh release
checks remain mandatory.

## Sealed v4.10.4 inactive configuration correction

The unpublished change record may be completed after reviewed commit
`9e82ceb01bd334795046c0c4c18b749d1447625e` with the exact subject
`Fix : retain inactive v4.10.4 configuration backups`, optionally followed by
GitHub's numeric squash suffix. Its separate policy binds that parent, unchanged
version, complete before and after digests, and unchanged historical suffix.
Earlier correction policies and published release records remain immutable.
This correction requires fresh reviewed signatures and native IVV.

Historical correction policies and release-specific replay remain bound to
[their original source](HISTORICAL_RELEASE_VERIFICATION.md). They do not
constitute validation of a new candidate.

## Workflow coverage ledger

Every workflow must be classified before a release PR is pushed. A local PASS
applies only to the controls listed in the local column. The remote-only column
remains mandatory on the exact GitHub candidate or merged SHA.

| Workflow | Mandatory or available local evidence | Remote-only evidence |
| --- | --- | --- |
| `auto-versioning.yml` | Version inspection, recognized transition validation and candidate-bound Act event | Actual `main` push identity and protected branch result |
| `security-audit.yml` | Hygiene, tests, race, vet, fuzz, lint, gosec, nosec debt, Gitleaks, Trivy, SBOM, bundle and isolated golden test | Exact Ubuntu AppArmor host proof when unavailable locally, SARIF upload, OIDC attestation and GitHub artifact identity |
| `package.yml` | Validators, reproducible AMD64 builds, three package files, metadata, inventory and checksums in the pinned build environment | Unique successful `main` run and immutable GitHub package artifact identity |
| `go-127-evaluation.yml` | Pinned Go 1.27 toolchain identity, functional, vet, race and dual JSON contract checks with candidate-bound evidence | GitHub runner identity and immutable evaluation artifact identity |
| `native-package-signing.yml` | Signature policy, two-phase bootstrap, signing-bundle, distinct-identity, family-secret isolation, offline-verifier and workflow contract tests | Protected signing environment, approved deployment, native RPM, APK and DEB signing keys, reviewed bootstrap evidence, policy promotion, signer image and immutable phase 2 signed evidence |
| `candidate-update-bundle.yml` | Candidate descriptor, exact inventory, signed updater-manifest and no-publication contract tests | Protected qualification environment, approved deployment, updater signing key, exact qualified native-signing artifact, GitHub attestation and immutable candidate artifact identity |
| `native-release-evidence.yml` | HA v2, native capability and performance evidence validators with candidate-bound manifest rehearsal | Exact protected `syswarden-release-qualification` environment, dedicated ephemeral AMD64 runner, four approved host-key variables, real pre-staged observations, GitHub attestation and immutable artifact identity |
| `scorecard-pr.yml` | Read-only reusable workflow contract tests | Hosted pull request analysis |
| `scorecard.yml` | Event routing, publisher permissions and required check contracts | GitHub repository posture, Scorecard service result and SARIF publication |
| `compliance.yml` | Workflow and policy contract tests | Plumber service execution, GitHub OIDC result and remote score publication |
| `qualification-continuity.yml` | Exact PR257 policy, original raw-proof revalidation, seven retained and four fresh performance metrics, source allocations, portable private-input digests and distinct runtime/tooling provenance | Owner-approved qualification environment, dedicated ephemeral AMD64 runner, exact reviewed input manifest, tooling-bound GitHub attestation and performance-only artifact; all other release gates remain mandatory |
| `release-ivv.yml`, `release-ivv-v4101.yml`, `release-ivv-v4102.yml`, `release-ivv-v4103.yml`, `release-ivv-v4104.yml` | Pinned private-proof integrity, selective continuity review, native publishing signatures, original binary bundle/SBOM, current updater and rejection tests | Exact owner-approved main producer, private ephemeral runner, GitHub attestation, unique immutable result and independent IVV consumers at all three publication boundaries |
| `release-qualification.yml` | Optional native lifecycle, kernel and evidence-schema rehearsal when matching hardware and inputs exist | Protected environment review, ephemeral runner identity, authoritative run and artifact IDs, hosted sealing and exact reuse of the protected candidate updater material |
| `release-manager.yml` | Static release gates, version and signature checks, asset inventory and non-mutating negative tests | Ruleset revalidation, protected dispatch, tag creation, production approval and public Release publication |

## Candidate-bound Act event

The tracked `.github/act/push.json` fixture is test-only and is never release
evidence. Before any Act invocation, generate and validate a fresh ignored event
that binds the reviewed base and exact candidate commit:

```bash
set -euo pipefail
umask 077

SW_REPO="$(git rev-parse --show-toplevel)"
SW_BASE="$(git -C "${SW_REPO}" rev-parse origin/main)"
SW_SHA="$(git -C "${SW_REPO}" rev-parse HEAD)"
SW_MESSAGE="$(git -C "${SW_REPO}" log -1 --format=%B "${SW_SHA}")"

test -d "${SW_REPO}/tmp"
test ! -L "${SW_REPO}/tmp"
[[ -O "${SW_REPO}/tmp" ]]
SW_RUN="$(mktemp -d "${SW_REPO}/tmp/local-release-preflight.XXXXXX")"
SW_EVENT="${SW_RUN}/push.json"

jq -n \
  --arg base "${SW_BASE}" \
  --arg sha "${SW_SHA}" \
  --arg message "${SW_MESSAGE}" \
  '{
    act: true,
    ref: "refs/heads/main",
    before: $base,
    after: $sha,
    repository: {
      default_branch: "main",
      full_name: "duggytuxy/syswarden",
      name: "syswarden",
      owner: {login: "duggytuxy"}
    },
    commits: [{id: $sha, message: $message}],
    head_commit: {id: $sha, message: $message}
  }' > "${SW_EVENT}"

jq -e \
  --arg base "${SW_BASE}" \
  --arg sha "${SW_SHA}" \
  '(.act == true) and
   (.ref == "refs/heads/main") and
   (.before == $base) and
   (.after == $sha) and
   (.repository.full_name == "duggytuxy/syswarden") and
   (.commits | length == 1) and
   (.commits[0].id == $sha) and
   (.head_commit.id == $sha)' \
  "${SW_EVENT}" >/dev/null
```

Run Act only from a disposable clone bound to the exact candidate. The bind is
required because Act's copy mode can omit the Git index and turn the clean-tree
gate into a false result. Keep the digest-pinned runner mapping from `.actrc`
and require Act to pull that content-addressed reference:

```bash
set -euo pipefail

SW_CLONE="${SW_RUN}/candidate"
git clone --no-hardlinks --local "${SW_REPO}" "${SW_CLONE}"
test "$(git -C "${SW_CLONE}" rev-parse HEAD)" = "${SW_SHA}"
test -z "$(git -C "${SW_CLONE}" status --porcelain=v1 --untracked-files=all)"

(
  cd "${SW_CLONE}"
  act push \
    --workflows .github/workflows/auto-versioning.yml \
    --eventpath "${SW_EVENT}" \
    --bind \
    --pull=true
)

test "$(git -C "${SW_CLONE}" rev-parse HEAD)" = "${SW_SHA}"
test -z "$(git -C "${SW_CLONE}" status --porcelain=v1 --untracked-files=all)"
```

Pass `--eventpath "${SW_EVENT}"` explicitly to every Act command. Never rely on
the event path from `.actrc` for candidate evidence. Never bind the maintainer's
primary worktree; only the disposable clean clone is an allowed Act workspace.

See [Plumber control coverage](PLUMBER_CONTROLS.md) for scanner pins, enabled
controls, publication boundaries and release-report size limits.

## Mandatory local pre-push gate

Run the following groups before every push that can affect a release PR.

### Source and version contract

- `git diff --check` and an exact clean-worktree check;
- signed-commit verification against the approved SSH allowed-signers file;
- versionctl tests and vet with `GOWORK=off`;
- candidate version inspection and recognized transition commit-message
  validation;
- secret scanning over both Git history and the checked-out candidate;
- validation that ignored private evidence and build outputs are not tracked.

### Go modules

For CLI, Core and TUI, run the normal tests, race tests and vet with Go 1.26.12,
`GOFLAGS=-mod=readonly`, the repository `go.work` file and the shared local
compilation cache. Use `-count=1` for fresh test results and at most two local
CPU workers by default. Run versionctl as its own module with `GOWORK=off`.

Build all three Linux binaries for AMD64 with the same PIE, linker, version and
reproducibility flags used by `build.ps1` and the Package workflow.

### Security workflow

Reproduce the Security Audit workflow with its pinned versions. Include all
of the following checks.

- Run gosec v2.31.0, including tests, for CLI, Core, TUI and versionctl.
- Check the reviewed nosec contract and the empty gosec baseline.
- Scan the history and candidate with Gitleaks.
- Validate the Trivy report and source SBOM.
- Run formatting, fuzz, lint and vulnerability checks.

Run the isolated nftables golden test in the pinned local sandbox. When an
Ubuntu 24.04 runner with the exact Bubblewrap package and AppArmor host policy
is available, also run the workflow's host AppArmor proof.

The golden test is mandatory before push. The AppArmor host proof may be marked
`REMOTE-ONLY` only when the local host cannot provide that exact Ubuntu kernel
and policy context. Act's sandbox shortcut is not an AppArmor proof. The remote
Security Audit check remains mandatory.

Do not make a baseline larger merely to obtain a green result. Fix production
findings. A test-only suppression is acceptable only when it names the exact
rule and documents the controlled fixture invariant on the same line.

For the permission calls reviewed with gosec v2.31.0, the bracketed mode
on each inline directive must match the operation and its literal argument.
The security gate tests also bind the exact statements and justifications
to their source paths, separately for product and test code. Review every
changed call before updating a fingerprint. Renumbering lines alone does
not require a new review. Keep rejection fixtures inside private directories.

Native helpers and dispatchers start at 0600. A completed write permits
0700 on the private executable or 0755 on the public APK commit hook.
Run `TestNativeExecutablePublication` for both successful and interrupted writes.

### Package workflow

Run the package, stage, repository-state and release validators with the exact
Package workflow environment. Build and validate the three candidate packages:
DEB amd64, RPM x86_64 and APK x86_64. Package
lifecycle execution is separate from the mandatory pre-push package build.
Complete the native checks selected by the IVV impact plan before claiming the
corresponding lifecycle supported. An optional protected-workflow rehearsal is
additional evidence and cannot replace a missing required native result.

No local package output is public release evidence. It is an unsigned preflight
artifact bound to the candidate SHA.

### Documentation

Run the documentation unit tests and `scripts/ci/validate_documentation.sh`
against the explicit wiki checkout. Preserve its truth report and wiki line
inventory.

Public documentation must remain English and ASCII. The reserved DSI term and
the maintainer identity must remain confined to the private DSI report.

## Optional hardware-dependent local prequalification rehearsal

After the complete pre-push gate is green, a maintainer may rehearse the
non-secret technical qualification shards against the same candidate SHA. This
rehearsal is optional and never authorizes a merge, lot closure, tag or Release.

Use the three candidate packages produced by the Package workflow mirror. The
protected qualification downloads the unique successful Package `main`
artifact. It does not rebuild packages.

Run AMD64 lifecycle tests only on native AMD64 hardware. The workflow forbids
emulation. If native AMD64 hardware is unavailable, do not claim complete local
qualification.

Local and protected evidence files are not byte-comparable. They contain
timestamps, workflow run IDs, artifact IDs, host context and temporary paths.
Compare reproducible package bytes only when both builds used the same pinned
environment. Compare evidence schemas, bindings, inventories and embedded
digests semantically. Protected evidence remains authoritative.

The rehearsal must record each job name, command, working directory,
environment, tool version, start time, end time, exit code and log SHA-256. It
must also record every produced file path, size and SHA-256. A missing log or
output makes the rehearsal incomplete.

The protected native-evidence run reuses the exact
`syswarden-release-qualification` environment and validates its single owner
reviewer, main-only deployment policy and disabled administrator bypass before
processing evidence. Define these four variables on that environment before
dispatching the run: `NODE02_SSH_HOST_KEY_SHA256`,
`NODE03_SSH_HOST_KEY_SHA256`, `NODE04_SSH_HOST_KEY_SHA256` and
`NODE05_SSH_HOST_KEY_SHA256`. Populate them from the independently approved
operator inventory. Do not hardcode their values in source, workflow inputs or
staged evidence.

## GitHub-only gates

The following controls cannot be replaced by a local run:

- branch protection, Code Owner review and last-push approval;
- required GitHub checks on the exact merged `main` SHA;
- the protected qualification environment and its reviewer;
- unique workflow run and attempt validation;
- ephemeral self-hosted runner registration and remote identity checks;
- GitHub-hosted sealing, OIDC attestation and protected signing secrets;
- immutable tag rules, production approval and public Release publication.

Local prequalification may provide supplemental readiness evidence. Only the
protected remote sequence may authorize a lot closure, tag or Release.

## Failure handling

If any local group fails:

1. preserve the failing log and its SHA-256;
2. fix only the demonstrated cause;
3. rerun the affected group;
4. rebuild and sign a linear candidate history with exactly one recognized
   version transition and only non-versioning follow-ups that preserve every
   version target and `changelog.md` byte-for-byte, except for the sealed
   candidate correction above;
5. rerun the complete mandatory pre-push gate on that exact clean commit
   because the candidate bytes and SHA changed;
6. push only the green commit, then request a fresh last-push review.

Never reuse a prior green result after a source, workflow, documentation or
wiki change.

## Release sequence

The maintainer may push the signed branch only after the complete mandatory
pre-push gate is green and every unavailable host-bound control is recorded as
remote-only. Push an amended candidate with `--force-with-lease`, never an
unchecked force update. The optional local prequalification rehearsal may run
when matching hardware is available, but it is not a condition for pushing.

After review and user-approved merge, require all main-push checks on the exact
merged SHA, then run the release-specific protected IVV acceptance. Compare
eligible package bytes and semantic evidence contracts with any local rehearsal,
never evidence file digests. Treat the protected result as authoritative within
its accepted scope. Preserve any historical workflow names used by that profile.

Initial native-key enrollment requires two protected signing phases. First,
merge the reviewed public keys under the non-publishing foundation policy and
run `bootstrap-qualification`. Review its explicitly non-release evidence.
Then merge a separate non-versioning policy promotion, rebuild packages from
the new exact `main` SHA and run `qualified-policy`. No bootstrap package or
observation may be reused. Official native campaigns and release qualification
consume only the phase 2 bundle and its provenance-selected key identities.

After independently reviewing that first phase 2 bundle, merge a distinct
non-versioning release-owner decision that changes only `publishing` from false
to true. This value makes the unchanged trust roots eligible for eventual
publication but does not create a tag, Release or public asset. Because the
decision changes the source SHA, rebuild the packages and repeat
`qualified-policy` for that exact commit. Do not approve the candidate update
workflow before this promotion and fresh signing proof are complete.

Before the NODE01 migration campaign, run the protected candidate update
workflow once for the exact untagged `main` SHA and the unique phase 2 native
signing artifact. It creates a signed, non-public qualification bundle without
creating a tag or Release. Download that immutable artifact for the offline
NODE01 campaign. The native-evidence workflow must resolve the same unique run
and artifact by ID, verify its GitHub attestation, descriptor, complete file
inventory, checksums and updater signature, and bind both NODE01 candidate
observations to it before accepting their evidence.

The signing preparation for v4.10.1 through v4.10.4 uses the existing qualified
native-key policy and protected environments. It accepts only `qualified-policy`; new
bootstrap qualification or recovery for these product versions is rejected.
The exact reviewed key-enrollment evidence remains v4.10.0, bound to its
original source, run, artifact ID, digest and foundation policy. Its expiry,
inventory and trust-root checks still apply. Current-version packages and
verification records must be produced afresh from the same exact merged
`main` SHA; v4.10.0 package evidence cannot be relabeled. The v4.10.0 profile
names identify the compatible evidence schemas, not the current product
version, which remains explicit in every package and provenance binding.

For v4.10.1 through v4.10.4, the candidate updater producer also requires identical
product and producer SHAs. The distinct-product path remains confined to the frozen
v4.10.0 plan. These signing workflows produce non-public preparation artifacts
only. Publication still requires a separately reviewed version-specific IVV plan,
the exact protected acceptance result and independent publisher checks.
Signing support does not authorize a tag or Release, and versions after v4.10.4
remain rejected until their signing scope is reviewed. The v4.10.2 Patch requires
fresh native acceptance for dual-generation WireGuard retirement, prevention
across update and reboot, interrupted removal and native package reinstall.
The original v4.10.1 tag, plan and evidence remain unchanged and cannot establish
v4.10.2 acceptance.

The v4.10.3 Patch requires fresh signed-package observations and protected IVV
for the actual installed v4.02.8 updater, refusal before native unpack,
recovery from official half-configured v4.10.2, retirement of the older
namespace claim, preservation of the generated VPN client, interrupted
migration and resume, encrypted transit and NAT after reboot, and native
purge followed by same-version reinstall. Include direct removal from the
half-configured v4.10.2 state before service migration: exact historical units,
staged recovery across the package-version boundary, historical rsyslog bridge,
preservation of customized artifacts and native removal retry. The
[historical removal regression](../technical/HISTORICAL_PACKAGE_REMOVAL.md)
must pass with the final signed product. Also exercise fresh installation and
reinstallation with valid independent OSINT HTTPS sources whose intersection
is below the publication minimum. Require successful package configuration,
an explicit warning, preservation of the attested Data-Shield snapshot and
unrelated firewall policy, and rejection of malformed sources. Explicit
refresh must still report insufficient corroboration, as specified in the
[OSINT lifecycle regression](../technical/OSINT_INSTALL_AVAILABILITY.md).
The unsigned
[native rehearsal](../technical/WIREGUARD_LEGACY_NATIVE_V4.10.3.md) supports
implementation review only. It cannot establish protected acceptance for the
merged signed product. Original v4.10.0, v4.10.1 and v4.10.2 tags, plans,
artifacts and acceptance records remain immutable and are not v4.10.3 verdicts.

The v4.10.4 Patch requires a separately reviewed IVV plan and fresh signed-package
observations for IPv6 connectivity and administrator access. Cover standard RPM
installation and upgrade from v4.10.2 with NetworkManager and an active firewalld
frontend, managed Router Advertisements with DHCPv6, SLAAC, router and address
lifetime renewal, firewall and feed reloads, and reboot. Verify existing and new
SSH sessions and unchanged administrator group membership and sudo policy.
Exercise independent product uninstall and native package removal paths,
including Debian remove and purge, while preserving unrelated rules. Measure the
changed IPv4 and IPv6 filtering path with fresh performance evidence. Signing
preparation alone does not accept these behaviors, establish an IVV verdict, or
authorize publication. Earlier release tags, plans and acceptance records remain
immutable.

After qualification succeeds, create the exact inspected candidate version
locally as an annotated SSH- or GPG-signed tag whose peeled commit is the exact
qualified `main` SHA. Verify the tag locally against the approved signer before
pushing only that tag reference.
The publisher rejects a lightweight tag, a tag that peels to another commit, or
a tag object whose signature GitHub does not report as valid.

A technical lot may close after its exact merged SHA passes the required
protected gates. Tagging and publication remain separate decisions and require
their own protected approvals.

## Release validation tracks

The [release validation policy](RELEASE_VALIDATION_POLICY.md), revised on November 4, 2026, requires **IVV** (Integration, Verification and Validation) for all release types, including `Upgrade` generation changes such as v5.00.0. Use `./scripts/versioning.sh release-track --repo . --tag <version>` to identify the original transition, including across corrective PRs. Version arithmetic and source lineage remain mandatory. Classification does not satisfy acceptance or authorize publication.

Every release still needs its own reviewed IVV plan, exact product and publication bindings, protected producer and independent publisher verification. An unknown profile must refuse publication; it cannot borrow an earlier release's report. Existing workflow/artifact identifiers and frozen historical records remain unchanged. The implementation of a new profile must be reviewed and validated before it can publish.

For v4.10.1, the historical [Patch IVV plan](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/qualification/INTERMEDIATE_ACCEPTANCE_V4.10.1.md) binds its signed product and original native observations. Its exact [historical protected producer](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/.github/workflows/release-ivv-v4101.yml) producer and verdict remain specific to that release. The November 4 decision does not rewrite that evidence or turn an old qualification report into a v5 validation result.

For v4.10.3, use the separately reviewed
[Patch IVV plan](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/qualification/INTERMEDIATE_ACCEPTANCE_V4.10.3.md) and
[historical protected producer](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/.github/workflows/release-ivv-v4103.yml). The fresh signed-product campaign includes the actual
historical updater, official half-configured recovery, original VPN client
preservation, optional-feed recovery and real filesystem device renumbering.
The producer verifies all 798 complementary native files, four independent
removal archives with 576 packet outcomes and final baseline restoration with
147 checks. CLI uninstall, APT remove, APT purge and deferred purge after an
administrator edit require separate evidence and completed reboots. Its exact
protected acceptance is required before tagging. Previous IVV verdicts remain
unchanged.
