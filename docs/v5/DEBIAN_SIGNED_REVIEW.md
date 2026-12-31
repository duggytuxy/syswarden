# Review two Debian maintenance decisions offline

Use the [Debian comparison](DEBIAN_MIGRATION_REVIEW.md) with an independent
reviewer when one attempt was interrupted and a later attempt repeated the
upgrade. The first approval ends after the first restore. A repeat requires
a new decision that identifies the observed restore. A reviewer can attest
to the retained decisions but cannot issue either decision through this tool.
The [v3 procedure](#compare-a-separately-approved-baseline) adds a separate
hardening and recovery baseline to the v2 checks below.

## Assemble the private copy

Prepare the [43 original files](DEBIAN_MIGRATION_REVIEW.md#keep-the-evidence-together)
and the approved mirror, support directory and candidate repository. Preserve
original evidence outside the checkout. Use a separate mode 0700 directory
with 47 single-link files owned by the reviewer, each mode 0400 or 0600.
Keep the original v1 campaign intact. A new v2 campaign uses the same fields
with `schema` set to `syswarden.migration-review.v2` and an additional
`repeat_approval_sha256`. Keep its digest under separate custody.

| Additional file | Verification |
| --- | --- |
| `repeat-approval.bin` | Exact second decision, bound to the restored stage |
| `review-seal.json` | Canonical review document, at most 1,024 bytes |
| `review-seal.sig` | Detached 64-byte Ed25519 signature |
| `reviewer.der` | 44-byte Ed25519 SubjectPublicKeyInfo matching an independently trusted SHA-256 pin |

Compare the full original DEB against the
[public release record](../releases/v4.10.4/PUBLIC_RELEASE_VERIFICATION.json).
It must be 17,015,594 bytes with SHA-256
`228c19d73a9191fc01942c741eb6d6bfb1a90381d096f2fb6d18af8988777cdf`.
Only that archive gets the historical shared-directory and fourth-hook
exceptions. Neither exception establishes ownership of a shared directory.
The full candidate must identify `syswarden` version `5.00.0` for `amd64`,
with the catalog, three executables and the three expected control hooks.
Keep independent native signature verification and installed behavior checks.

Plain UTF-8 logs and configuration exports may contain tabs and LF or CRLF
line breaks. Preserve rejected bytes for review. The lexical screen includes
common escaped spellings of retired reporting settings. It cannot infer
network behavior or interpret arbitrary nested encodings.

## Check the decisions and seal

Both `approval.bin` and `repeat-approval.bin` contain UTF-8 JSON. Hash the
exact original bytes. The first hash goes in `history.approval_sha256`.
Use the following fields and no additional fields.

| Field | Required value |
| --- | --- |
| `schema`, `profile` | `syswarden.deb-maintenance-review.v1`, `DEB-13` |
| `host_sha256`, `baseline_sha256`, `source_sha256`, `package_sha256`, `backup_sha256` | Same machine, baseline, original DEB, selected DEB and backup throughout |
| `maintenance_authorized`, `reboot_authorized`, `restore_authorized` | Boolean true for all three |
| `approved_unix_ms`, `expires_unix_ms` | Integer Unix milliseconds with exclusive expiry |
| `scope` | First `interruption-and-recovery`, then `repeat-after-restore` |
| `restored_sha256` | Second decision only, the first restored observation's evidence digest |

The first start must equal the history approval time and cover the
interrupted attempt through the observed restore. The repeat starts at or
after the first expiry and strictly before the repeat observation window.
It must cover the final restore. Compare each decision with its original
operator authorization independently. The signature authenticates the
reviewer's comparison. The two decision files are records of consent.

Check the [seal format](../../scripts/ci/v5_migration_seal.py) and
[synthetic example](../../scripts/ci/v5_migration_seal_test.py). The Ed25519
message contains the ASCII domain `syswarden.migration-review-seal.v1`,
one zero byte and the exact canonical JSON. The seal binds the campaign,
binding, channel, commit, reviewer key and final observation. Review must
follow the last observation while the channel is current. The seal is valid
for at most 24 hours. Both channel and seal must remain current through the
last read. Obtain the current reviewer pin, revocations and trusted time
independently. Never use an updater key or derive trust from the supplied DER.

## Verify the first observation

Use the [trusted input setup](DEBIAN_MIGRATION_REVIEW.md#decide-whether-the-inputs-are-trustworthy)
and an approved reviewer pin. Pass one `--revoked-key-sha256` per revoked pin
from the current independent list. The example assumes an empty list.

```bash
python3 -B scripts/ci/v5_migration_review.py \
  --repository "${CANDIDATE_REPO:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --origin "${MIRROR:?}" \
  --evidence "${MIGRATION_RECORDS:?}" --evidence-sha256 "${EVIDENCE_SHA256:?}" \
  --commit "${SOURCE_COMMIT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --channel-sha256 "${CHANNEL_SHA256:?}" --first \
  --trusted-key-sha256 "${REVIEWER_KEY_SHA256:?}"
```

For later observations replace `--first` with `--previous` and the absolute
checkpoint directory plus `--previous-sha256` and its trusted digest.
Recover a missing checkpoint before retrying. Renewed channels require a
new seal. A failure produces no report. Retain the originals and investigate.

Require `syswarden.migration-comparison.v2`, `review_signature_verified`
set to true and `reviewed_approvals` equal to 2. Compare the returned
commit and digests with independent pins. The v1 reader remains available
for historical comparison without reviewer trust. It cannot satisfy a v2
request. Neither result authorizes a host change or publication.

## Compare a separately approved baseline

Use v3 for a Debian 13 rehearsal that must preserve existing system hardening,
the independent administrative route and SSH policy. This profile covers
an [undeclared or disabled SSH choice](SSH_SELECTION.md) and disabled
[hybrid policy selection](SSH_HYBRID_REVIEW.md). The reader requires unchanged
policy exports, including stronger platform defaults. A deliberate change, an
exception or a missing observation requires separate review. Never change
the system to match a failed comparison.

1. Before maintenance, independently approve the exact private `baseline.bin`
   bytes, including the backup image digest. Retain the SHA-256 pin under
   separate custody from the reviewer key and campaign. Verify the actual
   image, complete restore procedure and recovery access independently.
   Keep the image, credentials and private keys outside the review directory.
2. Collect the records below in a fresh private directory. Preserve the
   original v1 and v2 records unchanged. Use the same ownership and mode
   requirements as v2. Require exactly 104 files, or 122 for the
   [unrelated package and configuration comparison](#check-unrelated-packages-and-configuration).
   New JSON documents are
   UTF-8 objects of at most 128 KiB with exact keys. Other new files are
   nonempty and at most 1 MiB each. Use lowercase SHA-256 of exact bytes.
3. Keep the two decision formats and time limits above. Use campaign schema
   `syswarden.migration-review.v3` and add `access_sha256`, an object mapping
   each of the [eight stage names](DEBIAN_MIGRATION_REVIEW.md#read-the-sequence)
   to its `<stage>.access` digest. Obtain independent approval for this
   campaign and a fresh reviewer seal over its digest and exact candidate.
4. Run the signed command above with the additional argument
   `--baseline-sha256 "${BASELINE_SHA256:?}"`. Require both independent pins,
   the signed review checks and schema `syswarden.migration-comparison.v3`.
   Check for nine access comparisons, two cold restore comparisons and the
   interrupted attempt. Do not retry with a weaker profile on refusal.

### Compare the administrator selection

For a separate administrator check, add both values in one option to
the v3 command above. Get the choice and the SHA-256 of the effective
SSH policy export independently of the submitted campaign.

~~~sh
--ssh-expectation undeclared "${EXPECTED_SSH_POLICY_SHA256:?}"
~~~

Use `disabled` instead of `undeclared` only for an explicitly disabled
selection. Two choices may produce identical effective settings. The reader
requires both the exact choice and the export digest to match the separately
approved baseline, then compares it with all nine access records, including
the interruption and both cold returns. A missing value, repeated option,
mismatch or older profile produces no comparison. Omitting the option keeps
the existing review behavior. Record the invocation privately because the
result intentionally omits the administrator pins. The check neither changes
SSH settings nor verifies a live login or negotiated algorithms.

### Compare the approved configuration transition

To compare the product configuration with a separately approved conversion,
add this option to a signed v3 or paired build review. Obtain the two exact
export digests from the original configuration and the independently
reviewed staged conversion. Keep them private and distinct.

```sh
--configuration-expectation "${V4_CONFIG_SHA256:?}" "${V5_CONFIG_SHA256:?}"
```

Require `configuration_exports_compared` equal to 7. The first digest
must match the initial state and both cold restores. The second must match
recovery, reload, reboot and the repeat upgrade. The interrupted stage
remains unknown. A new review seal over four identical but unexpected v5
exports still fails this comparison. Preserve the originals and investigate
the conversion before retrying. Matching bytes cannot establish effective
policy or prove a native rollback.

### Check unrelated packages and configuration

The usual signed v3 comparison requires the unrelated package and
configuration digest fields to agree across the baseline and history.
For a rehearsal that requires the original exports, record their two
SHA-256 values independently before maintenance and add this option once.

```sh
--unrelated-expectation "${UNRELATED_PACKAGES_SHA256:?}" "${UNRELATED_CONFIG_SHA256:?}"
```

Keep the command and its inputs private. Supply the package inventory pin
first and the administrator configuration pin second. Each must match its
own field in the independently approved baseline. This option works with
both the SSH and recovery expectations. Keep the existing campaign, seals
and historical records unchanged.

Collect a separate, reproducible export of each inventory at preflight and
at all eight stages, including the interruption and both cold returns. Set
the scope in advance so that it excludes the product being migrated. Keep
secrets and changing session metadata out of the exports. Retain all 18
originals as `<stage>.unrelated_packages` and `<stage>.unrelated_config` in
the same private copy. Each file must be nonempty and at most 1 MiB. Never
reconstruct a missing observation by copying an earlier export.

Require `unrelated_exports_compared` equal to 18 in the v3 result. An
absent count means the additional comparison did not run. Missing records,
byte changes, links, unexpected files or replacement during review prevent
a result. Investigate any discrepancy before repeating the rehearsal.
The comparison cannot establish when or how an export was collected or
whether unrelated services kept working. Check effective behavior and
restoration independently on the installed host.

### Compare the recovery route at every stage

To compare the complete administrator access inventory, add these three
options together to the signed v3 command. Obtain the six digests and
selection through the independent baseline review before maintenance.
Keep them private. Use `disabled` instead of `undeclared` only when the
operator explicitly disabled the optional SSH policy.

```sh
--ssh-expectation undeclared "${EXPECTED_SSH_POLICY_SHA256:?}" \
--recovery-expectation "${IMAGE_SHA256:?}" "${ROUTE_SHA256:?}" \
--access-inventory "${HARDENING_SHA256:?}" "${SSH_KEYS_SHA256:?}" "${SSH_TRUST_SHA256:?}"
```

In addition to the existing access exports, retain `<stage>.route` at
preflight and all eight observations. Independently collect the same
reproducible route description as `route.bin` without secrets or variable
session fields. Each original must be nonempty, at most 1 MiB and match
the approved digest. Never fill gaps by copying a previous observation.

Require `route_exports_compared` equal to 9, including the interruption
and both cold returns. The additional pins bind the effective hardening,
public key inventory and trust inventory to the independently reviewed
baseline. A missing record, changed route, repeated argument or replaced
file stops review. The unrelated inventory option remains independent.
Existing signed records keep their original meaning. This comparison
cannot establish who collected the exports or prove live recovery access.
Verify fresh access and effective controls on the restored system separately.

### Prepare the baseline and recovery records

The [synthetic example](../../scripts/ci/v5_migration_review_test.py) in
`prepare_continuity` shows the exact object shapes. Four of the original
47 filenames now require structured JSON. Keep their digest fields in
the campaign and history. The [reader](../../scripts/ci/v5_migration_continuity.py)
also checks 57 additional files.

| File | Required contents |
| --- | --- |
| `baseline.bin` | Schema `syswarden.deb-hardening.v1`, profile `DEB-13`, platform `linux/amd64`, `host_sha256`, `source_sha256` for the published DEB, initial `config_sha256`, `unrelated_packages_sha256`, `unrelated_config_sha256`, `image_sha256`, `route_sha256`, the four export digests and three selection fields below |
| `backup-manifest.bin` | Schema `syswarden.deb-backup.v1` with `host_sha256`, `baseline_sha256`, `source_sha256`, `config_sha256` and `image_sha256` matching the original state |
| `restore.bin` | Schema `syswarden.deb-restore-test.v1` with the same five digests, the manifest's `backup_sha256`, history times `backup_verified_unix_ms` and `restore_verified_unix_ms`, and `restore_verified` set to true |
| `ssh.bin` | Preflight access receipt as described below |
| `route.bin` | Approved private description of the independent administrative route |
| `initial.config`, `restored.config`, `final_restore.config` | Exact original v4 configuration export at each observation. Preserve historical settings byte for byte. |

### Compare each access observation

Use `preflight` and all eight stages, including `interrupted`. Retain
`<stage>.hardening`, `<stage>.ssh_policy`, `<stage>.ssh_keys` and
`<stage>.ssh_trust` at each observation. Record the effective hardening
controls, effective SSH policy, public key inventory and trust inventory
using reproducible exports. Each file must match its own baseline digest
named with the same suffix plus `_sha256`. Keep timestamps and session data
in separate records. Reject drift even if the later restore matches.

Use `ssh.bin` for preflight and `<stage>.access` for each history stage.
Every receipt uses schema `syswarden.deb-access.v1` with `stage`,
`host_sha256`, `baseline_sha256`, `route_sha256`, `boot_sha256`,
`verified_unix_ms`, `session_sha256`, the three selection fields and
both `independent` and `fresh_authenticated` set to true. Require a distinct
original `<stage>.session` record for each receipt. Never substitute a
firewall check, another session or a decision. Preflight uses the initial
boot and the exact history SSH verification time. Each later receipt adds
the stage log's `evidence_sha256` and must match its boot and inclusive
time window. Both restored stages also require `restored_image_sha256`.

The baseline and every receipt require `ssh_hardening` and `hybrid_policy`
set to `disabled`. Set `ssh_selection_declared` to false for an absent choice
or true for explicitly disabled SSH hardening. Keep it unchanged throughout.
These are comparison fields. They introduce no TOML option or SSH consent.

Retain every failed attempt privately. If the inventory or a file changes
during review, recover a complete copy from trusted originals, keep it
unchanged and repeat the check. The reader compares bytes and recorded claims.
It cannot establish independent collection, atomic capture, actual backup
usability, fresh authentication, negotiated algorithms or installed behavior.
Verify these separately before any native or release decision.

## Bind paired builds to the signed migration

Use this profile for a new Debian 13 comparison when both the selected
upgrade and its complete package set need a rebuild check. Preserve all
v4 packages, historical campaigns and seals unchanged. Keep v4 maintenance
in place until the supported transition is accepted.

1. Prepare the [paired mirror inputs](PACKAGE_ORIGIN_REHEARSAL.md#compare-the-mirror-with-two-builds)
   for the exact candidate and its single parent. Review both PIE exports
   and both static APK exports independently. Every recorded build time,
   including each repeat, must precede the first maintenance approval.
   Keep the four directories outside the migration evidence directory.
2. Collect all v3 records, including the nine extra route files and 18
   unrelated inventory files, for a total of 131. Require every independent
   selection and digest below. Use a fresh campaign with the v3 fields,
   schema `syswarden.deb-rebuild-review.v1` and one extra object `rebuilds`.
   Use exactly the following keys in that object.

   | Key | Required value |
   | --- | --- |
   | `base` | Exact parent commit also supplied as `BUILD_BASE` |
   | `content_sha256`, `changes_sha256` | Exact digests from the independently checked [source comparison](SOURCE_REVIEW.md) |
   | `pie`, `static-apk` | Each has just `plan_sha256` and `rebuild_plan_sha256` for the two original `builds.json` files in order |

3. Check all six digests for distinct roles. Obtain a fresh seal over the
   campaign digest, commit, binding and channel. Trust the reviewer, pins
   and revocation list independently. Keep private arguments and results
   on a protected runner. This example assumes an authorized first channel,
   no revoked pins and an undeclared SSH selection. For a renewal replace
   `--first` with both checkpoint options above. Pass each current revocation
   and use `disabled` only for an explicitly disabled selection.

```bash
python3 -B scripts/ci/v5_migration_review.py \
  --repository "${CANDIDATE_REPO:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --origin "${MIRROR:?}" \
  --evidence "${MIGRATION_RECORDS:?}" --evidence-sha256 "${EVIDENCE_SHA256:?}" \
  --commit "${SOURCE_COMMIT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --channel-sha256 "${CHANNEL_SHA256:?}" --first \
  --trusted-key-sha256 "${REVIEWER_KEY_SHA256:?}" --baseline-sha256 "${BASELINE_SHA256:?}" \
  --ssh-expectation undeclared "${EXPECTED_SSH_POLICY_SHA256:?}" \
  --recovery-expectation "${IMAGE_SHA256:?}" "${ROUTE_SHA256:?}" \
  --access-inventory "${HARDENING_SHA256:?}" "${SSH_KEYS_SHA256:?}" "${SSH_TRUST_SHA256:?}" \
  --unrelated-expectation "${UNRELATED_PACKAGES_SHA256:?}" "${UNRELATED_CONFIG_SHA256:?}" \
  --build-base "${BUILD_BASE:?}" \
  --pie-builds "${PIE_EXPORT:?}" "${PIE_SHA256:?}" "${PIE_REBUILD:?}" "${PIE_REBUILD_SHA256:?}" \
  --apk-builds "${APK_EXPORT:?}" "${APK_SHA256:?}" "${APK_REBUILD:?}" "${APK_REBUILD_SHA256:?}"
```

Require exit zero, schema `syswarden.deb-rebuild-comparison.v1` and the
signed continuity results above, including both restores and the interrupted
attempt. Under `rebuilds`, check the source impact, six matching binary
pairs and 18 archive comparisons, six per format across both identities.
The reader rechecks all 18 exported executables after the history review.
Review `migration_matches` by profile and executable. Any missing input,
changed export, revoked reviewer or expired review stops the comparison.
Keep all originals privately and investigate before retrying.

This offline check cannot establish actual build time or independence,
native signature validity, installed behavior, rollback success or live
origin availability. Complete those checks and protected IVV separately
before publication. Historical commands keep their existing scope.

## Reproduce the component checks

```bash
GOMAXPROCS=2 python3 -B -m unittest scripts/ci/{v5_deb_identity,v5_migration_review,v5_rpm_review,retired_reporting_inventory}_test.py
GOMAXPROCS=1 python3 -B -m unittest scripts/ci/v5_migration_rebuild_test.py
GOMAXPROCS=2 go test -p=1 -count=1 -race ./src/core/syswarden-core/response ./src/core/syswarden-cli/pkg/firewall
```

The [firewalld checks](FIREWALL_ZONE_RECHECK.md) and
[live inventory checks](ENFORCEMENT_HEALTH.md#local-runtime-claims)
have independent acceptance criteria. A retained migration snapshot cannot
establish present packet filtering.

## Remaining acceptance

| Issue | Component result | Outstanding work |
| --- | --- | --- |
| #221 | The paired review checks the direct parent and recomputes source content and change digests. | Confirm continuity of the LTS line on the published release and run release IVV. |
| #222 | The report separates source impact and compared components from outstanding native and release decisions. | Review funding, outstanding work packages and milestone acceptance separately. |
| #223 | An independent reviewer key must differ from every updater root. The reader grants no runtime authority. | Review deployment boundaries, custody, recovery and the complete threat model. |
| #224 | Versioned campaign and result schemas prevent silent fallback to an unsigned review. | Test other producers and consumers against the original records. |
| #230 | Separate maintenance decisions cover recovery and repeat. Ordinary response review rejects changed inputs. | Exercise real operator decisions, interruption, rollback and safe retries on installed systems. |
| #232 | An Ed25519 seal binds the campaign to its channel. Response review checks the capsule and trust data again. | Qualify independent capsule production, key rotation and verifier distribution. |
| #235 | The paired review requires both restore records and all nine route and unrelated inventory observations. | Execute native upgrades, recovery, both restores and all removal paths. |
| #236 | The signed campaign binds four pre-approval build plans to six archives and the historical comparison. | Complete the selected IVV matrix, protected acceptance and public asset verification. |
| #252 | The paired comparison screens both executable profiles alongside logs and migrated configuration. | Check installed migration, runtime, network and removal behavior. |
| #264 | The paired review requires the same baseline patch across the approved source, headers and both build pairs. | Compare eligible toolchains across the full performance, compatibility, security and native matrix before adoption. |
| #265 | V3 checks an independently pinned Debian 13 baseline against nine hardening and administrative access observations. | Reproduce the approved native baseline, exercise recovery access and verify the restored installation. |
| #266 | The paired reader holds discovery, checkpoint and mirror observations through the history comparison. | Test the public origin, continuity, availability and recovery at cutover. |
| #267 | The paired command is exercised with synthetic private inputs and redacted output. | Update canonical guidance, wiki and stable references after verified publication. |
| #337 | The reader rechecks private single-link files and rejects session reuse across stages and evidence roles. | Exercise distinct unprivileged identities across deployed systems, mounts and restarts. |
| #376 | The CLI rechecks every interface in the selected firewalld zone through reconciliation. | Verify native container traffic, reload, reboot and preservation of administrator policy. |
| #451 | Failed inventory reads degrade diagnostics. Live collection rejects stale, late and expired claims. | Verify real packet outcomes, independent services, authorized repair and post-reboot behavior. |
| #454 | V3 requires unchanged SSH selection, effective policy, public key and trust exports while optional hybrid policy stays disabled. | Test actual client and server capabilities, negotiations, separate authentication results and native policy preservation. |

## Compare independent recovery inputs

For signed v3 comparisons, add `--recovery-expectation IMAGE_SHA256 ROUTE_SHA256`
to require both the separately recorded backup image digest and the approved
independent access route digest. Keep that order. Obtain these values through
the original review channel. Copying them from the campaign under review
defeats the independent comparison. Keep the arguments on a private review
runner with protected process listings and history.

The two digests must be distinct. Both must match the signed baseline before
the backup, restore and access records can pass. This option composes with
`--ssh-expectation` and requires both baseline and trusted reviewer pins.
Without these optional comparisons the existing review profiles retain their
original meaning. The comparison never boots an image, negotiates SSH or
issues a native acceptance decision.

Provide each path and pin exactly once. Repeating even an identical scalar
value is ambiguous and stops the command before the comparison. Multiple
`--revoked-key-sha256` options still provide a revocation list. No image or
route digest is returned on success or failure.

### Compare a private recovery image

To check the retained backup itself, add the following pair of options to
the signed v3 or paired build command. Supply the recovery expectation only
once. Use the independent image and route digests described above.

```sh
--recovery-expectation "${IMAGE_SHA256:?}" "${ROUTE_SHA256:?}" \
--recovery-image "${PRIVATE_RECOVERY_IMAGE:?}"
```

Use an absolute path to a separate private copy outside the review
directory. Preserve the original backup. The copy must be a nonempty
regular file no larger than 64 GiB, owned by the reviewer with mode 0400
or 0600 and one link. Keep it in a separate, quiescent directory owned by
the reviewer with mode 0700. Exclude symbolic links throughout the path.

The reader hashes the complete file in chunks of at most 1 MiB and checks
its identity again at the end. Require `recovery_image_compared` to be true.
A missing field means the image bytes were outside this comparison. On
failure preserve the copy and original records, then recover a trusted copy
before retrying. The reader never mounts or unpacks the image. Verify actual
restoration, access and effective hardening separately.

### Check the separate rollback files

Before a signed v3 or paired rehearsal, ask the recovery operator to supply
a separate directory for the original package and the records needed to
compare a rollback. Use a private absolute path, mode 0700, with exactly
these four regular files owned by the reviewer, mode 0400 or 0600.

| Name | Compare against |
| --- | --- |
| `syswarden_4.10.4_amd64.deb` | Original DEB from the signed history and published predecessor identity |
| `initial.config` | Independently approved original configuration |
| `route.bin` | Independently approved recovery route |
| `backup-manifest.bin` | Signed backup reference checked against the baseline and image |

Add the following options once to the signed comparison. Keep the image
outside this directory and the retained campaign. Obtain the expected
digests through a separate trusted channel.

```bash
--recovery-expectation "${IMAGE_SHA256:?}" "${ROUTE_SHA256:?}" \
--recovery-image "${PRIVATE_RECOVERY_IMAGE:?}" \
--configuration-expectation "${V4_SHA256:?}" "${V5_SHA256:?}" \
--rollback-directory "${ROLLBACK_DIRECTORY:?}"
```

Check for `rollback_files_compared` equal to 4, `recovery_image_compared`
equal to true and `configuration_exports_compared` equal to 7. Missing
fields indicate missing comparisons. On any mismatch, stop and retain the
originals. The reader rejects linked originals, extra files and changes it
observes during review. Distinct inodes do not prove independent storage.
Test access to the recovery medium and actual restoration separately.

### Compare both cold restore exports

After an authorized rehearsal, keep separate private exports from the
first cold restore and the final one following the repeat upgrade.
Use the signed v3 or paired build review with the four rollback files,
recovery image and configuration pins above. Include the independent
SSH selection, access inventory and unrelated package and configuration
expectations. Add this option once, with the first return followed by
the final return.

```sh
--restore-exports "${FIRST_RESTORE:?}" "${FINAL_RESTORE:?}"
```

Each path must be absolute and point to a separate private 0700 directory
with exactly eleven reviewer-owned regular files, mode 0400 or 0600,
without links. Preserve originals. Use fresh captures at both restores,
without substituting the original campaign or backup for a missing export.

| Files in each directory | Expected bytes |
| --- | --- |
| `syswarden_4.10.4_amd64.deb` | Exact predecessor package recovered from the backup |
| `config.bin`, `route.bin` | Approved original configuration and independent access route |
| `hardening.bin`, `ssh-policy.bin`, `ssh-keys.bin`, `ssh-trust.bin` | Approved hardening and administrator access exports, excluding private keys |
| `unrelated-packages.bin`, `unrelated-config.bin` | Original unrelated package and configuration inventories |
| `access.bin`, `session.bin` | Exact access receipt and session evidence for this restore |

Use the same export formats and limits as the signed records. The
receipt must match `restored.access` or `final_restore.access` in order.
The signed observations bind each receipt to a distinct boot and session
and to the approved image. Exchanging the two receipts, reusing an
earlier session or omitting files stops the comparison.

Require `cold_restore_files_compared` equal to 22 in addition to the
rollback results above. Keep the interrupted observation separate and
preserve both exports on failure. The comparison cannot verify collection
on the intended host, storage independence, successful authentication
or effective policy. Check each of those during the native exercise.

### Compare the interrupted upgrade and four v5 observations

Keep both cold restore exports and all their prerequisites. Add these
five absolute directory paths in order to the same signed command.

```sh
--upgrade-exports "${INTERRUPTED:?}" "${RECOVERED:?}" "${RELOADED:?}" "${REBOOTED:?}" "${REPEATED:?}"
```

Use the private directory and file permissions above. Capture a new
export at each observation. Each directory must contain these ten files.

- Use `stage.log` for the exact log bound to that signed observation.
- Supply `access.bin` and `session.bin` for that stage and boot.
- Preserve `route.bin`, `hardening.bin`, `ssh-policy.bin`, `ssh-keys.bin`,
  `ssh-trust.bin`, `unrelated-packages.bin` and `unrelated-config.bin`
  using the same formats as the cold restores.

The interrupted attempt has **only** those ten files. Its installed
version and configuration remain unknown. At recovery, reload, reboot
and repeat, also supply `config.bin` and the installed `syswarden-cli`,
`syswarden-core` and `syswarden-tui` from `/opt/syswarden/bin/`. Preserve
their exact bytes. The reader compares the binaries with the reviewed
DEB payload and the configuration with the approved conversion.

Require `upgrade_files_compared` equal to 66, the 22 cold restore file
comparisons and the interrupted status. Missing stages, changed controls
or a substituted session stop the review. Retain the original captures
and investigate before retrying. These comparisons cannot prove where
the files came from, which processes ran or whether access survived.
Verify those facts and the effective hardening on the native system.

### Compare the preflight and initial system

With the five upgrade exports and both cold returns, add
`--baseline-exports "${PREFLIGHT:?}" "${INITIAL:?}"`. Use the same private
permissions and collect both directories separately before the upgrade.
Keep the preflight session distinct from the initial session even when
both came from the same boot.

During preflight capture the seven route, policy and unrelated inventory
files listed above, `access.bin` matching the signed history's `ssh.bin`
and the matching `session.bin`. Supply only those nine files. In the
initial directory collect the same nine roles for the initial observation
plus the original DEB and `config.bin` as for a cold return. Require
`baseline_files_compared` equal to 20. A missing or changed observation
stops comparison. Independently reproduce the approved hardening and
exercise access on the actual systems before relying on these exports.

### Check package status at each known installation

Add `--package-status "${STATUS_DIRECTORY:?}"` to the complete upgrade
and cold return comparison. Use a separate private directory with
eight original `<stage>.log` files matching the signed observations.
At each stage except `interrupted`, also retain `<stage>.status` with
the exact standard output of this read-only query on the observed
system. Stop on query failure and preserve all attempts privately.

```sh
LC_ALL=C dpkg-query --show --showformat='${Package}\t${Version}\t${Architecture}\t${Status}\n' syswarden
```

This rehearsal covers the full AMD64 package in the `install ok installed`
state only. Each version must match its stage, including the first and
last returns. Keep holds and other administrative choices intact if the
system is outside this profile. An interrupted attempt has no assumed
version. Preserve any diagnostics from that stage outside this directory.
Require `package_statuses_compared` equal to 7. The reader checks the
exports against signed history. The extra files are outside the campaign
seal. Verify their origin, native package state, services and effective
protection independently. Test uninstall, remove, purge and reinstall
as separate operations.

### Compare program ownership and the original installation

With the complete package status comparison add
`--package-owners "${OWNERS_DIRECTORY:?}"`. Use a separate absolute
0700 directory with reviewer-owned 0400 or 0600 regular files, each
without links. Preserve a new copy of each signed `<stage>.log`.
For each known installation capture `<stage>.owners` from the exact
standard output of this read-only query on the observed system.

```sh
LC_ALL=C dpkg-query --search /opt/syswarden/bin/syswarden-cli \
  /opt/syswarden/bin/syswarden-core /opt/syswarden/bin/syswarden-tui || exit 1
```

Require exactly one ownership record per path in query order for the full
package. Preserve diagnostics, diversions and multiple owners privately
for review. Do not repair or remove files to satisfy the comparison.
At `initial`, `restored` and `final_restore` also retain each installed
program as `<stage>.syswarden-cli`, `<stage>.syswarden-core` and
`<stage>.syswarden-tui`. The reader compares these bytes against the
programs decoded from the complete pinned original DEB. It uses the four
upgrade exports for the corresponding v5 programs. Keep only the log
for the interruption. Require `package_owners_compared` equal to 21
and `original_binaries_compared` equal to 9.

These are separate exports outside the seal. Verify the collection,
running processes, metadata and effective protection independently.
Matching package records grant no authority to alter administrator files.

### Reproduce a Debian package baseline

Add `--debian-inventory` to a comparison with `--baseline-exports`, the
upgrade exports and both cold returns. Select this format before recording
and signing the unrelated package inventory. Keep all existing evidence
unchanged. For this profile use the same read-only query at preflight and
all eight stages. Capture the full output privately and stop on failure.

```sh
LC_ALL=C dpkg-query --show --showformat='${Package}\t${Version}\t${Architecture}\t${Status}\n' || exit 1
```

For the separate reproducible export exclude exactly `syswarden` and
`syswarden-base` by package name and sort by the first tab-separated
field in ascending byte order. Preserve the remaining rows, tabs and final
line feeds exactly. Retain the full originals separately. Use the resulting
bytes for each signed `<stage>.unrelated_packages` and corresponding
independent `unrelated-packages.bin`. Each export has the existing 1 MiB
limit. The approved independent digest must cover this exact format.

This narrow profile accepts unique installed packages with architecture
`amd64` or `all`, including `hold ok installed`. It requires native
`dpkg` and `openssh-server` rows. The comparison screens package names
and version syntax without interpreting version precedence. Incomplete
or residual states, multiarch inventories and other profiles need separate
review. Preserve administrator choices and investigate any difference.
Require `debian_inventories_compared` equal to 9. Verify the Debian
release, package authenticity, effective hardening and continued access
on the actual system independently.

### Reconcile the original dpkg database

With both `--debian-inventory` and `--package-status`, add
`--dpkg-database`. Keep a separate copy of the complete
`/var/lib/dpkg/status` in the status directory for preflight and each
of the eight observations. Name each file `<stage>.database`. Preserve
the exact bytes privately with mode 0400 or 0600. Collect a consistent
snapshot alongside each query. If dpkg has pending database updates,
keep those separately and investigate before relying on the comparison.
The reader does not apply pending updates or access a running system.

The reader accepts up to 16 MiB and 32,768 unique package paragraphs
per snapshot with at most 1 MiB per paragraph. It compares Package,
Version, Architecture and Status with the signed unrelated inventory,
including holds, at all nine observations. Duplicate fields or package
names, continued identity fields and any `syswarden-base` entry stop
this full-package migration review.

For the seven known installations, the full `syswarden` row must also
match the separate status query and the signed stage version. No product
state is inferred at preflight or interruption. Require
`dpkg_databases_compared` equal to 9 and `dpkg_installations_compared`
equal to 7. Preserve discrepancies for independent investigation.
These additional copies remain outside the seal. Verify the collector,
effective hardening, service behavior and actual restores separately.

### Preserve unrelated package metadata

With `--dpkg-database`, add `--dpkg-baseline "${PREFLIGHT_SHA256:?}"`.
Obtain this digest independently from the approved, complete
`preflight.database` before the upgrade. The reader verifies that exact
file and compares every unrelated package paragraph with its preflight
bytes in all eight subsequent copies, including the interruption.
Paragraph order and the separator after the last paragraph can vary.
Within each paragraph, even a change in a continued field such as
`Conffiles` or a dependency list requires investigation. The full
product follows the separate installation checks above.

Require `dpkg_metadata_snapshots_compared` equal to 9. Preserve every
discrepancy privately, including a change in serialization. Do not edit
the database or substitute a new baseline. This compares recorded
metadata only. Independently verify installed configuration bytes,
effective access and the restored service behavior.

### Compare active conffiles with the installed baseline

With the pinned database add `--dpkg-conffiles "${CHECKSUMS_SHA256:?}"`.
Independently approve a preflight SHA-256 inventory of the **installed**
regular files registered as active conffiles of unrelated packages.
Keep local edits intact. The hashes in dpkg's `Conffiles` field describe
package defaults and cannot supply these observations.

Capture a fresh `<stage>.conffiles` in the status directory at all nine
observations. Use the checksum format below, limited to 16 MiB and
32,768 unique paths. Include only active unrelated entries. The reader
recognizes the `obsolete` marker and requires separate review for other
flags, ambiguous paths, whitespace in names or an empty inventory.
Require `conffile_snapshots_compared` equal to 9. Missing files, links
or collection errors warrant investigation. Keep the broader signed
configuration exports and verify effective services separately.

### Compare installed maintainer scripts and detection catalogs

After the program ownership comparison, add
`--package-controls "${CONTROLS_DIRECTORY:?}"` to the same review.
Keep the status and ownership inputs. Use another absolute private
directory with the same permissions and independent copies of all eight
signed stage logs. Keep only the log for the interrupted attempt.

For each of the seven known installations, have the independent collector
record the presence of all four maintainer script names in the dpkg
control inventory of the full package. Store the observation in
`<stage>.hooks` with exactly one tab between each name and state and a
final newline. The expected original inventory is shown below.

```text
preinst	present
postinst	present
prerm	present
postrm	present
```

At the four v5 observations the last state must be `absent`. Record
absence only after a successful complete inventory. Do not infer it from
a failed query or missing copy. For each present script retain its exact
bytes as `<stage>.<name>`. Keep the original three or four scripts for
each stage without running them. For the detection catalog copy the
exact installed `/opt/syswarden/signatures.json` as
`<stage>.signatures.json`. Do not reformat JSON or regenerate any script.

The offline check compares 24 script copies and seven catalogs with the
validated DEB members. It uses the original package at `initial`,
`restored` and `final_restore`, and the reviewed candidate at
`recovered`, `reloaded`, `rebooted` and `repeated`.
Require `maintainer_scripts_compared` equal to 24 and
`signature_catalogs_compared` equal to 7. A difference, including an
authorized local edit, needs independent investigation. Preserve the
files. The reader does not establish collector authenticity, script
execution, the catalog loaded by the service or native lifecycle
acceptance. This optional comparison does not extend an existing seal.

### Compare installed paths with both DEBs

Add `--package-lists` to the complete `--package-controls` comparison.
For each known installation retain the exact output of the following
read-only query as `<stage>.list` in the controls directory. Stop on
query failure. Leave the interrupted stage without a list.

```sh
LC_ALL=C dpkg-query --listfiles syswarden || exit 1
```

Require `package_lists_compared` equal to 7. The reader matches each
list to explicit data members in the corresponding validated archive.
It accepts a leading `/.` root marker and any order of the remaining
unique absolute paths. Missing entries, extra paths, duplicates and
diversion diagnostics stop this comparison. Keep the originals and
review ownership independently before taking any action. This check
reads recorded names only. It cannot prove file contents, identify
untracked remnants or establish removal and reinstall behavior.

### Compare installed checksums

With `--package-lists` add `--package-checksums`. Retain `<stage>.sha256`
in the controls directory at the seven known installations. Include
every regular data member of the corresponding DEB. Exclude directories,
links and control files. Require `package_file_checksums_compared` to
equal the total across three original and four candidate inventories.
Investigate differences without overwriting local changes.

For both checksum comparisons use one lowercase SHA-256, two spaces,
the absolute path and LF per line, in ascending byte order of path.
Use a trusted collector on a consistent snapshot. Never follow links
or run commands built from a submitted list. Keep the original exports
private. Matching digests cannot establish collector integrity, modes,
link targets, running code or successful removal.

### Compare file ownership, permissions and launcher targets

For #235 add `--package-metadata` to the `--package-checksums` review.
Collect `<stage>.metadata` in the controls directory at the seven known
installations. Include every regular data file and symbolic link in the
corresponding DEB. Exclude directories, control members and any invented
installation at interruption. The reviewer compares each record with the
archive type, permissions, numeric root ownership and exact link target.
Require `package_metadata_entries_compared` to equal the combined number
of files and links across all seven inventories.

For #265 add `--dpkg-conffile-metadata "${METADATA_SHA256:?}"` to the
`--dpkg-conffiles` review. Pin the preflight metadata independently of
the database and checksum pins. Keep `<stage>.conffile-metadata` in the
status directory at all nine stages, including the interruption. Cover
exactly the active unrelated regular conffiles, with their separately
approved local modes and numeric owners. Keep each file within 16 MiB.
Require `conffile_metadata_snapshots_compared` equal to 9.

Both exports use one LF-terminated row per path in ascending path byte
order. Use six tab-separated fields. The following rows are synthetic.

```text
file	0750	0	0	-	/opt/syswarden/bin/syswarden-cli
link	0777	0	0	/opt/syswarden/bin/syswarden-cli	/usr/local/bin/syswarden
```

Record `file` or `link`, four octal permission digits, decimal UID and
GID without padding, literal link target or `-` for a file, and the
absolute path. Use a trusted collector on a consistent snapshot. Inspect
links without following them. Preserve discrepancies and local overrides
for review. These auxiliary exports do not extend the signed campaign or
prove ACLs, effective access, package ownership of shared paths or removal.

### Read independent copies of installed files

Use the following optional checks when a trusted collector can retain
private, consistent copies of the files at each observation. Preserve
the original captures separately. Never point either option at a live
installation. Use absolute paths to separate reviewer-owned 0700
directories. Each must contain exactly the stage directories listed
below. The reviewer must own all copies. Use mode 0700 on the stage
roots and all nested directories and mode 0400 or 0600 on regular
files. Keep the original installed permissions in the separate metadata
exports. Reproduce the paths below each stage root.
For example, the copy of the running installation's catalog at the
initial observation belongs at `initial/opt/syswarden/signatures.json`.

| Add to the signed comparison | Required stages | Expected count |
| --- | --- | --- |
| #235 `--package-snapshots "${PACKAGE_COPIES:?}"` after `--package-metadata` | `initial`, `recovered`, `reloaded`, `rebooted`, `restored`, `repeated`, `final_restore` | `package_copies_compared` equals `package_metadata_entries_compared` |
| #265 `--conffile-snapshots "${CONFFILE_COPIES:?}"` after `--dpkg-conffile-metadata` and its pin | The same seven plus `preflight` and `interrupted` | `conffile_copies_compared` equals nine times the number of approved active unrelated conffiles |

For the package, preserve regular file bytes and literal launcher
links. The reader compares them with the corresponding original or
candidate DEB. For unrelated conffiles, preserve the administrator's
actual regular files. The reader hashes them against the independently
pinned installed checksums, including during interruption. Never fill
a missing observation from another stage or from a package archive.

For #235 include only the DEB files, launcher links and the directories
needed to reach them. The reader lists the private package copy after
checking the files and again at the end of review. Extra entries, even
an empty directory or a broken link, stop comparison. Preserve any
unexpected files separately for investigation. The conffile check
continues to inspect only the approved paths.

Both checks reject linked ancestors,
shared file identities, device changes below a stage root and links in
place of regular files. Neither follows a launcher. Limits are 32 path
components, 128 MiB per file and 512 MiB per stage for each option.
Keep copies private and stationary. A discrepancy stops review. Preserve
the originals and investigate before continuing. These copies cannot
establish installed permissions, collector authenticity, uninterrupted
protection or the absence of additional files on the installed system.

### Compare the running core with the installed package

For #235 add `--running-core` to the `--package-controls` comparison.
At each known installation have a trusted collector preserve the executable
image of the running core in the controls directory as `<stage>.running-core`.
Use an independent capture of the service process. Verify process identity
and service membership before and after capture. A fresh copy of the
installed path cannot establish which image a process is using. If the
process is absent, changes during capture or cannot be identified, stop
and retain the diagnostics separately.

Require `running_core_images_compared` equal to 7. The three v4 images
must match the original DEB and the four v5 images must match the candidate
DEB, including reload and reboot. Keep only the log in this directory for
the interruption. These private captures remain outside the seal. Matching
bytes alone cannot authenticate a collector or prove that protection ran.

### Check SSH service continuity across cold boots

For #265 use this profile only for a directly enabled and running Debian
`ssh.service`. Add `--ssh-service "${SSH_PREFLIGHT_SHA256:?}"` to the
`--dpkg-database` comparison. Obtain the exact preflight export digest
through the independent baseline review. In the status directory retain
`<stage>.ssh-service` at preflight and all eight observations, including
the interruption. Preserve the output privately with the other exports.

```sh
LC_ALL=C systemctl --system --no-pager show --all \
  --property=Id,LoadState,UnitFileState,ActiveState,SubState,Result \
  --property=NeedDaemonReload,ControlPID,MainPID,InvocationID ssh.service || exit 1
```

Each export must fit within 4096 bytes with exactly one LF-terminated
assignment per requested property. Require a loaded, enabled, active and
running service with a successful result, no pending daemon reload and no
control process. The main PID and invocation ID must remain unchanged
within each signed boot. Require a distinct invocation after reboot and
each cold restore. PID reuse across boots is allowed.

Require `ssh_service_snapshots_compared` equal to 9. These additional
copies remain outside the seal. Preserve exceptions such as socket
activation, custom units or intentional restarts for independent review.
Do not change the service to fit the profile. Reproduce the approved
hardening, verify collection and exercise real administrative access,
backup and restoration separately.

#### Include automatic restart observations

For #265, when the approved baseline requires a zero automatic restart
count, add `NRestarts,ExecMainStartTimestampMonotonic` to the property
list above before collecting and pinning preflight. Include both fields
at all nine stages. The reviewer requires a zero count and a positive
main process start time in monotonic microseconds. The start time must
stay constant within each boot, including during interruption. Never
compare monotonic timestamps across cold boots.

Preserve earlier captures as collected. A pinned preflight without either
property retains the original comparison and cannot establish the restart
count. Require `ssh_restart_snapshots_compared` equal to 9 for the
extended profile. Missing fields after preflight stop review. Inspect
service history independently for resets or events between samples.
The [synthetic comparison](../../scripts/ci/v5_migration_rebuild_test.py)
does not establish uninterrupted access.
