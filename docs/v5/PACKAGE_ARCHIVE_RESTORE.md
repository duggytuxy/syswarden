# Recheck archived v5 deliveries after a restore

Use `audit-restore` on a private copy when the review requires a fresh
updater signature check and an archive comparison for **every** retained
version. The ordinary [restore](PACKAGE_ORIGIN_REHEARSAL.md) compares
historical bytes against checkpoints and reviews the target delivery.
Its result cannot satisfy the additional checks below.

The command runs offline. It cannot certify an installation, change a
checkpoint, authorize a rollback, promote a channel or publish packages.
All URLs in the report are proposals. Existing v4 download paths remain
unchanged. This procedure does not provide package manager indices.

## Gather independent evidence

Use a trusted Linux AMD64 reader checkout, Python 3.10 or later, Git and
the project Go toolchain without elevated privileges. Follow the
[origin preparation](PACKAGE_ORIGIN_REHEARSAL.md#prepare-independent-inputs).
Keep the original evidence intact and outside version control. Review
exclusive, stationary copies using absolute paths with trusted ancestors
and no links. Use a separate private directory with mode `0700` for each
snapshot, support directory and checkpoint.

1. Authenticate the current clock, complete checkpoint history, source
   commits, native signature evidence, updater roots and review pins under
   independent custody. Reassess key rotations and revocations for each
   signing period. The reader uses each commit's pinned updater roots and
   cannot discover later revocations. Stop on uncertainty. Restoring pins
   and packages from the same untrusted copy can conceal a rollback.
2. Obtain the [approved snapshot](PACKAGE_DELIVERY_REVIEW.md#private-snapshot)
   and [archive exports](PACKAGE_ARCHIVE_REVIEW.md#export-layout) for each
   distinct version, including every hook and raw RPM main header. Keep
   the original binding, source classification and source SBOM in that
   version's support directory. Supply the approved digest of each
   `binding.json` separately. Use the same complete local source history.
3. Confirm the installed version, standard identity, architecture and
   package format against the machine's independent installation records.
   Obtain the SHA-256 of the **original signed package file** linked to
   that installation. An installed executable hash, version label or
   digest obtained from the restored mirror cannot serve this purpose.

## Rehearse a retained upgrade

This synthetic example checks an update of `syswarden-base` from
`v5.00.0` to `v5.00.1` on the standard RPM path. Set `CANDIDATE_REPO`,
`SOURCE_COMMIT`, `RELEASE_TAG`, `PRIVATE_SNAPSHOT`, `REVIEW_SUPPORT` and
`BINDING_SHA256` for the target as in the origin procedure. Set the other
variables from the independently authenticated records.

| Variables | Example inputs |
| --- | --- |
| `RESTORED_MIRROR`, `CHANNEL_SHA256` | Restored releases root containing `latest/` and both version directories, plus the independent digest of sequence 3 in `latest/channel.json` |
| `FIRST_CHECKPOINT`, `FIRST_SHA256` | Separate sequence 1 checkpoint for `v5.00.0` and its digest |
| `CHECKPOINT`, `PREVIOUS_SHA256` | Separate last accepted checkpoint and digest for sequence 2, a renewal of the same version |
| `PRIOR_SNAPSHOT`, `PRIOR_SUPPORT`, `PRIOR_BINDING_SHA256` | Prior delivery, supporting records and binding digest for `v5.00.0` |
| `INSTALLED_SHA256` | Independent installation record for `syswarden-base-5.00.0-1.x86_64.rpm` |

```bash
umask 077
python3 -B scripts/ci/v5_origin_review.py audit-restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family rpm --installation syswarden-base --installed-release v5.00.0 \
  --installed-sha256 "${INSTALLED_SHA256:?}" \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" \
  --retained "${PRIOR_SNAPSHOT:?}" "${PRIOR_SUPPORT:?}" "${PRIOR_BINDING_SHA256:?}" || exit 1
```

Supply one `--earlier` pair per sequence before `--previous`, including
renewals. Supply one `--retained` triple per distinct release before the
target. In both lists start with the oldest and omit nothing. Only these
two options may repeat in this mode. The limit is 64 sequences and eight
releases, including the live target. If the last checkpoint already matches the
target, keep both copies separate. A renewal requires no second export.

Use `deb`, `rpm` or `apk`. Preserve the existing `syswarden` or
`syswarden-base` identity. For a fresh selection use `--installation fresh`
and omit both installed options. This selects `syswarden-base`. A v4
installation, an optional legacy profile, a missing retained source or a
downgrade requires separate migration review.

## Evaluate the archive review

Require exit status zero and schema
`syswarden-origin-archive-restore-preview/v1`. Verify the checkpoint
digests in order, the two restored commits, the installed filename and
digest in `installed_archive` and the immutable target in `selected_url`.
For a fresh selection `installed_archive` is null. The example checks 24
restored objects, two updater signatures and twelve archives. Compare the
binding, manifest and signature digests for every `archive_reviews` entry.
Require six archives and a verified updater signature per release.
The reader rechecks each snapshot and its supporting records in order,
ending with the target. These checks detect observed changes. Keep the
copies under exclusive custody because the reads are sequential.

Any incorrect package identity, reused archive, missing control, invalid
signature, changing mirror or expired target stops selection. Discard
partial output. Preserve the originals privately, recover the approved
inputs independently, then rerun the entire command. Never recalculate
trusted pins from suspect bytes or skip a failed historical review.

### Compare the candidate with the native isolation campaign

For #222, add the following option and input redirection to the
`audit-restore` command, before `|| exit 1`. Supply an independently
approved index digest and the private
[native receipt stream](ISOLATION_REVIEW.md#bind-each-installed-observation-to-its-original-receipt).

```sh
--native-roadmap "${INDEX_SHA256:?}" < "${PRIVATE_NATIVE_STREAM:?}"
```

The first frame must match the candidate's exact `headers.json` in the
reviewed archive snapshot. The comparison uses the same release, source,
six package digests and qualification record as the delivery review.
Inspect `native_roadmap.native_by_operation` and `checks_by_operation`
for all 48 positions per operation. Keep uninstall, remove and purge
separate. An invalid stream yields no report.

Exit status 3 returns only a `syswarden-native-roadmap-gaps/v1` summary
with the candidate bindings and no package selection. Inspect `open_rows`
and use `review-native` privately to locate failed, incomplete or missing
observations. Preserve all earlier outcomes. A complete report requires
384 receipts and zero open rows. Even then `ivv` remains `not_assessed`.
Verify the collectors, execution, installed behavior, applicable exclusions
and protected release decision independently.

### Preserve previous observations when reporting progress

For #222, obtain the last approved index digest for this exact candidate
independently. Use the existing
[two-checkpoint stream](ISOLATION_REVIEW.md#compare-two-collection-checkpoints).
Replace the single-index option and redirection above with the following.

```sh
--native-roadmap "${INDEX_SHA256:?}" --native-previous-sha256 "${PRIOR_INDEX_SHA256:?}" < "${PRIVATE_PROGRESS_STREAM:?}"
```

Place the previous index immediately after the current index. Supply
every populated receipt and observation once in current inventory order.
The comparison requires at least one addition. Changing or dropping any
previous outcome stops review. The sum of `native_roadmap.retained_receipts`
and all `native_roadmap.added_by_operation` counts must equal
`native_roadmap.receipts_compared`. An added observation can itself fail.
For example, a new purge receipt leaves a failed remove open and the
command still returns 3 without a selection. Check the latest checkpoint
and preserve all earlier results independently.

### Compare files retained by the native campaign

For #222, add `--native-archives` to either native roadmap command. After
the current index and any previous index, insert the eight original
[package and signature frames](ISOLATION_REVIEW.md#compare-the-original-package-files)
before the first receipt. Use the campaign's own copies. In the order
recorded in `headers.json`, provide six packages followed by the two
detached DEB signatures. Keep the original framing and receipt order.

Require `native_roadmap.archives_compared` to show six packages and two
detached signatures. A mismatch stops comparison even for a package
outside the selected upgrade. Matching files leave earlier failures and
missing checks open. Verify signature trust, installed bytes and actual
execution separately.

## Check the copy transferred to one machine

A complete restored mirror can coexist with a stale or interrupted transfer.
Use the same inputs as above and supply `--staged` to check the actual
private copy before considering a native installation. This example keeps
the same two releases and three checkpoints. Choose one row according to
the machine's authenticated installation record. Set `INSTALLED_SHA256`
to the original **v5.00.0** package digest for that row.

| `FAMILY` | `INSTALLATION` | Original package | Required target package |
| --- | --- | --- | --- |
| `deb` | `syswarden` | `syswarden_5.00.0_amd64.deb` | `syswarden_5.00.1_amd64.deb` |
| `rpm` | `syswarden-base` | `syswarden-base-5.00.0-1.x86_64.rpm` | `syswarden-base-5.00.1-1.x86_64.rpm` |
| `apk` | `syswarden` | `syswarden_5.00.0_x86_64.apk` | `syswarden_5.00.1_x86_64.apk` |

Set `STAGED_COPY` to the absolute path of a separate private `0700` directory.
Include exactly the target package and these files from the same immutable
version directory. Use regular files owned by the reviewer, with no links
or group or other write permissions.

- `syswarden-update-manifest-v1.json` and `syswarden-update-manifest-v1.json.sig`
- `SHA256SUMS.txt` and `syswarden-sbom.spdx.json`
- For DEB only, the detached signature named after the complete target
  filename plus `.asc`, here `syswarden_5.00.1_amd64.deb.asc`

```bash
umask 077
python3 -B scripts/ci/v5_origin_review.py audit-restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family "${FAMILY:?}" --installation "${INSTALLATION:?}" --installed-release v5.00.0 \
  --installed-sha256 "${INSTALLED_SHA256:?}" \
  --staged "${STAGED_COPY:?}" \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" \
  --retained "${PRIOR_SNAPSHOT:?}" "${PRIOR_SUPPORT:?}" "${PRIOR_BINDING_SHA256:?}" || exit 1
```

Require exit status zero and schema
`syswarden-origin-staged-restore-preview/v1`. Apply every archive review
check above and compare the names, byte counts and SHA-256 digests in
`staged_objects` with the selected target and its verification files.
Expect six entries for DEB and five for RPM or APK. An ordinary archive
review leaves this transfer unchecked.

On a mismatch or interruption, keep the suspect copy isolated. Rebuild the
entire transfer in another private directory from the approved immutable
version and repeat the staged review with independent pins. Keep the copy
under exclusive custody. A successful read cannot detect later replacement.
Verify native signatures and provenance independently before any installation.

The [regression tests](../../scripts/ci/v5_origin_review_test.py) execute
the commands using synthetic packages, an ephemeral updater key and
simulated native verification results. Native signatures, provenance,
installation state and network behavior require independent checks.

## Check a staged maintenance patch against paired builds

Use this additional check for a single `Patch` commit whose only parent
is the installed version's commit. The installed version must immediately
precede the patch in the restored releases. Use the original procedure for
other archive comparisons. A fresh selection, a skipped release or a branch
with follow-up commits cannot satisfy this narrower comparison.

Keep the RPM example's two versions, three checkpoints and private transfer
above. Set `BUILD_BASE` to the independently reviewed full commit ID for
`v5.00.0`. Use `SOURCE_COMMIT` and `RELEASE_TAG` for the proposed `v5.00.1`
patch. Supply four separate [candidate exports](SOURCE_REVIEW.md#compare-a-second-build)
and obtain each `builds.json` digest independently. Protect command arguments,
process listings and results on the private runner.

| Profile | First directory and digest | Second directory and digest |
| --- | --- | --- |
| PIE for DEB and RPM | `PIE_EXPORT`, `PIE_SHA256` | `PIE_REBUILD`, `PIE_REBUILD_SHA256` |
| [Static APK](SOURCE_REVIEW.md#compare-the-alpine-outputs) | `APK_EXPORT`, `APK_SHA256` | `APK_REBUILD`, `APK_REBUILD_SHA256` |

```bash
umask 077
python3 -B scripts/ci/v5_origin_review.py audit-restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family rpm --installation syswarden-base --installed-release v5.00.0 \
  --installed-sha256 "${INSTALLED_SHA256:?}" --staged "${STAGED_COPY:?}" \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" \
  --retained "${PRIOR_SNAPSHOT:?}" "${PRIOR_SUPPORT:?}" "${PRIOR_BINDING_SHA256:?}" \
  --build-base "${BUILD_BASE:?}" \
  --pie-builds "${PIE_EXPORT:?}" "${PIE_SHA256:?}" "${PIE_REBUILD:?}" "${PIE_REBUILD_SHA256:?}" \
  --apk-builds "${APK_EXPORT:?}" "${APK_SHA256:?}" "${APK_REBUILD:?}" "${APK_REBUILD_SHA256:?}" || exit 1
```

Require exit status zero and schema `syswarden-origin-patch-restore-preview/v1`.
Repeat all checks for the staged copy above. Check `first_patch_sequence`
and `first_patch_issued_at` against the first discovery record for the patch.
Here that is sequence 3. All four builds must have completed strictly before
that record's issue time. A renewal cannot extend this deadline. Confirm
clock accuracy and builder independence separately.

Under `rebuilds`, check the parent and candidate, source changes, content
and change digests, the development Go patch, six matching pairs and
18 executable comparisons across the patch's six packages. Inspect the
[migration marker counts](REPORTING_RETIREMENT.md) for both profiles.
On a mismatch, preserve the inputs and investigate the original plans,
archives and checkpoints before repeating the entire procedure. Do not
drop a profile or substitute a simpler comparison.

The [component tests](../../scripts/ci/v5_origin_restore_build_test.py)
use synthetic Go metadata. Historical builds, installed protection,
rollback compatibility, compiler adoption and protected IVV remain
separate reviews. Retain the source comparison for change-impact planning.

## Compare archived builds for every retained version

To compare the original builds of the installed version and a direct
patch, add one `--retained-builds` row per earlier **version** in the
same order as `--retained`. Include all earlier versions in the restore,
even those the machine skipped. Keep every renewal in the checkpoint list.
Supply the original exports for each version.
Each build and its repeat must predate that version's first announcement.

Use the staged RPM example above. Set `PRIOR_BASE` to the authenticated
full parent commit of `v5.00.0`. The eight `PRIOR_PIE_*` and `PRIOR_APK_*`
variables follow the same directory and digest layout as the target's
four exports. Keep every export separate and stationary through the
review. All versions must match the development compiler and source layout
supported by the [source review](SOURCE_REVIEW.md). If an older toolchain
or layout is unsupported, preserve the original evidence for separate
review and record the coverage gap.

```bash
umask 077
python3 -B scripts/ci/v5_origin_review.py audit-restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family rpm --installation syswarden-base --installed-release v5.00.0 \
  --installed-sha256 "${INSTALLED_SHA256:?}" --staged "${STAGED_COPY:?}" \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" \
  --retained "${PRIOR_SNAPSHOT:?}" "${PRIOR_SUPPORT:?}" "${PRIOR_BINDING_SHA256:?}" \
  --retained-builds v5.00.0 "${PRIOR_BASE:?}" \
    "${PRIOR_PIE_EXPORT:?}" "${PRIOR_PIE_SHA256:?}" "${PRIOR_PIE_REBUILD:?}" "${PRIOR_PIE_REBUILD_SHA256:?}" \
    "${PRIOR_APK_EXPORT:?}" "${PRIOR_APK_SHA256:?}" "${PRIOR_APK_REBUILD:?}" "${PRIOR_APK_REBUILD_SHA256:?}" \
  --build-base "${BUILD_BASE:?}" \
  --pie-builds "${PIE_EXPORT:?}" "${PIE_SHA256:?}" "${PIE_REBUILD:?}" "${PIE_REBUILD_SHA256:?}" \
  --apk-builds "${APK_EXPORT:?}" "${APK_SHA256:?}" "${APK_REBUILD:?}" "${APK_REBUILD_SHA256:?}" || exit 1
```

Require exit status zero, schema `syswarden-origin-history-rebuild-preview/v1`
and `historical_builds_compared` set to true. Apply the staged patch checks
above. For each `retained_builds` entry, compare `release`, `first_sequence`
and `first_issued_at` with the original checkpoint. Here the deadline comes
from sequence 1, even though sequence 2 renewed that version. Check the
parent, candidate, Go version and change digests in each `rebuilds.source`.
Expect six matching pairs and 18 executable comparisons per version,
including the unselected formats. Keep each impact review with its own
source and package records.

Stop on missing or inconsistent inputs. Recover original exports and pins
from independent custody and repeat the whole review. Omitting all
`--retained-builds` rows only checks the patch's builds. Neither result
establishes builder independence, installation state, rollback compatibility,
verified provenance or protected IVV acceptance.

## Compare a separate recovery copy before a maintenance patch

Use this offline check when planning a return to the exact installed
package. It covers the direct patch and the complete build history above.
The patch remains the only download selection. No downgrade, installation
or restore runs.

Keep the example's `v5.00.1` RPM transfer in `STAGED_COPY`. Set
`RECOVERY_COPY` to an absolute path for another private directory with
mode `0700` and exactly two entries.

- `assets/` has mode `0700` and follows the
  [transfer rules](#check-the-copy-transferred-to-one-machine) for the
  **installed** version. Here it contains `syswarden-base-5.00.0-1.x86_64.rpm`,
  the original manifest and its signature, checksums and SBOM. For a DEB,
  include its detached signature too. Never fetch any of these from `latest/`.
- `pair.json` is a private regular file with mode `0600`, at most 8 KiB.
  Have an independent reviewer approve its exact bytes and supply the
  digest as `PAIR_SHA256` through a separate authenticated channel. Never
  derive this pin from the recovery copy.

The UTF-8 plan has exactly five fields. Use `schema` equal to
`syswarden-patch-recovery/v1`, `family` and `installation` matching the
command, and objects `baseline` for the installed version and `patch`
for the proposed successor. Use the original private reviews for the
following fields in each object. Reject duplicate keys. Use lowercase
hexadecimal SHA-256 digests.

| Fields | Independent records |
| --- | --- |
| `release`, `commit`, `inventory_sha256` | Exact tag, full commit ID and immutable inventory from that version's channel record |
| `binding_sha256` | Digest of that version's approved `binding.json` |
| `filename`, `sha256` | Exact package name including suffix and archive digest for the selected family and identity |
| `changes_sha256`, `go_version` | That release's source comparison and compiler version without the `go` prefix |
| `builds` | Object with `pie` and `static-apk`. Each holds two `builds.json` digests in original and repeat order |

```bash
umask 077
python3 -B scripts/ci/v5_origin_review.py audit-restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family rpm --installation syswarden-base --installed-release v5.00.0 \
  --installed-sha256 "${INSTALLED_SHA256:?}" --staged "${STAGED_COPY:?}" \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" \
  --retained "${PRIOR_SNAPSHOT:?}" "${PRIOR_SUPPORT:?}" "${PRIOR_BINDING_SHA256:?}" \
  --retained-builds v5.00.0 "${PRIOR_BASE:?}" \
    "${PRIOR_PIE_EXPORT:?}" "${PRIOR_PIE_SHA256:?}" "${PRIOR_PIE_REBUILD:?}" "${PRIOR_PIE_REBUILD_SHA256:?}" \
    "${PRIOR_APK_EXPORT:?}" "${PRIOR_APK_SHA256:?}" "${PRIOR_APK_REBUILD:?}" "${PRIOR_APK_REBUILD_SHA256:?}" \
  --build-base "${BUILD_BASE:?}" \
  --pie-builds "${PIE_EXPORT:?}" "${PIE_SHA256:?}" "${PIE_REBUILD:?}" "${PIE_REBUILD_SHA256:?}" \
  --apk-builds "${APK_EXPORT:?}" "${APK_SHA256:?}" "${APK_REBUILD:?}" "${APK_REBUILD_SHA256:?}" \
  --recovery-copy "${RECOVERY_COPY:?}" "${PAIR_SHA256:?}" || exit 1
```

Require exit status zero and schema `syswarden-origin-recovery-preview/v1`.
Repeat all checks for the build history. Match `recovery_objects` to the
installed package record and prior verification files. Match `staged_objects`
to the patch. A later matching rebuild still requires review of the new
plan. If either transfer changes or fails, isolate both, recover the original
records under independent custody and repeat the full check. Do not retry
without the recovery option.

A byte match leaves `rollback_authorized`, `rollback_compatibility_verified`,
`configuration_recovery_verified` and `data_recovery_verified` false.
Before any rollback, independently verify current support and revocation
status for the pair, native signatures, configuration and data compatibility,
backups and a native restoration exercise. Keep the two source comparisons
and remaining IVV obligations separate.

### Compare archive sizes with a prior plan

With the recovery pair and all paired builds, add
`--archive-size-plan "${SIZE_DIRECTORY:?}" "${SIZE_PLAN_SHA256:?}"`.
Use a separate absolute 0700 directory containing only `sizes.json`,
a private 0600 UTF-8 file of at most 8192 bytes. Independently approve
and pin the limits before the patch commit. Verify the approval date
under independent custody. The reader can compare recorded dates only.

Use exactly these fields.

| Field | Required contents |
| --- | --- |
| `schema` | `syswarden-archive-size-plan/v1` |
| `baseline` | Full installed source commit |
| `patch` | Planned direct patch version including the leading `v` |
| `go_version` | Exact development compiler version without the `go` prefix |
| `approved_unix_ms` | Positive integer Unix milliseconds before the patch source epoch |
| `limits` | Object keyed by all six exact target archive filenames |

For each filename give integer `max_bytes` and `max_growth_bps` only.
Use a positive byte ceiling within the package reader limit and
nonnegative growth in basis points. A limit of 100 allows one percent
growth. Both limits are inclusive. The reader compares actual byte
counts across matching package names and formats with integer arithmetic.
An excess in any archive blocks the comparison, including an unselected
format. Preserve failures and review the original limits before retrying.
Require `archive_sizes_compared` equal to 6. This comparison uses the
current baseline compiler. It cannot establish compiler trial performance,
toolchain adoption or native rollback.

To check executable growth alongside archive sizes, use
`syswarden-archive-size-plan/v2` in the same file. Keep every archive
limit and add `binary_limits` with exactly two objects, `pie` and
`static-apk`. In each object supply the same pair of integer ceilings
for each of `syswarden-cli`, `syswarden-core` and `syswarden-tui`.
The maximum accepted byte ceiling for an executable is 128 MiB.
Approve the entire plan before the patch commit.

Check `binary_growth_bytes` for six differences in bytes relative to the
same program and profile in the retained build. A negative value means
the program shrank. A smaller package cannot compensate for growth
above a program limit. A v1 plan leaves these comparisons unchecked.
Keep earlier approvals unchanged.

### Compare repeated Go benchmarks on the same source

For a compiler trial, use `syswarden-archive-size-plan/v3` with the
complete v2 limits. Keep `go_version` equal to the control compiler
in the paired builds. Before the patch commit, also approve a `benchmark`
object with exactly the following entries.

| Field | Required contents |
| --- | --- |
| `trial` | Exact Go 1.27 patch version without the `go` prefix |
| `package` | One Go package import path |
| `name` | One top-level benchmark label as printed, including `-2` for two workers |
| `samples` | Odd number from 3 to 99 for each compiler |
| `max_growth_bps` | Separate integer limits from 0 to 10000 for `ns/op`, `B/op` and `allocs/op` |

Use the same clean patch commit, machine, worker count, inputs and
benchmark settings with both compilers. Independently verify the
compiler archives and actual compiler selection. For each run retain
the complete standard output of `git rev-parse HEAD`, `go version`
and one successful `go test` benchmark in order, without added labels.
Use `-benchmem`, the approved `-count` and an exact benchmark filter.
Keep failures and diagnostics separately and stop on any failed command.
This reader expects Linux AMD64 output with the package and CPU lines,
one row per sample in the three units above, `PASS` and the timed `ok`
line. Investigation and notice benchmarks use additional metrics.

Add `--go-benchmarks "${BENCHMARKS:?}" "${CONTROL_SHA256:?}" "${TRIAL_SHA256:?}"`
to the size comparison. Use independently approved digests and another
private 0700 directory containing only `control.bench` and `trial.bench`,
each at most 128 KiB and mode 0400 or 0600. The CPU labels must agree.
Each trial measurement must fit its metric's growth allowance relative
to the control median. The limit is inclusive. A zero control median
permits only zero in that metric. Preserve every outlier for review.

Require `benchmark_samples_compared` equal to twice `samples` and
`benchmark_metrics_compared` equal to 3. The archive and executable
budgets still apply to the existing paired builds. This comparison
does not authenticate the collectors, change compiler pins, measure
the full workload or establish acceptance of trial-built packages.

For `syswarden-tui/pkg/investigation`, add a separate `us/p95` growth
limit when selecting `BenchmarkIntegrityNavigation`, `BenchmarkTriageNavigation`,
`BenchmarkTriageCoverageNavigation` or `BenchmarkTriageCoverageFilters`.
Use the parent label in the plan with the optional `-2` worker suffix.
Run the whole selected benchmark, including all subcases. The reader
expects that suffix at the end of each printed subcase name.

Require four metrics and `benchmark_cases_compared` equal to 3 for
integrity or 6 for triage. The latter measures separate and grouped
events at each of 80x24, 120x40 and 180x60. Each case must have the
approved sample count under both compilers. Multiply twice `samples`
by the case count for `benchmark_samples_compared`. A faster layout
cannot compensate for a slower one. These local render timings leave
end-to-end performance unverified.

### Compare both deliveries of each notice

For #264, select `syswarden-core/engine` and `BenchmarkNoticeBurst` or
`BenchmarkNoticeBurst-2` in the same plan. Run the entire
[notice benchmark](../../src/core/syswarden-core/engine/notice_burst_test.go).
It delivers each record twice through different inputs in opposite
orders. Capture all three sizes. For 32, 256 and 2048 records require
exactly 64, 512 and 4096 `deliveries/op`, respectively. Keep the Go
output intact. The printed `ns/op` and `ns/delivery` must agree after
allowing half a unit in the last displayed place of each timing.

Add a separate `ns/delivery` limit alongside the three ordinary metrics,
including in the return limits when using v4. The delivery count is fixed.
Require three cases and four measured metrics. Each size has its own
control medians. A faster small burst cannot offset a slower large one.
The optional operation rate below counts whole bursts per second. These
measurements alone cannot establish sustained production capacity.

### Compare operation rates for the Go trial

For #264, freeze a minimum operation rate and maximum relative loss
alongside the v3 benchmark plan before collecting either transcript.
Record both limits independently. Add
`--go-throughput "${MIN_OPS_PER_SECOND:?}" "${MAX_LOSS_BPS:?}"`
to the paired benchmark comparison. Use positive whole operations per
second up to 10^18 and an integer loss from 0 to 9999 basis points.

For every case, the reader derives operations per second from the
reported nanoseconds per operation. Each trial sample must reach the
absolute minimum and retain the required fraction of the control
median rate for that case. For example, a 9 ns control median and a
10 ns trial sample give exactly 90 percent retention and 100 million
operations per second. A 1000 basis point loss limit permits equality.
The comparison uses the reported decimals without rounding the rates.

Require `benchmark_throughput_samples_compared` equal to `samples`
times the case count. The other metric limits still apply. Verify the
prior approval separately. An operation rate derived from one benchmark
does not establish service throughput or approve a compiler change.

### Repeat the control after the Go trial

For #264, approve a new `syswarden-archive-size-plan/v4` before the patch
commit. Keep the v3 fields and add `benchmark.max_return_drift_bps` with
an integer from 0 to 9999 for each metric in `max_growth_bps`. Restore
the control compiler after the trial. Rerun the same cases on the same
source, CPU and inputs. Keep the third original transcript in
`restored.bench` beside the first two under the same file restrictions.
Add `--go-return-sha256 "${RESTORED_SHA256:?}"` to the benchmark command.

All three pins must be independently approved and distinct. Compare
`benchmark_return_samples_compared` with the sample count times the case
count. Each returned measurement must stay within the approved distance
of its original control median in either direction. A median of 10 with
a 1000 basis point allowance permits 9 through 11 inclusive. Even an
unexpected improvement needs investigation because the workload may have
changed. A zero median permits only zero. The trial growth and optional
operation rate checks still apply separately. Verify run order, compiler
installation, protocol compatibility and actual package rollback outside
the reader. `compiler_rollback_verified` remains false.

### Compare the compiler archives for the trial

For #264, approve a `syswarden-archive-size-plan/v5` before the patch
commit. Keep the v4 fields and three benchmark transcripts. Add
`toolchains` keyed by exactly two filenames of the form
`goVERSION.linux-amd64.tar.gz`. Substitute `go_version` and
`benchmark.trial` for `VERSION`. Obtain each release record independently
and supply exactly these fields per file.

| Field | Value |
| --- | --- |
| `url` | `https://go.dev/dl/` followed by the exact filename |
| `size` | Positive integer byte count up to 256 MiB |
| `sha256` | Distinct lowercase SHA-256 of the original archive |

Add `--go-toolchains "${COMPILER_DIRECTORY:?}"` to the comparison. Use
a separate absolute 0700 directory containing only those two original
regular files. Keep them under the reviewer's ownership without links or
group or other write access. The reader streams the bytes offline without
extracting or running the compilers.

Require `compiler_archives_compared` equal to 2. Preserve mismatches and
the prior plan. Verify upstream release records, the installed compiler
and the toolchain actually used for each build and benchmark separately.
`compiler_selection_verified` and `compiler_rollback_verified` remain false.

## Check the files captured during a patch and return

Use this offline comparison after an independently authorized native
exercise. The example uses the same standard RPM and all inputs from the
[recovery comparison](#compare-a-separate-recovery-copy-before-a-maintenance-patch).
Keep three separate, private captures from the same test installation.
Record the package identity, timing, machine and chain of custody privately
at each step. Preserve the originals.

| Directory | Capture point | Expected package version |
| --- | --- | --- |
| `BASELINE_CAPTURE` | Before applying the patch | `v5.00.0` |
| `PATCH_CAPTURE` | After applying the patch | `v5.00.1` |
| `RESTORED_CAPTURE` | After returning to the baseline | `v5.00.0` |

For each input use an absolute path to a separate, quiescent directory
with mode `0700`. Place four regular files directly in it, preserving the
bytes and basenames of `/opt/syswarden/bin/syswarden-cli`,
`/opt/syswarden/bin/syswarden-core`, `/opt/syswarden/bin/syswarden-tui`
and `/opt/syswarden/signatures.json`. Use reviewer-owned copies without
links, special permission bits or group or other write access. Never
substitute files extracted from a package or a second copy of the
baseline for a missing observation.

```bash
umask 077
python3 -B scripts/ci/v5_origin_review.py audit-restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family rpm --installation syswarden-base --installed-release v5.00.0 \
  --installed-sha256 "${INSTALLED_SHA256:?}" --staged "${STAGED_COPY:?}" \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" \
  --retained "${PRIOR_SNAPSHOT:?}" "${PRIOR_SUPPORT:?}" "${PRIOR_BINDING_SHA256:?}" \
  --retained-builds v5.00.0 "${PRIOR_BASE:?}" \
    "${PRIOR_PIE_EXPORT:?}" "${PRIOR_PIE_SHA256:?}" "${PRIOR_PIE_REBUILD:?}" "${PRIOR_PIE_REBUILD_SHA256:?}" \
    "${PRIOR_APK_EXPORT:?}" "${PRIOR_APK_SHA256:?}" "${PRIOR_APK_REBUILD:?}" "${PRIOR_APK_REBUILD_SHA256:?}" \
  --build-base "${BUILD_BASE:?}" \
  --pie-builds "${PIE_EXPORT:?}" "${PIE_SHA256:?}" "${PIE_REBUILD:?}" "${PIE_REBUILD_SHA256:?}" \
  --apk-builds "${APK_EXPORT:?}" "${APK_SHA256:?}" "${APK_REBUILD:?}" "${APK_REBUILD_SHA256:?}" \
  --recovery-copy "${RECOVERY_COPY:?}" "${PAIR_SHA256:?}" \
  --patch-captures "${BASELINE_CAPTURE:?}" "${PATCH_CAPTURE:?}" "${RESTORED_CAPTURE:?}" || exit 1
```

Require exit status zero and schema
`syswarden-origin-patch-captures-preview/v1`. Apply every recovery check
above. In `patch_captures` expect `baseline`, `patch` and `restored` in
that order. Check four files per stage, their combined byte counts and
each release, commit, compiler and build profile. DEB and RPM use `pie`.
APK uses `static-apk`. The reader compares the size and SHA-256 of each
executable with the paired builds checked against the archives. It
compares the catalog with that release's committed and packaged copy.
Any mismatch, missing file or observed replacement stops selection.
Keep the failed captures and investigate the difference. Never omit
a failed stage when repeating the check.

A matching copy cannot establish when or where it was collected.
`capture_origin_verified` remains false. Independently verify the
installation records, running processes, permissions, service behavior,
configuration, data and recovery after reboot. This command grants no
rollback, installation or release approval.

## Compare a cache export against the restored origin

To check a separately captured cache after promotion or recovery, include
`--cache-copy "${CACHE_COPY:?}"` in the same `audit-restore` command.
Use an absolute, private 0700 directory containing a separate copy of
`latest/channel.json` and every version directory from the mirror, with
the same file and permission requirements. Keep the approved channel
digest and checkpoints independent of both locations.

The reader compares the cache to the same pinned discovery record and
every retained inventory, including packages outside the selected family,
through the last archive review. Discovery files, release objects,
staged and recovery transfers and installed captures must have separate
device and inode pairs. A single-file bind mount can share a file across
directories despite a link count of one. Require `cache_releases_compared` to
equal the number of distinct releases. On stale discovery, incomplete
objects or any error, withhold promotion and preserve both snapshots.
Check the cache again after resolving the mismatch. A matching export
cannot establish live routing, expiration or concurrent reader behavior.
`live_cache_verified` remains false.

### Compare both sides of a discovery change

For a new version, keep the post-promotion `--cache-copy` and add
`--before-promotion "${BEFORE_PROMOTION:?}"`. Use a third separate
private directory with the same layout. Capture it after uploading
every immutable object and before switching discovery. Its
`latest/channel.json` must match `--previous-sha256`, while the
post-promotion copy must match `--channel-sha256`. Both snapshots
must already contain the complete new release and all earlier versions.

Check `prepromotion_sequence` against the previous checkpoint and
`prepromotion_releases_compared` against `cache_releases_compared`.
The example expects sequence 2 before sequence 3 and two releases
in each copy. A renewal, an interval between the previous expiry
and the new issue time, or any missing object stops this comparison.
Keep the failed captures and investigate before proceeding.
`atomic_promotion_verified` remains false. Independently confirm
capture times, live availability and what concurrent readers received.

### Check an interruption before the upload finished

For #266, retain both complete cache snapshots. Add
`--interrupted-upload "${INTERRUPTED_DIRECTORY:?}" "${UPLOAD_SHA256:?}"`.
Use an independent 0700 directory containing only `mirror/` and a private
0600 `upload.json` file of at most 8192 bytes. Preserve the interrupted
copy before resuming the upload. Obtain separate approval for the SHA-256
of the exact UTF-8 plan with these four fields.

| Field | Required contents |
| --- | --- |
| `schema` | `syswarden-interrupted-upload/v1` |
| `previous_sha256` | Digest of the previous discovery record |
| `inventory_sha256` | New release's complete immutable inventory digest |
| `uploaded` | Distinct basenames of the completed objects present at interruption |

Use the cache layout under `mirror/`. Keep the old `latest/channel.json`
and all earlier releases intact. The new directory must contain exactly
the listed objects, at least one and fewer than the full set. Every byte
must match the completed release. Preserve partial files or unexpected
entries for investigation. Never edit a snapshot to make it pass.

Check that `uploaded_objects_compared` and `outstanding_uploads` account
for all twelve objects. A premature discovery switch stops the comparison.
Confirm the collection order, recovery procedure and real client behavior
separately. `upload_recovery_verified` remains false.

### Compare overlapping readers

With both cache exports add
`--promotion-readers "${READERS_DIRECTORY:?}" "${READERS_SHA256:?}"`.
Use an absolute private 0700 directory containing only `readers.json`
and two separate 0700 directories named `before` and `after`. Capture
one reader that resolved the preceding discovery record and a second
that resolved its successor while the first transfer was still open.
Keep each reader's original `channel.json` and the selected package,
manifest, manifest signature, checksums, SBOM and applicable DEB signature
in its own directory. Do not copy files from the cache to fill gaps.

Independently pin the 0600 UTF-8 JSON file, at most 8192 bytes. Use
`schema` equal to `syswarden-promotion-readers/v1` and objects `before`
and `after`. Each object has three fields.

- Set `resolved_unix_ms` to the integer Unix millisecond of discovery.
  Resolution must be inside that record's validity period and on the
  correct side of the successor's issue time. The validity check applies
  at resolution. An earlier reader may finish retrieving the immutable
  assets after discovery expires. This does not authorize an installation
  or a new selection using expired metadata.
- Set `completed_unix_ms` to the later finish time, no later than review.
  The first transfer must finish after the second resolution.
- Set `urls` to the exact map of each downloaded asset filename to its
  observed immutable URL. Exclude discovery. Both readers must select
  the reviewed identity and format for their respective releases.

Require `reader_exports_compared` equal to 2. A moving URL, a mismatched
signature, an incomplete transfer or nonoverlapping times stops review.
These files cannot prove concurrency or the actual request path. Check
live routing, redirects, clocks and outage behavior independently.

### Check direct response records for both readers

With `--promotion-readers` add
`--reader-responses "${RESPONSE_DIRECTORY:?}" "${RESPONSE_PLAN_SHA256:?}"`.
Use a separate absolute 0700 directory with only `responses.json`,
`before.tsv` and `after.tsv`. Each must be an unlinked, reviewer-owned
regular file with mode 0400 or 0600. Pin the JSON independently.

Use a UTF-8 object of at most 1024 bytes with `schema` set to
`syswarden-reader-responses/v1`, `readers_sha256` set to the exact
`readers.json` digest, and `before` and `after` set to the respective
TSV file digests. Preserve the original records privately. Each file
contains at most 4096 bytes of unmodified transfer summaries, one per
completed request, in this curl write-out format.

```text
%{url_effective}\t%{response_code}\t%{num_redirects}\t%{size_download}\n
```

Discovery must come first at the proposed `latest/channel.json` URL,
then each immutable object exactly once in any order. Require HTTP 200,
zero redirects and the exact captured byte count for every response.
A partial, repeated or redirected response stops review even if the
files eventually matched. Require `reader_responses_compared` equal to
12 for RPM or APK and 14 for DEB. This comparison does not initiate a
download or establish live routing. Independently verify the requests,
transport, response collection and outage handling before cutover.

### Check transfer results and response cache directives

For a private rehearsal of an uncached discovery endpoint and immutable
versioned assets, keep the same files and use
`syswarden-reader-responses/v2` in `responses.json`. Capture each
request with a client supporting this extended curl write-out format.

```text
%{url_effective}\t%{response_code}\t%{num_redirects}\t%{size_download}\t%{exitcode}\t%{ssl_verify_result}\t%{header_json}\n
```

Keep the original output, including any line breaks inside a header JSON
object. Each reader file can contain up to 128 KiB. Treat all headers as
private. Keep the existing URL, byte count and status checks. Require
zero transfer and TLS verification results and one matching
`Content-Length`. A location, partial range, transfer encoding or content
encoding stops this narrow comparison.

Use one `Cache-Control` value per transfer. Require `no-store` on
discovery and an absent or zero `Age`. For each immutable asset require
`public`, `immutable` and a positive `max-age` in seconds. If present,
`Age` must be below that lifetime. Investigate any other caching design
separately. Never relax verification to collect a successful response.

Require `reader_headers_compared` to equal `reader_responses_compared`.
The original v1 summaries omit these checks. Independently confirm
certificate verification was enabled and verify actual cache behavior
under promotion and outage. These records alone cannot demonstrate
transport authenticity, clock accuracy or live cache freshness.

### Compare response dates across promotion

For synchronized readers and servers, use `syswarden-reader-responses/v3`
with the same private header exports. Keep every v2 check. Require
one canonical `Date` in GMT per response. Under this narrow profile the
discovery date must match the second of the reader's recorded resolution.
The readers on opposite sides of the switch cannot interchange those
dates. An immutable response must be dated no later than the reader's
completion second. Both the reported `Age` and the elapsed whole seconds
from the response date to completion must be below `max-age`.

Require `reader_dates_compared` equal to `reader_headers_compared`.
Investigate clock skew, long transfers and cache reuse separately on a
difference. Keep all original attempts. This conservative comparison
does not reconstruct network delays or verify the deployed cache.

### Match response digests to the captured bodies

When the origin supplies a SHA-256 `Content-Digest` on every response,
use `syswarden-reader-responses/v4` with the same exports and all v3
checks. Require one value in the form `sha-256=:BASE64:` using padded
standard Base64 of the raw digest. Preserve the headers as received.
Never generate missing headers from the captured files.

Require `reader_content_digests_compared` equal to `reader_responses_compared`.
Each discovery response and immutable download must match the bytes
for its own reader and URL. Missing, duplicate or mismatched values
stop selection. This comparison cannot authenticate a server or replace
signed metadata and package verification.

### Compare sequential downloads with the recorded interval

For #266 use `syswarden-reader-responses/v5` when each reader downloads
its files sequentially. The two readers still overlap. Preserve the v4
inputs and checks and use this write-out format for each transfer.

```text
%{url_effective}\t%{response_code}\t%{num_redirects}\t%{size_download}\t%{exitcode}\t%{ssl_verify_result}\t%{method}\t%{time_total}\t%{header_json}\n
```

Require GET and positive elapsed seconds with six fractional digits.
Record resolution after completing discovery. The sum of the remaining
durations must fit between resolution and completion for each reader.
Each immutable response must also leave enough time for every later
transfer. For example, four subsequent downloads of 2 ms each need
at least 8 ms between the start of that response's `Date` second and
the recorded finish. Require `reader_object_deadlines_compared` equal
to 10 for RPM or APK and 12 for DEB across both readers.
Keep the original measurements on a discrepancy. Review rounding,
clock errors or parallel transfers separately.

Require `reader_sequential_gets_compared` equal to the response count.
Retain `reader_request_sha256.before` and `reader_request_sha256.after`
with their corresponding discovery pins for the
[rendered command comparison](PACKAGE_DELIVERY_REVIEW.md#compare-rendered-downloads-with-a-promotion-rehearsal).
Each digest covers ASCII `syswarden.promotion-requests.v1`, one zero byte,
the 32-byte discovery SHA-256 and the effective ASCII URLs in transfer
order, each followed by LF, starting with discovery. These comparisons
cannot establish live timing, routing, outage behavior or actual field
collection.

### Check the first response byte against the delivery time

For #266, retain all v5 checks and select `syswarden-reader-responses/v6`
when the client also measures the time to the first response byte.
Use original records with one final response per request, synchronized
clocks and no interim responses. Supply the following write-out format.

```text
%{url_effective}\t%{response_code}\t%{num_redirects}\t%{size_download}\t%{exitcode}\t%{ssl_verify_result}\t%{method}\t%{time_total}\t%{time_starttransfer}\t%{header_json}\n
```

Both timings use positive seconds with six fractional digits. The first
byte must arrive no later than completion and no earlier than the start
of the response's `Date` second. Discovery must fit by resolution.
For each immutable object, allow the remaining body time and all later
GETs. For example, 1 ms after the first byte plus four subsequent GETs
of 2 ms each needs at least 9 ms from that date to the recorded finish.

Require `reader_first_byte_times_compared` to equal the response count.
Check clock precision and the original measurements on a discrepancy.
This comparison cannot prove live delivery or concurrent access.

### Require cache lifetime after the last download

For #266, add `--reader-freshness-ms "${MIN_REMAINING_MS:?}"` to the
v5 sequential transfer check. Choose a positive whole number of
milliseconds before the rehearsal. Require an explicit `Age` on each
immutable response. Discovery retains its separate no-store check.

For each immutable object, compare the completion time with its recorded
`Date`. Also add to `Age` the whole reader interval less the durations of
preceding immutable downloads. This includes the current transfer and
all unassigned time, since its actual start might be as early as the
preceding transfer allows. The greater age must leave at least the
requested reserve under `max-age`. For example, with 59 seconds of
reported age, 11 ms remaining and a 60-second lifetime, the age bound
leaves 989 ms. The date may reduce that margin further.

Require `reader_freshness_compared` equal to 10 for RPM or APK and 12
for DEB. Preserve any discrepancy. These are bounds on recorded values.
Independently verify clock accuracy, header precision and deployed caches.

### Review the data disclosed by both downloaders

For #223, approve the destination and the need for online downloads
locally before collection. For a minimal HTTP/1.1 client, add
`--reader-requests "${REQUESTS:?}" "${BEFORE_SHA256:?}" "${AFTER_SHA256:?}"`
to the v5 sequential comparison. The reviewer works offline. Use
independently pinned, original outbound application bytes before TLS,
in two private files named `before.http` and `after.http`. Keep only these
two files in a separate 0700 directory. Each must be at most 16 KiB and
mode 0400 or 0600. Keep rejected captures private.

For each GET in response order, expect exactly the following ASCII
lines. Replace the first path with the corresponding immutable path
for later requests. End every line with CRLF and include a final empty
line per request. Supply no delimiters between requests.

```text
GET /prod/linux/releases/latest/channel.json HTTP/1.1
Host: syswarden.io
Accept: */*

```

The host learns the requested paths, source network address and timing.
This profile permits no additional headers, query fields or request
bodies. Stop on any difference. Never reconstruct requests from response
URLs or strip extra headers to obtain a match. Require
`minimal_requests_compared` to equal the sequential GET count. Verify
consent, capture completeness, DNS, transport and proxy behavior
independently. `capture_completeness_verified` remains false.

### Compare the requests with local approval

For #223, approve the two ordered lists of GET destinations before the
rehearsal. Compute each [sequence digest](#compare-sequential-downloads-with-the-recorded-interval)
using the independently approved discovery digest for that reader and
its expected URLs, including discovery first. Keep this approval separate
from the later capture digests. With `--reader-requests` add
`--approved-reader-sequences "${BEFORE_SEQUENCE_SHA256:?}" "${AFTER_SEQUENCE_SHA256:?}"`.

Require `approved_reader_sequences_compared` equal to 2. A different
order stops review even when the requests and responses agree with each
other. Preserve discrepancies privately. Never replace the advance pins
with values calculated from a capture. Verify who granted approval,
when and for what purpose independently. `consent_verified` remains false.

### Verify signed approval for both download intervals

For #223, keep the approved sequences and original outbound captures.
Before the rehearsal obtain a local signature on both approved sequences
and one bounded interval. Add the following option to the offline review.

```text
--reader-consent DIRECTORY OPERATOR_KEY_SHA256 FROM_MS UNTIL_MS
```

Obtain the dedicated operator key digest and current revocations through
independent custody. Repeat `--revoked-operator SHA256` for each revoked
operator key. The key must differ from every retained updater key and
each support role supplied for this review. Keep only the 44-byte
Ed25519 public key in DER SubjectPublicKeyInfo format as `operator.der`
and the 64-byte detached signature as `consent.sig` in a separate private
0700 directory. Use reviewer-owned files without links, mode 0400 or
0600. Pin the entire DER file.

The signature covers the following bytes in order.

1. ASCII `syswarden-promotion-consent/v1` and one zero byte.
2. The two approved sequence digests as 32 binary bytes each, before
   then after promotion.
3. The inclusive start and exclusive end as unsigned eight-byte big-endian
   Unix millisecond values. Use positive decimal values without leading
   zeroes on the command line.

For each reader, subtract the discovery transfer duration from the
resolution time. Approval must cover that start through completion of
the last object. Require `reader_approval_signature_verified` to be true
and `reader_approval_windows_compared` equal to 2. Preserve failures
privately. Verify the signer's authority, approval time, revocations at
collection, clock precision and capture completeness separately. The
offline result grants no network access and `consent_verified` remains false.

## Compare configuration and data after returning to the baseline

Use the [installed captures](#check-the-files-captured-during-a-patch-and-return)
and add `--patch-state "${STATE_DIRECTORY:?}" "${STATE_SHA256:?}"`
before the final failure check. Obtain the expected SHA-256 of
`state.json` through an independent approval of the export procedure
and exact recovery pair. Keep every input and the results private.

Use a separate absolute directory with mode 0700 and only these seven
reviewer-owned regular files. Use mode 0400 or 0600 without links.

| Input | Meaning |
| --- | --- |
| `state.json` | UTF-8 JSON object, at most 4096 bytes |
| `baseline.config`, `baseline.data` | Original configuration and data exports |
| `patch.config`, `patch.data` | Corresponding exports after applying the patch |
| `restored.config`, `restored.data` | New exports from the returned installation |

Use these four fields in the plan. Set `schema` to
`syswarden-patch-state/v1` and `pair_sha256` to the approved digest
of the same `pair.json` supplied to `--recovery-copy`. Set `baseline`
and `patch` to objects containing `config` and `data`, each the
lowercase SHA-256 of that stage's corresponding export. Never use
the configuration as a data export. Each export must be nonempty,
at most 8 MiB and reproducible byte for byte under the reviewed
procedure. Preserve full backups and evidence separately.

The restored files must match the baseline exactly. All six observations
must use distinct files, including when a patch preserves the contents.
The reader rejects shared inodes even across bind mounts. Distinct inodes
alone cannot prove independent storage or fresh collection. No separate
restored pins are accepted. Require all six comparisons in
`patch_state_exports_compared`. Keep differences for investigation
and stop on failure. This comparison cannot verify backup completeness,
data compatibility or live recovery. It grants no rollback authority.

### Check an interrupted patch rehearsal

For an interruption followed by recovery to the patch and a return to
the baseline, keep all the preceding `--patch-state` inputs. Add
`--patch-interruption "${HISTORY_DIRECTORY:?}" "${HISTORY_SHA256:?}"`.
Use an absolute, separate private directory with the same permissions
as the state export. Obtain the pin for `history.json` independently.
Keep original backups, logs, failed attempts and review records private.

Include `backup.config` and `backup.data` from the preflight backup.
They must match the two baseline state exports exactly. Also include
five distinct original log files, each nonempty and at most 1 MiB.
Name each file after its stage with the suffix `.log`.

Use a UTF-8 JSON object of at most 4096 bytes with exactly four fields.
Set `schema` to `syswarden-patch-interruption/v1`, `state_sha256` to
the approved `state.json` digest and `channel_sha256` to the current
discovery digest. Set `observations` to an array of five objects in
the order below. Use exactly `stage`, `state`, `log_sha256` and
`observed_unix_ms` in each. Supply the original log digest and
integer Unix milliseconds, strictly increasing from the channel issue
time through the start of review.

| Stage | Required `state` value |
| --- | --- |
| `baseline` | `baseline` object from `state.json` |
| `backup` | Same baseline object |
| `interrupted` | JSON `null` because the state is unknown |
| `patch` | `patch` object after recovery |
| `restored` | Original baseline object |

Check all five stages in `patch_observations` and require
`backup_exports_compared` equal to 2. On error preserve the attempt,
verify the records under independent custody and repeat the complete
review. The reader compares exact log bytes without interpreting them.
`interrupted_recovery_verified` remains false. Verify the actual
failure, recovery, supported pair and continued protection separately.

### Compare a declared support period

Add `--patch-support "${POLICY_DIRECTORY:?}" "${POLICY_SHA256:?}"` to
the interrupted patch review. This optional comparison covers one
direct maintenance patch and a full return from backup. It cannot grant
updater authority or establish public support dates.

Obtain the policy digest independently before the first observation.
Use a private absolute 0700 directory with only `support.json`, a 0600
UTF-8 JSON file of at most 8192 bytes. Use exactly these fields.

| Field | Required value |
| --- | --- |
| `schema` | `syswarden-patch-support/v1` |
| `pair_sha256`, `state_sha256` | Approved recovery pair and state plan digests |
| `upgrade`, `rollback` | `direct-patch` and `restore-backup`, respectively |
| `approved_unix_ms` | Integer Unix milliseconds before the baseline observation |
| `starts_unix_ms`, `ends_unix_ms` | Inclusive start and exclusive end in integer Unix milliseconds |

The entire rehearsal and review must fit within the period. Require
`patch_support_compared` to be true. If any fact changes or the period
expires, retain the attempt and seek a new independent review. Authenticate
the policy and verify actual compatibility separately. A signed historical
package alone cannot establish eligibility for a return.

### Authenticate a historical patch review

With `--patch-support` add
`--support-review "${REVIEW_DIRECTORY:?}" "${REVIEWER_SHA256:?}"`.
Obtain the current dedicated reviewer key digest and revocations from
independent custody. Repeat `--revoked-reviewer "${REVOKED_SHA256:?}"`
for each revoked key. The reviewer must be separate from the updater
keys of both the installed version and the patch. Keep `review-seal.json`,
`review-seal.sig` and `reviewer.der` alone in a separate absolute 0700
directory as unlinked reviewer-owned files with mode 0400 or 0600.

Use the [historical review seal](DEBIAN_SIGNED_REVIEW.md#check-the-decisions-and-seal).
Compute `evidence_sha256` over the concatenation of the ASCII string
`syswarden-patch-support-review/v1`, one zero byte, the 32 binary digest
bytes of `support.json` and the 32 binary digest bytes of `history.json`,
in that order. Bind the target delivery digest `binding_sha256`, target
commit and discovery digest from this comparison. Use the restored
observation as `latest_observed_unix_ms`. The review must follow that
observation. Its validity lasts at most 24 hours. The seal, support
window and discovery must all remain valid through the final check.

Require `support_review_signature_verified` to be true. Preserve each
failed attempt privately and investigate mismatched or expired inputs.
The signature covers the historical comparison only. The policy
issuer, actual support terms and updater authorization still require
independent verification. With only this reviewer,
`support_policy_authenticated` and `rollback_authorized` remain false.

### Authenticate the issuer of the support policy

Keep the historical reviewer check and add
`--support-issuer "${ISSUER_DIRECTORY:?}" "${ISSUER_SHA256:?}"`.
Obtain the dedicated policy issuer key digest and current revocation
list independently before comparison. Repeat
`--revoked-issuer "${REVOKED_ISSUER_SHA256:?}"` for each revoked issuer
key. Never obtain a trust pin from the file being checked.

Use the historical review directory permissions and a separate directory
containing only two files. Supply the issuer's 44-byte Ed25519 public key
in DER SubjectPublicKeyInfo format as `issuer.der`, and the detached
64-byte signature as `support.sig`. The external pin covers all bytes
of `issuer.der`. The issuer must differ from the historical reviewer
and from every updater key in the retained releases.

The signature covers the ASCII string `syswarden-patch-support/v1`,
one zero byte, the 32 binary digest bytes of the exact discovery record
and the 32 binary digest bytes of the original `support.json`, in order.
A renewed discovery record requires its own signature. Verify the
issuer's authority and the time of approval independently before the
first observation. The signature authenticates the declared times
without providing an independent timestamp.

Require both `support_policy_authenticated` and
`support_review_signature_verified` to be true. An absent, revoked,
reused or substituted key stops review. Preserve the inputs privately
and investigate before retrying. This check grants no update, rollback
or publication authority. Actual compatibility and native recovery
remain separate requirements.

### Compare appointment and approval times

With `--support-issuer`, add
`--issuer-window "${APPOINTED_MS:?}" "${APPROVED_MS:?}" "${UNTIL_MS:?}"`.
Use positive integer Unix milliseconds from the independent appointment
record for the pinned issuer and the independent receipt for that exact
policy. Check the authority, key digest and scope of those records
before use. Do not copy times from the policy to satisfy this input.

The appointment starts inclusively. The receipt must match the signed
approval time and fall within the appointment. This profile requires a
current appointment through the end of the comparison. It stops at the
earliest of the appointment, reviewer or support deadlines. Require
`issuer_appointment_compared` in addition to the two signature results.
Preserve discrepancies privately for independent review. A match does
not authenticate the external clock or the appointment record itself.

### Authenticate the appointment and receipt

For #221, retain all three `--issuer-window` values and add
`--appointment-authority "${AUTHORITY_DIRECTORY:?}" "${AUTHORITY_SHA256:?}"`.
Obtain this dedicated authority's key digest independently. Repeat
`--revoked-authority "${REVOKED_AUTHORITY_SHA256:?}"` for every revoked
authority key. The authority must differ from the reviewer, the issuer
and every updater key in the retained history.

Use the issuer directory permissions on a separate private directory.
Keep only `authority.der` and `appointment.sig` there, using the same
public key and detached signature formats as the issuer. The authority
signs the following concatenation in order.

1. The ASCII string `syswarden-patch-appointment/v1` and one zero byte.
2. The SHA-256 digests of the discovery record, `support.json` and
   `issuer.der` as 32 binary bytes each.
3. The appointment start, approval receipt and exclusive appointment
   end as three unsigned big-endian eight-byte Unix millisecond values.

Require `issuer_appointment_authenticated` alongside the policy and
review checks. A different discovery record or renewed appointment
needs a fresh signature. The comparison cannot verify the external
clock, establish current key custody or authorize a rollback.

### Compare both releases with the support calendar

For #221, retain the authenticated appointment and add the following
arguments in order. Obtain the two release tags and their support periods
independently from the approved calendar for the reviewed platform.

```text
--support-calendar BASELINE FROM_MS UNTIL_MS PATCH FROM_MS UNTIL_MS
```

Use the installed release first and the direct patch second. Supply
positive decimal Unix milliseconds without leading zeroes, with inclusive
starts and exclusive ends. Both periods must cover the entire signed
policy interval, including time beyond this review or the current
issuer appointment. A shorter interval stops comparison even if the
rehearsal finished inside it.

Require `support_periods_compared` equal to 2. A match cannot authenticate
the external calendar, activate a public support commitment, authorize
the updater or prove that rollback preserves configuration and data.

### Authenticate both support periods

For #221, retain the calendar and appointment options above. Add
`--calendar-authority "${CALENDAR_DIRECTORY:?}" "${CALENDAR_KEY_SHA256:?}"`
and repeat `--revoked-calendar SHA256` for every revoked calendar key.
Obtain the current key pin and revocations independently. The calendar
key must differ from the reviewer, issuer, appointment authority and
all retained updater keys. Use a separate private 0700 directory with
only `calendar.der` and `calendar.sig`, mode 0400 or 0600. Pin the full
44-byte Ed25519 SubjectPublicKeyInfo and check the detached 64-byte
signature.

The signed message begins with ASCII `syswarden-patch-calendar/v1` and
one zero byte. Append the following fields for the installed release,
then repeat them for the patch in the same order.

1. The ASCII release tag and one zero byte.
2. The 20 binary commit bytes and 32 binary inventory digest bytes.
3. The start and exclusive end in Unix milliseconds, each encoded as
   an unsigned eight-byte big-endian integer.

Require `support_calendar_authenticated` equal to true and two periods
compared. Discovery renewal leaves the immutable calendar inputs unchanged.
Recheck the policy, appointment, reviewer seal, clock and key custody
at each review. No calendar signature establishes public availability,
rollback compatibility or updater authorization.

### Check discovery throughout the support periods

For #221, add `--discovery-support` to the authenticated calendar
comparison when reviewing uninterrupted stable discovery for this
maintenance pair. Each original announcement and renewal for either
version must start on or after its own support start and expire no
later than its support end. A new notice may begin exactly at the
preceding expiry. A gap, even before a later valid renewal, stops review.

Check `supported_discovery_records` against the number of distinct
sequences for these two versions. The example has three. A repeated
copy of the final checkpoint counts once. Earlier unrelated releases
remain subject to archive review. Preserve any discrepancy and review
the original dates under independent custody. These intervals cannot
establish actual uptime or authorize an upgrade.

### Leave time for an interrupted return

For #221, add `--recovery-reserve-ms "${RESERVE_MS:?}"` to the
`--discovery-support` comparison. Choose a positive number of whole
milliseconds independently. It must cover at least the recorded time
from the baseline observation through the restored observation.

At the end of review, adding that reserve to the current time must
still leave the policy, issuer appointment, reviewer seal and current
discovery record valid. Reaching the first exclusive deadline stops
the comparison. Require `recovery_reserve_compared` to be true. If time
is insufficient, preserve the attempt and seek fresh evidence. Verify
the actual recovery duration and compatibility on the installed system.
One rehearsal cannot guarantee a future recovery time.

## Remaining acceptance

| Issue | Rehearsed here | Remaining acceptance |
| --- | --- | --- |
| #221 | Check signed support periods, recovery exports and time left for a return | Verify a supported maintenance transition, rollback and LTS terms |
| #222 | Compare campaign archives and retain earlier outcomes by native operation | Review the remaining work packages and milestone evidence |
| #223 | Check signed approval of destinations, request order and both download intervals | Verify consent, collection completeness and transport behavior |
| #235 | Match the installation record to a retained package and preserve its identity | Native migration, interruption, recovery and rollback |
| #236 | Recheck updater signatures, both inventories and observed file stability | Protected IVV, native authentication, provenance and public verification |
| #252 | Screen both rebuild profiles and the archived files, including unselected packages | Effective protection, configuration and traffic after installed upgrades and restores |
| #264 | Compare original compiler archives, paired builds and repeated trial measurements | Authenticate toolchains and evaluate compatibility, performance and rollback |
| #266 | Check retained versions, cache exports, first bytes and sequential transfer times | Approved routing, retention, outages and live origin checks |
| #267 | Exercise the capture command, required inputs and private output boundaries | Complete public guidance inventory and native examples after verified publication |
