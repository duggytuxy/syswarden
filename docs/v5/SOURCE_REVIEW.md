# Review one change before v5 integration

Use two full commit IDs from an independent review of the protected branch
and the proposed single commit on top of it. If the branch advances, obtain
new pins and repeat the review. The same procedure works after a squash
merge with the actual merge commit and its direct parent. Compare the
content digest before and after the merge separately from the commit IDs.

## Identify the source inventory

Check the [package build tools](PACKAGE_BUILD_TOOLS.md) separately from
the compiler. The current source SBOM requires the five Go manifests and
the FPM lock. A package dependency listed as a library cannot replace the
lock application. Compare the exact paths, including duplicates, against the
reviewed tree.

For original IVV evidence, use the authenticated product commit. Historical
trees with four Go manifests and intermediate trees with five each retain
their own exact inventories. Do not select a layout by inspecting the
submitted report or substitute the current publication checkout. Reject an
unrecognized tree. A new review never changes the verdict of an older run.

## Check the committed inventory

Run the [reviewer](../../scripts/ci/v5_source_review.py) from a trusted copy.
Use a trusted local Linux AMD64 repository with complete Git objects. Keep
the review program independent from the candidate. Verify its origin, the
two commit IDs and the expected Go patch separately. The example uses the
current development baseline. No compiler is installed or selected.

```bash
python3 -B scripts/ci/v5_source_review.py \
  --repository "${REVIEW_REPOSITORY:?}" \
  --base "${REVIEWED_BASE_COMMIT:?}" \
  --candidate "${REVIEWED_CANDIDATE_COMMIT:?}" \
  --go-version 1.26.12
```

A successful run emits one private JSON record. On failure discard any
partial output and keep the last reviewed record. No checkout or network
is needed. The reader rejects missing objects, symbolic links, submodules,
nonlinear history, empty changes, local instructions, retired extension
paths and unexpected [reporting markers](REPORTING_RETIREMENT.md). It
reads the committed files even if the working tree or index hides a change.

| Field | How to use it |
| --- | --- |
| `content_sha256` | Compare the inventory of relative paths, Git modes and SHA-256 file digests. A mode change matters. |
| `changes` and `changes_sha256` | Reconcile additions, modifications and removals against the full diff. A rename counts as a removal and an addition. |
| `retained_by_role` and `retained_sha256` | Review changes to historical, migration, guidance and verification records privately. The lexical check cannot establish runtime behavior. |
| `toolchain_inputs_changed` | Reassess the build when a reviewed declaration file changes. A false value cannot justify skipping an impact review. |

The supported layout has a workspace, five module declarations, the
local Linux package builder and 18 setup steps across 12 workflows. The
reviewer checks the exact three-line setup form and the package version
checks. Review changed syntax or new workflows before expanding the
inventory. This lexical screen does not execute build scripts or interpret
arbitrary YAML. Keep the Go 1.27 evaluation separate from adoption. A
matching patch still needs authenticated toolchain archives, binary
metadata, protocol, performance, native and rollback evidence.

Check how the package builders select the compiler as well as the patch
number. The local lookup must keep the module proxy off and use the local
toolchain for its version checks and exports. The package workflow must
retain the local selection, disabled Go environment file and empty
experiment list in its defaults, validation step and each of the download,
verification and build environments. The source reader checks the ordered
lines for those settings. A commented check, omitted assignment or extra
override stops the comparison. Review the complete shell and workflow
diff separately for changes outside these lines.

The reader accepts at most 10,000 regular entries per tree, 8 MiB per file,
128 MiB of file contents per tree and 1 MiB per commit object. Git metadata
and tree listings are read from the trusted local repository. These limits
do not sandbox Git or make an untrusted repository safe.

## Decide what to retest

1. Reconcile this record with the [validation plan](VALIDATION_PLAN.md).
   Record changed claims, dependencies, exclusions and limitations for
   each affected work package. Do not copy a previous acceptance decision.
2. Run the required component checks. For a recovered service compare the
   [prior response checkpoint](RESPONSE_INVESTIGATION.md#compare-checkpoints-across-an-interruption)
   with the later signed view. For an alert, review the
   [filter counts](FLEET_ALERT_SUMMARY.md) and authorized
   [integrity timeline](INTEGRITY_HISTORY_REVIEW.md) independently.
3. Rehearse [restoration of retained packages](PACKAGE_ORIGIN_REHEARSAL.md)
   against the independently pinned history. Verify real native behavior,
   including the administrator's effective configuration, separately.
4. Keep release acceptance with the protected IVV process. This report
   grants no signing, publication, installation or rollback authority.

## Compare a squash merge with the reviewed change

A squash changes the commit ID. Pin the reviewed PR head, the actual
merge and its first parent from the protected repository. Check signatures
separately. Use a complete local clone without grafts.

```bash
python3 -B scripts/ci/v5_source_review.py \
  --repository "${REVIEW_REPOSITORY:?}" \
  --base "${PRE_MERGE_MAIN:?}" \
  --candidate "${MERGED_COMMIT:?}" \
  --reviewed-head "${REVIEWED_PR_HEAD:?}" \
  --go-version 1.26.12
```

The reviewed branch may have several commits. It must include the exact
base in its history. The merge must have that base as its only parent.
A different file mode, path, addition or deletion changes the tree and
stops the comparison. The report keeps both commit IDs and the shared
tree. Rerun the merge checks and verify publication at the merged ID.
An equal tree cannot carry over a binary attestation or an IVV decision.

## Check a compiler trial and its return

Use a disposable local clone and three independently chosen commit IDs.
The trial must be a direct child of the baseline. Its only changes must
be the exact compiler pins and their builder messages. The return must
be a direct child of the trial with the original tree, including file
modes. This narrow comparison refuses dependency edits even if the return
would undo them. Review a combined update in a separate impact plan.

```bash
python3 -B scripts/ci/v5_source_review.py \
  --repository "${REVIEW_REPOSITORY:?}" \
  --base "${BASELINE_COMMIT:?}" \
  --candidate "${TRIAL_COMMIT:?}" \
  --go-version "${REVIEWED_GO_PATCH:?}" \
  --baseline-go-version 1.26.12 \
  --rollback "${RETURN_COMMIT:?}"
```

Check the two distinct change digests and the restored tree. A missing
input, stale setup step, temporary unrelated edit or incomplete return
requires new review. Preserve all three records and the failure. No command
here downloads a compiler or modifies Git. Version strings alone establish
neither patch support nor dependency compatibility. Verify the approved
toolchain archives, compare protocol and [resource measurements](PERFORMANCE_BUDGETS.md),
and exercise actual package rollback separately before adopting a patch.

### Compare both retained compiler downloads

For a trial with **both** build exports, add the following arguments to
the same invocation. Obtain the two Linux AMD64 SHA-256 values through
an authenticated review of the official Go downloads, independently of
the files. Use the exact baseline patch first and trial patch second.

```sh
--compiler-archives "${COMPILER_DIRECTORY:?}" "${BASELINE_GO_SHA256:?}" "${TRIAL_GO_SHA256:?}"
```

Use an absolute, private 0700 directory containing only the two original
`go<VERSION>.linux-amd64.tar.gz` files, each at most 256 MiB. The reader
derives their names from the reviewed return and trial, hashes both
without extracting them and checks for replacement through the last
rebuild inspection. Require two `compiler_archives` entries and nine
matching binary pairs. Stop on any error or missing result. The URLs
are derived references. The reader cannot establish where the files
came from or which archive a build worker actually installed. Verify
builder provenance and security advisories independently.

### Apply predeclared executable size limits

Before either build, have the reviewer approve the exact trial, return,
compiler archives and per-program limits. Keep that approval outside the
builds. Add this option to the paired trial command with
`--compiler-archives`. Use a separate budget for `--static-apk`.

```sh
--size-budget "${BUDGET_DIRECTORY:?}" "${BUDGET_SHA256:?}"
```

Use an absolute private 0700 directory containing only `budget.json`,
a reviewer-owned regular file with mode 0400 or 0600, no links and at
most 4096 bytes. Obtain its SHA-256 independently. Use a UTF-8 JSON
object with exactly the following fields and no duplicate keys.

| Field | Required value |
| --- | --- |
| `schema` | `syswarden.compiler-size-budget.v1` |
| `baseline`, `trial`, `restored` | Full commit IDs in the three-commit review |
| `compiler_sha256` | Array of two approved archive digests in baseline and trial order |
| `executable_format` | `pie` or `static-apk` for the reviewed pair |
| `approved_unix_ms` | Integer Unix milliseconds at or after the latest commit time and before the earliest build completion |
| `max_growth_bytes` | Objects named `trial` and `restored`, each mapping `syswarden-cli`, `syswarden-core` and `syswarden-tui` to integer limits from 0 to 134217727 |

Check `size_budget_sha256` and all six differences in
`size_growth_bytes`. Each difference subtracts the matching baseline
binary size. Any difference above its own limit stops the comparison.
Preserve failures and investigate before repeating with the approved
budget. The absolute 128 MiB file limit still applies.

Independently verify that approval preceded the actual start of work.
Completion timestamps alone cannot establish that fact. These paired
sizes leave `runtime_performance_verified` false. Measure package size,
allocations, memory, CPU and throughput in separate campaigns.

### Compare repeated runtime measurements

Approve both budgets together before building. For a fixed workload on
one Linux AMD64 profile, add the following option to the size comparison.

```sh
--runtime-comparison "${RUNTIME_DIRECTORY:?}" "${RUNTIME_BUDGET_SHA256:?}" "${MEASUREMENTS_SHA256:?}"
```

Obtain both digests independently. Use another absolute private directory
with the permissions above and only these four files. Retain the original
measurements, failed runs and collection logs privately.

| File | Required contents |
| --- | --- |
| `workload.bin`, `environment.bin` | Separate reviewed descriptions of the exact workload and test environment, each at most 1 MiB |
| `runtime-budget.json` | UTF-8 budget object, at most 4096 bytes |
| `measurements.json` | UTF-8 results object, at most 32768 bytes |

Use schema `syswarden.compiler-runtime-budget.v1`, the approved
`size_budget_sha256` and the same `approved_unix_ms` as the size budget.
Include `workload_sha256`, `environment_sha256` and a fixed positive
integer `operations` count. The last field, `max_regression_bps`, contains
`trial` and `restored` objects. Give each an integer limit from 0 to
9999 basis points for `allocations`, `peak_rss_bytes`, `cpu_ns` and
`throughput`. One hundred basis points equals one percent.

In the results use schema `syswarden.compiler-runtime-samples.v1`,
`runtime_budget_sha256`, `plan_sha256`, `rebuild_plan_sha256` and
`samples`. Supply nine consecutive sample objects in these three rounds.

1. Baseline, trial, restored.
2. Trial, restored, baseline.
3. Restored, baseline, trial.

For each sample set `role` in lowercase. Repeat the two description
digests and operation count. Record `started_unix_ms`, total
`allocations`, `peak_rss_bytes`, `cpu_ns` and `elapsed_ns` as integers.
Only allocations may be zero. Both builds must finish before the first
sample. The intervals must be complete, ordered and nonoverlapping.

Each round compares both other roles with its own baseline. A cost
increase or throughput drop above its limit stops the comparison.
Throughput uses the same operation count divided by elapsed time.
The reader compares ratios without rounding. Require three rounds and
nine samples in `runtime_rounds_compared` and `runtime_samples_compared`.
These checks cannot establish the reported measurements or the identity of
the running programs. Independently validate collection, package costs,
protocol behavior and native rollback before any toolchain decision.

## Compare source with the three executables

Add `--builds` and `--builds-sha256` together to include the
[offline build comparison](../../scripts/ci/v5_build_review.py). Without
these options the earlier commands still review source only. Use a trusted
Linux AMD64 workstation with procfs, Python 3, Git and an independently
verified Go reader that supports `go version -m -json`. Keep the tool and
its search path outside the candidate. The reader opens executable files
as data and never runs the reviewed binaries.

Prepare a private, quiescent directory (0700) containing only
`builds.json` (0600, at most 8192 bytes) and one directory per stage
(0700). Each stage contains only `opt/syswarden/bin/` with the three
named regular executables below. Use local, operator-owned copies.
Keep the executables at 0700, 0750 or 0755, at most 128 MiB each. Exclude
links and extra files. Preserve the original evidence separately.

Use the following fields in the plan. Replace the illustrative strings
and numbers with independently recorded values before pinning the exact
bytes of the plan. Obtain its SHA-256 digest from a trusted review channel.
A digest calculated from the supplied directory alone gives no independent
evidence of origin.

```json
{
  "schema": "syswarden.build-plan.v1",
  "base": "<full parent commit>",
  "stages": {
    "candidate": {
      "commit": "<full candidate commit>",
      "go_version": "go1.26.12",
      "source_date_epoch": 1700000000,
      "built_unix_ms": 1700000010000,
      "executables": {
        "syswarden-cli": "<CLI SHA-256>",
        "syswarden-core": "<Core SHA-256>",
        "syswarden-tui": "<TUI SHA-256>"
      }
    }
  }
}
```

```bash
python3 -B scripts/ci/v5_source_review.py \
  --repository "${REVIEW_REPOSITORY:?}" \
  --base "${REVIEWED_BASE_COMMIT:?}" \
  --candidate "${REVIEWED_CANDIDATE_COMMIT:?}" \
  --go-version 1.26.12 \
  --builds "${PRIVATE_BUILD_EXPORT:?}" \
  --builds-sha256 "${REVIEWED_PLAN_SHA256:?}"
```

Use lowercase hexadecimal digests. The source epoch is the Git committer
time in seconds. Record build completion in Unix milliseconds, at or
after that epoch and before review. In the squash comparison the
`candidate` stage must carry binaries rebuilt at the merged commit.
Identical source trees cannot substitute the pre-merge binaries.

For a [compiler trial and return](#check-a-compiler-trial-and-its-return),
add the same two options to the three-commit command. Replace the
`candidate` entry and directory with exactly three stages, each using
the same fields. Keep the baseline commit in the top-level `base` field.

| Stage | Required commit | Compiler |
| --- | --- | --- |
| `baseline` | Original base | `go1.26.12` |
| `trial` | Compiler-only change | Exact reviewed Go 1.27 patch |
| `restored` | Commit restoring the original tree | `go1.26.12` |

The completion times must increase in this order. All nine binaries need
distinct digests because their identities include the module and commit.
The reader compares the source declarations, pinned bytes, ELF layout,
Go version, module, target, build flags and clean Git metadata. This
default profile covers Linux AMD64 v1 PIE builds with CGO disabled and
trimmed paths. Use the paired static profile below for Alpine.

A successful `syswarden.build-review.v1` record contains the source report,
plan digest, ordered stages and count of executables compared. A final
reread includes the earlier stages. This detects observed changes without
creating an atomic snapshot. A refusal produces no report. Retain the
failed evidence and repeat with a complete trusted export. The result
does not authenticate the compiler, prove reproducibility, authorize
publication or replace native rollback tests and protected IVV.

## Compare a second build

For an independent rebuild of the same revision, repeat the build in a
separate clean workspace. Keep both sets of outputs, logs and plans under
independent custody. Each export uses the directory layout and plan above.
Record each actual completion time. Each second build must finish later
than its first counterpart, with the same commit, source epoch, compiler
and executable digests. A copy of the original output cannot establish
reproducibility. Verify the builders, inputs and provenance separately.

This example checks two builds of a squash merge. Set `PRIVATE_REBUILD_EXPORT`
to the second export and `REVIEWED_REBUILD_SHA256` to its independently
approved `builds.json` digest. The first export and both plans must
identify the merged commit.

```bash
umask 077
python3 -B scripts/ci/v5_source_review.py \
  --repository "${REVIEW_REPOSITORY:?}" \
  --base "${PRE_MERGE_MAIN:?}" \
  --candidate "${MERGED_COMMIT:?}" \
  --reviewed-head "${REVIEWED_PR_HEAD:?}" \
  --go-version 1.26.12 \
  --builds "${PRIVATE_BUILD_EXPORT:?}" \
  --builds-sha256 "${REVIEWED_PLAN_SHA256:?}" \
  --rebuilds "${PRIVATE_REBUILD_EXPORT:?}" \
  --rebuilds-sha256 "${REVIEWED_REBUILD_SHA256:?}" || exit 1
```

Require exit status zero and schema `syswarden.rebuild-review.v1`.
Compare `plan_sha256` and `rebuild_plan_sha256` with the independent
pins. A candidate has six inspected files and three `matching_pairs`.
Each stage lists the size in bytes, SHA-256 and count of recognized
[migration markers](REPORTING_RETIREMENT.md) per executable in `binaries`.
Review those counts against the source. Never copy binary contents into
a public report.

For a compiler trial, add both option pairs to the
[three-commit command](#check-a-compiler-trial-and-its-return).
Expect eighteen files and nine matching pairs. Compare sizes across
the three stages. Only compare byte identity between builds of the
same stage. The baseline and return embed different commit IDs.
An incomplete stage, a repeated plan, a changed executable or an
observed replacement during comparison stops the review. Preserve both
sets privately and investigate before retrying. Record package signatures,
native lifecycle results and release acceptance separately.

## Compare the Alpine outputs

Repeat the two-export command with `--static-apk` and two independently
pinned static exports. Use only the executables from the Alpine staging
tree. The same three stages apply to a compiler trial and its return.
Require `syswarden.static-apk-rebuild-review.v1` and `static-apk` in
`executable_format`. The reader checks Linux AMD64 ET_EXEC headers,
rejects dynamic or interpreter segments and requires Go build mode `exe`.
The default PIE and static readers reject each other's outputs.

For an actual candidate at the development baseline, use the
[combined mirror check](PACKAGE_ORIGIN_REHEARSAL.md#compare-the-mirror-with-two-builds)
to compare both pairs with the six archives. Record separate counts per
format. This preview cannot approve a compiler change or validate how
the binaries behave after installation.

For a [signed Debian comparison](DEBIAN_SIGNED_REVIEW.md#bind-paired-builds-to-the-signed-migration),
record the reviewed parent, `content_sha256` and `changes_sha256` with the
four plan digests. The reader recomputes impact from that parent and
requires the baseline Go patch for both profiles. Keep compiler trials and
returns separate. Neither a matching pair nor the signed review authorizes
adoption of a trial toolchain.
