# Review one change before v5 integration

Use two full commit IDs from an independent review of the protected branch
and the proposed single commit on top of it. If the branch advances, obtain
new pins and repeat the review. The same procedure works after a squash
merge with the actual merge commit and its direct parent. Compare the
content digest before and after the merge separately from the commit IDs.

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
