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

## Remaining acceptance

| Issue | Rehearsed here | Remaining acceptance |
| --- | --- | --- |
| #221 | Check the complete ordered build history for a direct maintenance patch | Verify a supported maintenance transition and LTS terms |
| #222 | Keep each version's source impact and explicit exclusions separate | Review the remaining work packages and milestone evidence |
| #235 | Match the installation record to a retained package and preserve its identity | Native migration, interruption, recovery and rollback |
| #236 | Recheck updater signatures and compare paired builds with six archives per version | Protected IVV, native authentication, provenance and public verification |
| #252 | Screen both rebuild profiles and the archived files, including unselected packages | Effective protection, configuration and traffic after installed upgrades and restores |
| #264 | Check each version's compiler, commit and epoch across source, headers and both build pairs | Authenticate toolchains and evaluate compatibility, performance and rollback |
| #266 | Preserve each original build deadline through renewal and check the selected transfer | Approved routing, retention, outages and live origin checks |
| #267 | Exercise the staged restore commands and check that results omit private build inputs | Complete public guidance inventory and native examples after verified publication |
