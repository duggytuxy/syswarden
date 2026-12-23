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
two options may repeat. The limits are 64 sequences and eight releases,
including the live target. If the last checkpoint already matches the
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

| Issue | Rehearsed here | Remaining acceptance |
| --- | --- | --- |
| #235 | Match the installation record to a retained package and preserve its identity | Native migration, interruption, recovery and rollback |
| #236 | Recheck every updater signature, source binding and inspected package export | Protected IVV, native authentication, provenance and public verification |
| #252 | Screen exported controls and compare them to the actual archived members | Effective protection, configuration and traffic after installed upgrades and restores |
| #266 | Compare restored versions and the selected private transfer | Approved routing, retention, outages and live origin checks |
| #267 | Exercise DEB, RPM and APK transfer examples and reject stale bytes | Complete public guidance inventory and native examples after verified publication |
