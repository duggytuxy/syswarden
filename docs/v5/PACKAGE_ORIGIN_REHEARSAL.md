# Rehearse a v5 package download and restore offline

For the [full RPM migration](RPM_MIGRATION_REVIEW.md), keep the independently
reviewed channel digest with the exact campaign. A new discovery record
requires a new review even when the package bytes are unchanged.

Use this procedure on a private copy before considering a public cutover.
It reads a reviewed delivery and a separate copy of the proposed download
directory. It cannot change a channel, fetch a file, run a package hook,
install software or approve a release. The URLs are proposals. Existing
v4 clients still need their published assets.

To recheck the updater signature and all six archives for every retained
version, use the [archive restore procedure](PACKAGE_ARCHIVE_RESTORE.md).
It also compares the installed package's original digest for a v5 upgrade.

Perform the [member comparison](PACKAGE_ARCHIVE_REVIEW.md) separately
against the same delivery snapshot, commit and plan before relying on
export coverage. A faithful mirror can still reproduce a package whose
independently inspected export was incomplete.

For a full Debian 13 upgrade rehearsal, keep the same approved channel
and use the [migration comparison](DEBIAN_MIGRATION_REVIEW.md) to check
the archive contents and the retained history together.

For a [signed Debian migration comparison](DEBIAN_SIGNED_REVIEW.md),
retain the previous discovery record independently. Check the current
channel at review time and again at verification. Renew the review seal
if discovery changes. Keep rehearsal inputs outside the public origin.

## What changes during an update

A fresh installation selects `syswarden-base`. A standard v4 `syswarden`
installation keeps `syswarden`. A later v5 update keeps whichever of
the two standard packages is installed. The reader rejects an equal or
older version. Reinstallation, a change of package identity, a historical
optional profile and a downgrade need separate review. Check the installed
version, architecture and identity independently before choosing the inputs.

For an upgrade, `--installed-release` must equal the `previous_version`
of the reviewed transition in `binding.json`. The reader verifies that
version against the transition parent. A machine still on v4.10.4 cannot
use a v5.00.1 patch whose predecessor is v5.00.0. Stop and obtain a
separately reviewed migration plan for the installed version. Do not select
`fresh` to skip this check. Matching the version does not establish native
compatibility, support status or rollback eligibility.

One comparison covers **twelve objects**, even when selecting only one.
The set contains six Linux AMD64 packages, two detached Debian signatures,
the ordered checksum file, the Ed25519 updater manifest and signature, and
the source SPDX SBOM. A missing APK therefore blocks a Debian preview.
The set is a download inventory. It excludes release evidence held under
separate custody, including provenance and protected acceptance records.

## Prepare independent inputs

Use a trusted checkout of the reader, a trusted local Linux AMD64 account
without elevated privileges, Git, Python 3 and the project Go toolchain.
Keep all inputs under exclusive custody in separate, quiescent directories
with trusted ancestors. Use absolute paths without links. Source history
must be complete. Set the following shell variables from the review.

| Variable | Independently verified input |
| --- | --- |
| `CANDIDATE_REPO` | Local source repository with the exact product commit |
| `SOURCE_COMMIT` | Full lowercase 40-digit Git object ID for that product |
| `RELEASE_TAG` | Exact candidate version such as `v5.00.0` |
| `PRIVATE_SNAPSHOT` | [Original delivery snapshot](PACKAGE_DELIVERY_REVIEW.md#private-snapshot) including complete exports and controls |
| `REVIEW_SUPPORT` | Private directory containing only the three files described below |
| `BINDING_SHA256` | Approved digest of the exact bytes of `binding.json` |
| `MIRROR` | Private copy of the proposed releases root |
| `CHANNEL_SHA256` | Independently approved digest of one exact discovery record |
| `CHECKPOINT`, `PREVIOUS_SHA256` | Separate last accepted discovery directory and approved digest |

Do not obtain trusted digests from the mirror under review. A file hash
cannot identify the signer. Authenticate the review, the last accepted
sequence and the current clock independently. Stop on revocation, clock
uncertainty, ambiguous identity or any failed check.

The support directory uses mode 0700. Preserve the bytes of these files.

* `binding.json` uses schema `syswarden-origin-binding/v1`. Its exact fields
  are `schema`, `release`, `commit`, `plan_sha256`, `track_sha256`,
  `sbom_sha256` and `originating_transition`. The three digests cover the
  original `review.json`, `track.json` and SBOM respectively. The transition
  object contains only `commit`, `prefix` and `previous_version`. Use lowercase
  SHA-256 and a maximum binding size of 16 KiB.
* `track.json` is the original independently reviewed
  `syswarden-release-track/v1` classification, at most 16 KiB. Only the
  intermediate validation track with both approval flags false is eligible.
  The reader checks the actual transition, parent, version arithmetic,
  commit subjects and up to 1,024 single-parent follow-ups. The full
  version controller and protected IVV process remain separate.
* `syswarden-sbom.spdx.json` is the exact source SBOM, at most 4 MiB.
  The five reviewed Go application paths must agree with the committed
  modules. The sixth application is `scripts/ci/fpm/Gemfile.lock`. The
  reviewer compares its package names and versions with the checksum list
  from that same commit. An edited worktree cannot supply a missing lock.
  Verify the [tool archives](PACKAGE_BUILD_TOOLS.md) independently.
  The catalog in all six package exports must match the committed
  `src/core/syswarden-core/signatures.json`.

## Inspect the inventory

Use Bash in the trusted checkout. This example selects a fresh Debian
installation. Substitute `rpm` or `apk` for the other standard formats.
The output includes the immutable selection and verification URLs.

```bash
umask 077
review=(
  --repository "${CANDIDATE_REPO:?}"
  --directory "${PRIVATE_SNAPSHOT:?}"
  --support "${REVIEW_SUPPORT:?}"
  --binding-sha256 "${BINDING_SHA256:?}"
  --release "${RELEASE_TAG:?}"
  --commit "${SOURCE_COMMIT:?}"
)
selection=(--family deb --installation fresh)
python3 -B scripts/ci/v5_origin_review.py inventory \
  "${review[@]}" "${selection[@]}" || exit 1
```

For a standard v4.10.4 upgrade, replace the selection before running the
inventory and comparison. The following example retains the full package.

```bash
selection=(--family deb --installation syswarden --installed-release v4.10.4)
```

The inventory digest covers only the sorted list of objects. Each contains
`filename`, `size`, `sha256` and `url`. Use filename order and compact ASCII
JSON with sorted object keys and no trailing newline. The selected family and
installed identity never change this digest. A separate authority must
review the inventory before issuing a discovery record.

## Compare a copy

The proposed `latest/channel.json` contains a single canonical
[stable record](../../scripts/ci/v5_origin_channel.py). Its fields are
`schema` (`syswarden-origin-channel/v1`), `channel` (`stable`), `release`,
`commit`, `inventory_sha256`, `sequence`, `issued_at` and `expires_at`.
Use the same compact sorted JSON encoding, at most 4 KiB, and whole UTC
Unix seconds. The validity window is at most 24 hours with an exclusive
end. Check freshness before and after the comparison.

Keep one `channel.json` in each of `latest/` and the separate checkpoint
directory. Keep all twelve objects under the exact version, for example
`v5.00.0/`. These three directories must be private, mode 0700. The reader
rejects extra entries, multiple links, symbolic links and unsafe file modes.
It reads the proposed discovery file once. All object names come from the
reviewed inventory. It never follows mirror-provided links or redirects.

```bash
python3 -B scripts/ci/v5_origin_review.py rehearse \
  "${review[@]}" "${selection[@]}" \
  --origin "${MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" || exit 1
```

Only for an independently approved initial sequence of 1, replace both
previous-record arguments with `--first`. Never use this option to bypass
a lost checkpoint. Exact replay requires a still-current record. Renewal
requires the next sequence, later issuance and unchanged version contents.
A higher version also requires a different commit and inventory.
For a version change the previous checkpoint must identify the declared
source version within 1,024 first-parent steps of the target. Use complete
history without grafts. A matching source tree on another branch cannot
establish that relationship.

If a transfer stops, keep the previous version and checkpoint intact.
Restore a separate copy from the reviewed backup, rerun the comparison
and compare the inventory digest. Discard incomplete results. An outdated
or unavailable record requires fresh independent authorization. The tool
never writes the checkpoint. A restored download copy cannot authorize an
installed package rollback.

## Compare the mirror with two builds

Use the [paired export layout](SOURCE_REVIEW.md#compare-a-second-build)
for the exact candidate and its single parent `BUILD_BASE`. Prepare two
private PIE exports for DEB and RPM, and two separate static exports for
APK. Each has one `candidate` stage. Supply four absolute directories and
the four independently approved digests of their `builds.json` files.
The example selects a fresh Debian package for an approved first sequence.
For an existing channel replace `--first` with both checkpoint options above.

```bash
python3 -B scripts/ci/v5_origin_review.py rehearse \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --directory "${PRIVATE_SNAPSHOT:?}" --support "${REVIEW_SUPPORT:?}" \
  --binding-sha256 "${BINDING_SHA256:?}" --release "${RELEASE_TAG:?}" \
  --origin "${MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --family deb --installation fresh --first --build-base "${BUILD_BASE:?}" \
  --pie-builds "${PIE_EXPORT:?}" "${PIE_SHA256:?}" "${PIE_REBUILD:?}" "${PIE_REBUILD_SHA256:?}" \
  --apk-builds "${APK_EXPORT:?}" "${APK_SHA256:?}" "${APK_REBUILD:?}" "${APK_REBUILD_SHA256:?}"
```

Require a zero exit status and `syswarden-origin-rebuild-preview/v1`.
Check the source inventory, four plan digests, six matching binary pairs
and 18 archive comparisons under `rebuilds`. This mode checks the header
compiler and source epoch, decodes all six archives and repeats the private
input checks after mirror comparison. A mismatch in an unselected package
also stops the preview. Keep the prior checkpoint and investigate the
originals on refusal. A simpler inventory or mirror preview cannot supply
this evidence. Independent provenance, native signature verification,
installed behavior, rollback and protected IVV remain separate checks.

All four builds must finish strictly before the earliest discovery of the
target in the supplied checkpoint pair. Compare the build timestamps in
milliseconds with `issued_at` in seconds multiplied by 1,000. For the first
sequence or a version change, use the new record. For replay or renewal,
use the previous record. A signed migration also requires completion before
its first approval. This command sees at most two records. Use the
[complete history comparison](PACKAGE_ARCHIVE_RESTORE.md) to check older
announcements. Preserve discrepancies and review the original clocks.

The [paired migration command](DEBIAN_SIGNED_REVIEW.md#bind-paired-builds-to-the-signed-migration)
also checks the signed Debian history. It keeps discovery and the version
directory under observation through the history and final input checks.
Use a private, quiescent copy. Replacement of a checked file, even with
identical bytes in an unselected package, can invalidate the comparison.
These observations cannot guarantee an atomic snapshot.

## Check one patch against the previous checkpoint

This offline example uses synthetic versions. The installation and the
separately approved sequence 1 checkpoint both refer to `v5.00.0`. The
proposed sequence 2 refers to `v5.00.1`. Set the target variables and
the prior checkpoint pair from the [independent inputs](#prepare-independent-inputs).
Choose `FAMILY` and `INSTALLATION` from the machine's verified package
record. These example rows cover all three formats.

| `FAMILY` | `INSTALLATION` | Expected target filename |
| --- | --- | --- |
| `deb` | `syswarden` | `syswarden_5.00.1_amd64.deb` |
| `rpm` | `syswarden-base` | `syswarden-base-5.00.1-1.x86_64.rpm` |
| `apk` | `syswarden` | `syswarden_5.00.1_x86_64.apk` |

```bash
umask 077
python3 -B scripts/ci/v5_origin_review.py rehearse \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release v5.00.1 --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family "${FAMILY:?}" --installation "${INSTALLATION:?}" --installed-release v5.00.0 \
  --origin "${MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" || exit 1
```

Specify each `inventory` or `rehearse` option once. Require exit status
zero, sequence 2, the expected channel and inventory digests and both
`mirror_compared` and `updater_signature_verified` set to true.
Check `selected_url` and every `verification_urls` entry against the
same proposed `https://syswarden.io/prod/linux/releases/v5.00.1/` path.
Expect the manifest, its signature, checksums and SBOM for all three
formats. DEB also needs the detached `.asc` signature.

After resolving discovery once, the reader stays on that version even
if `latest` advances. It keeps the independent checkpoint open and
rechecks the delivery records, assets and source support files after
reading the mirror. A changed checkpoint or failed comparison requires
a fresh review using the independently approved originals. Discard
partial output. This sequential check cannot establish an atomic snapshot,
the identity of the installed archive or native compatibility. Use the
[archive restore procedure](PACKAGE_ARCHIVE_RESTORE.md) to compare a
retained package digest and a staged copy. For a direct correction, use the
[staged patch comparison](PACKAGE_ARCHIVE_RESTORE.md#check-a-staged-maintenance-patch-against-paired-builds)
to bind the same transfer to the reviewed builds and the first announcement.

## Restore a complete history

Use `restore` on a separate, quiescent copy to check the retained releases
together. A single `rehearse` comparison only checks the selected version.
Keep the original backup and all independent checkpoints outside the copy.
Authenticate the last accepted checkpoint and every earlier pin separately.
Restoring both the mirror and its trusted pins from the same old backup
can hide a rollback.

This example uses a synthetic upgrade of the full Debian package from
`v5.00.1` to `v5.00.2`. Set the source, binding, support and snapshot inputs
above for the target. Prepare the following directories with mode 0700.

| Input | Contents |
| --- | --- |
| `FIRST_CHECKPOINT`, `FIRST_SHA256` | Sequence 1 for `v5.00.0`, only `channel.json` and its separately approved digest |
| `CHECKPOINT`, `PREVIOUS_SHA256` | Last accepted sequence 2 for `v5.00.1`, only `channel.json` and its separately approved digest |
| `RESTORED_MIRROR` | Only `latest/` and the three version directories, with twelve objects per version |
| `CHANNEL_SHA256` | Independent pin of the live sequence 3 record in the copy's `latest/channel.json` |

```bash
umask 077
python3 -B scripts/ci/v5_origin_review.py restore \
  --repository "${CANDIDATE_REPO:?}" --commit "${SOURCE_COMMIT:?}" \
  --release "${RELEASE_TAG:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --family deb --installation syswarden --installed-release v5.00.1 \
  --origin "${RESTORED_MIRROR:?}" --channel-sha256 "${CHANNEL_SHA256:?}" \
  --earlier "${FIRST_CHECKPOINT:?}" "${FIRST_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}" || exit 1
```

Supply one `--earlier DIRECTORY SHA256` pair for every checkpoint before
`--previous`, starting at sequence 1 in order. Include all renewals. Only
`--earlier` may repeat. Spell every option in full. Keep each checkpoint
in a different directory, separate from the copy's `latest/`. For
an exact repeat after sequence 3 has independently been accepted, move
sequence 2 to a second `--earlier` pair and use a separate checkpoint of
sequence 3 as `--previous`.
An expired historical record can establish continuity. The selected
record must still be live when the comparison finishes.

Restore supports sequences 1 through 64 and up to eight distinct releases,
including the selected version. At sequence 64 only an exact replay remains
possible. Each earlier source must have its
declared version and occur within 1,024 first-parent steps of its
successor. Use complete, trusted source history without grafts. A renewal
keeps the original source and inventory. The reader hashes each distinct
directory against the original inventory and repeats the current delivery
review. It holds every checkpoint and the restored directories open and
checks for observed file changes through that review. It does
not create an atomic snapshot or reauthenticate historical signatures.

On success, compare `checkpoint_sha256` in order and each entry in
`restored_releases` with the independent records. The example checks 36
objects. Only the current release supplies a selection. If a checkpoint
is missing, a bound is exceeded or any byte differs, stop. Keep the
independent history intact, recover the original inputs in a separate
directory and repeat the entire check. Never truncate the history,
reissue a digest from the suspect copy or use `--first` to recover.
This procedure cannot advance a checkpoint or authorize a downgrade.

## Reproduce the checks

```bash
python3 -B -m unittest scripts/ci/v5_origin_channel_test.py \
  scripts/ci/v5_origin_files_test.py scripts/ci/v5_origin_review_test.py \
  scripts/ci/v5_origin_restore_build_test.py
```

The [integration fixtures](../../scripts/ci/v5_origin_review_test.py)
use synthetic package bytes, a real ephemeral updater signature and
simulated native verification results. The reader compares earlier native
signature records. It does not reauthenticate native signatures, verify
attestations, serve HTTP, test native package-manager indices or validate
a live repository. A matching copy is intermediate engineering evidence.

## Remaining acceptance

| Issue | Exercised here | Still required |
| --- | --- | --- |
| #221 | Single source lineage, version transition, no approval by preview | Reviewed release impact, LTS scope and protected IVV |
| #235 | Standard identity retention, first-parent source continuity and repeat restore | Native migration, interruption, rollback, removal and reinstall |
| #236 | Commit, classification, source SBOM, catalogs and authenticated updater inventory | Independent provenance, protected producer and signed release acceptance |
| #266 | Single discovery read, checkpoint sequence and local comparison of every retained version | Storage and routing approval, durable retention, caches, outages and live downloads |
| #267 | Offline restore command exercised on three synthetic releases and immutable verification URLs | Full wiki and site inventory, native examples and coordinated publication |
