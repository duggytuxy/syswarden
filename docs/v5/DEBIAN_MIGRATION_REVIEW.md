# Review a Debian migration rehearsal offline

This page describes the v1 comparison. Use the [signed review](DEBIAN_SIGNED_REVIEW.md)
for separate consent to repeat the upgrade. Choose its
[v3 procedure](DEBIAN_SIGNED_REVIEW.md#compare-a-separately-approved-baseline)
to compare retained hardening, administrative access and both cold restores
against a separate baseline pin. All three profiles require the published
predecessor and the full candidate profile.

Use this check to answer a narrow question. Do the retained records of a
hardened Debian 13 rehearsal describe the same upgrade, binaries and
firewall observations as the approved package copy?

The supported comparison is `syswarden` on Linux AMD64, from `v4.10.4` to
the proposed `v5.00.0`. It keeps the full package identity. It makes no
change to the stable version, updater, package origin or host. The fixture
exercises a reader. Native migration and release IVV remain open.

## Decide whether the inputs are trustworthy

Use a trusted checkout of the reader on a private, unprivileged Linux AMD64
machine with Python 3, Git, OpenSSL, a trusted Go toolchain supporting
`go version -m -json` and procfs. Use a separate, trusted local Git repository
for the candidate. Keep inputs still throughout the check. Preserve the
originals separately. Work on private copies outside Git and hosted CI.

1. Complete [archive comparison](PACKAGE_ARCHIVE_REVIEW.md) and prepare the
   [origin rehearsal inputs](PACKAGE_ORIGIN_REHEARSAL.md#prepare-independent-inputs).
   Obtain the exact source commit, binding digest, channel digest and any
   previous checkpoint independently. Keep the approved native signature
   and header results under separate custody.
2. Have a reviewer verify the authorization for this machine and upgrade,
   independent SSH access, hardened baseline, pre-change backup, tested
   restore and the mapping of original package bytes to the old installation.
   Preserve the original records and clocks even when an attempt fails.
3. Review the eight observations and the independent packet records. Approve
   the SHA-256 of the exact `campaign.json` bytes through a separate trusted
   process. Do not derive approval from the directory being checked. If the
   records lack a trusted origin, stop.

The reader compares commitments and recorded decisions. It cannot infer
who authorized a change, authenticate a machine from a digest, prove an
SSH session worked or reconstruct packet outcomes from opaque files.
The v1 and v2 comparisons treat the baseline, access, backup and restore
prerequisites as opaque files. Their results cannot establish v3 continuity.
Keep historical records intact when preparing a new review.

## Keep the evidence together

Set `MIGRATION_RECORDS` to a separate absolute directory owned by the
reviewer with mode 0700. It contains exactly 43 nonempty files with mode
0400 or 0600, the same owner, one link each and no symlinks. The size
limit per file is 1 MiB except where listed below.

| Count | File | Contents |
| --- | --- | --- |
| 1 | `campaign.json` | Independently approved UTF-8 JSON, at most 128 KiB |
| 1 | `syswarden_4.10.4_amd64.deb` | Published original archive, exactly 17,015,594 bytes |
| 5 | `baseline.bin`, `approval.bin`, `ssh.bin`, `backup-manifest.bin`, `restore.bin` | Baseline and four prerequisite records in order |
| 8 | `<stage>.log` | One plain UTF-8 export per stage |
| 4 | `<stage>.config` | The same effective v5 configuration export at each v5 observation |
| 24 | `<stage>-<family>-<check>.bin` | Distinct probe records for the four v5 observations |

Use the [integration fixture](../../scripts/ci/v5_migration_review_test.py)
for the exact layout. The top-level keys are `schema`
(`syswarden.migration-review.v1`), `commit`, `binding_sha256`,
`inventory_sha256`, `go_version`, `host_sha256`, `baseline_sha256`,
`source_sha256`, `history` and `filters`. The source digest identifies the
previous DEB. The inventory digest identifies the twelve proposed download
objects. The separate channel digest pins discovery. Use lowercase SHA-256
hex and integer Unix milliseconds for observation times. Duplicate keys,
unrecognized fields and missing records invalidate the comparison.

### Read the sequence

The [history example](../../scripts/ci/v5_migration_history_test.py)
shows the required fields. The approval, SSH, backup and restore checks
must precede the initial observation. Each stage has a distinct log digest
and a non-overlapping window. All stages must agree on the machine,
baseline, unrelated package and configuration inventories, and record
independent SSH access. The first attempt cannot predate the candidate
commit. The Git timestamp alone cannot establish trustworthy time.

| Boot | Ordered stages | Recorded outcome |
| --- | --- | --- |
| 1 | `initial`, `interrupted`, `recovered`, `reloaded` | Old configuration, interrupted attempt, recovery to v5 and reload |
| 2 | `rebooted` | Same v5 package and configuration after restart |
| 3 | `restored`, `repeated` | Cold restore of the old state and repeat of the same upgrade |
| 4 | `final_restore` | Second cold restore using the original backup |

An interruption refers to the previous log and the attempted package.
Its installed version, package digest and configuration remain unknown.
Recovery must refer to the interruption. The repeated attempt must refer
to the first restore. Both restores must match the initial v4 configuration.

Provide [firewall samples](../../scripts/ci/v5_migration_filter_test.py)
for `recovered`, `reloaded`, `rebooted` and `repeated`. Each includes a
canonical [v2 forwarding receipt](FORWARD_OBSERVATION.md) with all three
paths matched. The capture must fall within the stage window and the
observation must be less than 30 seconds from the earliest acquisition
time. This measures freshness at the recorded observation only.

Use both `ipv4` and `ipv6`. Each needs separate `blocked`, `allowed` and
`administrator` checks with a passed result and the digest of the original
record. A topology receipt cannot serve as a packet test or an approval.
Review actual connectivity and the continued effect of unrelated rules
independently. A structural match cannot demonstrate either.

## Compare the copies

Set the variables from the reviewed inputs above, including the independent
`EVIDENCE_SHA256` for the campaign. Run from the trusted reader checkout.
Use this command only for the first observation of a channel.

```bash
python3 -B scripts/ci/v5_migration_review.py \
  --repository "${CANDIDATE_REPO:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --origin "${MIRROR:?}" \
  --evidence "${MIGRATION_RECORDS:?}" --evidence-sha256 "${EVIDENCE_SHA256:?}" \
  --commit "${SOURCE_COMMIT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --channel-sha256 "${CHANNEL_SHA256:?}" --first
```

For a subsequent observation replace `--first` with
`--previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}"`.
If the checkpoint is missing, recover the trusted copy before continuing.

The reader verifies the updater signature and compares all six archives
before selecting the full DEB. It compares all three exported executables
by digest, ELF layout and embedded Go settings without running them.
Both DEB identities must carry the same three executable digests. The
final evidence check rereads all six files and rejects replacements.
If the base package differs, stop and inspect the original builds and
both archives. This check grants no authority to switch identities.
The source epoch in the header record must match the candidate commit.
The workspace, five module directives, header reader and binaries must
agree on the Go version. The current baseline is `go1.26.12`. An exact
`go1.27.x` patch can be evaluated separately without adopting it.

A successful command emits one private `syswarden.migration-comparison.v1`
JSON result. Review the digests, sequence, stage statuses and counts.
The interrupted stage remains visible. The final check rereads the
versioned mirror, discovery and retained evidence. A failed comparison
returns a nonzero status without a result. Preserve the failed records,
recover a complete copy from trusted originals and repeat the entire check.
Never edit a failed observation into a pass.

The textual check for [retired reporting](REPORTING_RETIREMENT.md) is a
screen for known markers in exported text. It cannot rule out network
traffic. Native signatures are not reverified here. The command cannot
authorize installation, toolchain adoption, publication or IVV acceptance.

## Remaining acceptance

| Issue | Exercised by this comparison | Still required |
| --- | --- | --- |
| #221 | One reviewed upgrade lineage and unchanged full package identity | Confirm LTS scope and release decisions under IVV |
| #222 | Preserve the failed attempt alongside recovery and explicit limits | Review outstanding work packages, funding and acceptance decisions |
| #235 | Check interruption, two restores and repeat against one backup | Exercise the native migration, rollback, removal and reinstall matrix |
| #236 | Bind the commit, inventory, archive, header summary and executables | Verify the actual signed candidate through protected IVV and publication |
| #252 | Screen retained logs and effective v5 configuration exports | Verify installed state, runtime behavior and absence of outbound reporting |
| #264 | Compare baseline or exact evaluation patch across source and binaries | Run the proposed toolchain through compatibility, security and performance checks |
| #265 | Compare a hardened Debian 13 history, boot changes and SSH records | Perform the approved native rehearsal with independent access and restore checks |
| #266 | Compare all twelve objects and detect mirror changes during review | Validate live origin, retention, caching, outage recovery and downloads |
| #267 | Provide an offline procedure with checkpoint and recovery guidance | Verify and synchronize public instructions after the distribution decision |
| #451 | Check four historical topology samples and 24 packet records | Exercise live dual-stack enforcement, rule loss and safe recovery |
