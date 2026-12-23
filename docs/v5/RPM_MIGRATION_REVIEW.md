# Review an AlmaLinux RPM migration offline

Use this check to determine whether retained records describe the same
machine, archives and build through an interruption and two restores. The
only profile is `RPM-A10` on AlmaLinux 10.2, Linux AMD64, SELinux enforcing,
with the standard full `syswarden` package. The comparison follows
`4.10.4-1.x86_64` to the proposed `5.00.0-1.x86_64`.

The reader cannot establish whether the original scriptlets support
[stopped-target maintenance](NATIVE_PAYLOAD_UPDATE.md). Check that separately
before planning a trial. Never run a transaction on the strength of a report.
Base packages, legacy extensions, online upgrades and reinstalls are outside
this profile.

## Establish independent trust

1. Use an unprivileged Linux AMD64 account with a trusted reader, Python 3,
   Git, OpenSSL with Ed25519 support, procfs and a trusted Go toolchain
   supporting `go version -m -json`. Set up the
   [independent inputs](PACKAGE_ORIGIN_REHEARSAL.md#prepare-independent-inputs)
   and complete the [archive review](PACKAGE_ARCHIVE_REVIEW.md). Preserve
   native signature results and the mapping of the original RPM to the
   installation under separate custody.
2. Keep the originals private and unchanged. Work on separate, stationary
   copies outside Git and CI. A reviewer must inspect the original approvals,
   clocks, host identity, backup, access checks and packet evidence. A hash
   cannot show that a host was reachable or a packet took the claimed path.
3. Obtain the approved digest of the exact campaign bytes (`EVIDENCE_SHA256`),
   the current reviewer public key digest (`REVIEWER_KEY_SHA256`) and all
   revoked key digests from independent protected sources. The reader rejects
   updater keys for this role. It cannot discover new revocations offline.
   Stop if the trusted time, key status or any required input is uncertain.

## Read the history

The two non-overlapping authorizations cover maintenance and reboot on the
same machine with the same two archive digests. Each attempt also needs
separate reviews of the running system and the stopped target. The first
window includes the independent SSH check, verified backup and restore
test. Each window must include its own return to the original configuration.

| Boot | Ordered records | Required interpretation |
| --- | --- | --- |
| 1 | `initial` | Establish the original installation and effective configuration. |
| 2 | `interrupted`, `offline_recovery` | Keep the disk exclusive, isolated and stopped. The installed state remains unknown through pending return. |
| 3 | `recovered`, `reloaded` | Bind the closure to the execution and pending receipt. Check the running v5 system before and after reload. |
| 4 | `rebooted` | Recheck after a new boot. |
| 5 | `restored` | Verify v4 against the original backup. |
| 6 | `repeat_rescue` | Repeat with new authority and retain the second pending receipt. |
| 7 | `repeated` | Verify the second cold return to v5. |
| 8 | `final_restore` | Verify the second restore from the same backup. |

The original RPM must match the [published digest](../releases/v4.10.4/RELEASE_SHA256SUMS.txt)
and the native selector's size of 17,303,647 bytes. A new review of a
same-version rebuild cannot change that identity.

For both attempts, retain the exact ordinary review, stopped scope,
execution plan, pending record and closure in their respective files.
The reader compares the machine, three boots, both archive identities,
CLI digest, four scriptlet roles and selected journal links. It verifies
each controller signature over the original cold return challenge against
the key digest in the ordinary review. The reviewer must independently
check controller authority, scriptlet bodies and the complete native
journals. The closure still declares `runtime_activation_pending` true.
Check actual activation and service health separately.

Each stage binds the preceding log digest after the initial observation.
The root filesystem, unrelated packages, installation reasons and unrelated
configuration must agree throughout. Live observations also require independent
SSH access, a denial check, cron and unchanged unrelated services and filtering.
The reader compares these recorded claims. It does not execute them.

For `recovered`, `reloaded`, `rebooted` and `repeated`, retain a distinct
[forwarding receipt](FORWARD_OBSERVATION.md) with matched input, ingress and
forward paths. Each window must be shorter than 30 seconds from its earliest
bound. Compare the firewalld and NetworkManager bindings with the initial
client, API and container interfaces and zones. Check the selected API zone
in both runtime and permanent policy and preserve unrelated rules and Docker
forwarding. Keep separate IPv4 and IPv6 records. Correlate all three legs of
each successful proxy exchange. Verify blocked cases independently. A timeout
alone cannot establish a block.

## Assemble the private copy

Use an absolute `MIGRATION_RECORDS` directory with mode `0700` owned by the
reviewing account. Keep exactly 151 regular files on its filesystem, owned
by that account, with mode `0400` or `0600` and no links. Do not retain a
private key here. The [synthetic example](../../scripts/ci/v5_rpm_review_test.py)
shows the field relationships. Its approvals and observations are test data.

| Files | Names and purpose |
| ---: | --- |
| 4 | `campaign.json`, `review-seal.json`, `review-seal.sig`, `reviewer.der` |
| 2 | Original `syswarden-4.10.4-1.x86_64.rpm` and `baseline.bin` |
| 15 | `ssh.bin`, `backup-manifest.bin`, `restore.bin` and both sets of [prerequisites](../../scripts/ci/v5_rpm_history.py) |
| 14 | One `<stage>.log` per observation and one `<stage>.config` per live v5 observation |
| 24 | `<stage>-<family>-<case>.bin` for blocked, allowed and administrator checks |
| 20 | `<stage>-<kind>.bin` for bindings, runtime, permanent and forwarding at baseline and the four live v5 stages |
| 72 | Separate records for the nine [traffic cases](../../scripts/ci/v5_rpm_firewall.py) per family and live v5 stage |

Use `ipv4` and `ipv6` for the family and `initial` for the baseline. Each
ordinary record is limited to 1 MiB. Keep the four identical v5 configuration
exports as separate files. The [retirement screen](REPORTING_RETIREMENT.md)
checks known markers in the text exports. It cannot exclude network activity.

The `syswarden.rpm-migration-review.v1` campaign contains `schema`, `commit`,
`binding_sha256`, `inventory_sha256`, `go_version`, `host_sha256`,
`baseline_sha256`, `source_sha256`, `history`, `filters` and `interop`.
Keep the approved bytes exactly as reviewed.

Use the [seal format](../../scripts/ci/v5_migration_seal.py) with scope
`historical-comparison-only`. The reviewer signs the ASCII schema name
`syswarden.migration-review-seal.v1`, one zero byte and the exact seal JSON,
in that order. The JSON uses sorted keys, compact ASCII, no trailing newline
and at most 1024 bytes. It binds the commit, campaign, binding, channel,
reviewer and final observation time. Use a detached 64-byte Ed25519 signature
and the 44-byte DER SubjectPublicKeyInfo. Pin the SHA-256 of those DER bytes.
Review must follow the final observation and cover a channel already issued.
The seal expires within 24 hours of review. Both seal and discovery must
remain valid through completion.

## Compare the records

For a previously observed channel, use the protected checkpoint. Append
`--revoked-key-sha256` with its digest once for each revoked key.

```bash
python3 -B scripts/ci/v5_rpm_review.py \
  --repository "${CANDIDATE_REPO:?}" --directory "${PRIVATE_SNAPSHOT:?}" \
  --support "${REVIEW_SUPPORT:?}" --origin "${MIRROR:?}" \
  --evidence "${MIGRATION_RECORDS:?}" --evidence-sha256 "${EVIDENCE_SHA256:?}" \
  --commit "${SOURCE_COMMIT:?}" --binding-sha256 "${BINDING_SHA256:?}" \
  --channel-sha256 "${CHANNEL_SHA256:?}" --trusted-key-sha256 "${REVIEWER_KEY_SHA256:?}" \
  --previous "${CHECKPOINT:?}" --previous-sha256 "${PREVIOUS_SHA256:?}"
```

Only for a genuine first observation, replace both previous options with
`--first`. Recover a missing checkpoint before continuing an existing review.

A successful command emits one private `syswarden.rpm-migration-comparison.v1`
result. Check its commit, sequence, digests and stage statuses. Expect six
archives, three build records, two controller returns, 147 retained records
beyond the four review files and four historical filter samples. Compare
the three executable digests across both RPM identities. The reader
refuses drift even for an upgrade retaining the full package and rechecks
all six files after examining the evidence. Inspect both original builds
before retrying. The workspace, five module
directives and compiled programs must agree on `go1.26.12` or a separately
evaluated exact `go1.27.x` patch. Native signatures, current protection,
toolchain acceptance, installation and publication remain separate decisions.
Failure returns a nonzero status without a report. Retain the failed inputs,
recover independently verified originals and repeat the complete comparison.

## Remaining acceptance

| Issue | Component result | Outstanding work |
| --- | --- | --- |
| #221 | The reader requires the full standard RPM on one upgrade line and checks both returns to v4. | Verify LTS continuity with published assets and run release IVV. |
| #222 | The report distinguishes an interruption, a pending return and a verified observation. | Complete the remaining work packages and review milestone acceptance. |
| #223 | A dedicated reviewer key and an offline reader limit the authority of the comparison. | Review deployment boundaries, custody and recovery under the full threat model. |
| #224 | Versioned campaign, history, firewall, seal and result formats reject inconsistent records. | Check interoperability across producers and consumers with retained originals. |
| #230 | Two approvals bind the machine, package pair, maintenance and reboot to separate windows. | Exercise real transaction recovery, rollback and operator decisions in the native environment. |
| #232 | An independent Ed25519 seal covers the approved campaign and channel. Revoked pins fail. | Qualify capsule creation, key rotation, distribution and verification independently. |
| #235 | The reader follows a stopped target through recovery, reload, reboot, restore and repeat. | Establish scriptlet compatibility and run both attempts on an eligible native pair. |
| #236 | All six archive comparisons and three build records must refer to the reviewed candidate. | Complete the selected IVV matrix, protected acceptance and public asset verification. |
| #252 | The reader screens ten logs and four v5 configuration exports for retired reporting markers. | Verify runtime, migration, network and removal behavior on supported installations. |
| #264 | The build check requires agreement on one exact Go patch across the RPM and source. | Evaluate Go 1.27.x independently, including regressions, before any adoption. |
| #266 | The comparison checks the versioned directory and the discovery transition again before returning. | Verify the public origin, continuity, availability and recovery at cutover. |
| #267 | The instructions distinguish a private rehearsal from a supported download. | Update canonical guidance and stable references after verified publication. |
| #337 | The record reader restricts ownership, modes, links and file replacement and rechecks the directory. | Test unprivileged interference on deployed systems and across restarts. |
| #376 | The reader compares interface and zone bindings, both policy scopes and dual-stack Docker paths. | Verify real traffic, policy preservation and rollback across supported configurations. |
| #451 | Four historical receipt windows are checked separately from retained packet outcomes. | Run live loss, stale sample, safe repair and post-reboot checks. |
