# Verifying a journal export and rotating a segment

This guide covers the WP03 component in [issue #225](https://github.com/duggytuxy/syswarden/issues/225).
An authorized reader can compare a small receipt with a private original.
An authorized writer can open a successor while retaining every existing
publication. The running service does not collect, rotate or send these
receipts. The candidate adds a separate, explicit local read mode to the
core executable. It opens no listener. Published v4 packages do not
provide this mode.

The private [integrity review](INTEGRITY_REVIEW.md) uses `ReadPublishedWindow`
with separate raw-read authorization. It reuses the publication checks without
adding private input bytes to the receipt.

## What a receipt proves

A receipt covers one complete historical segment. It proves nothing about
events lost before submission. For example, an authenticated segment with
zero frames cannot distinguish a quiet sensor from an interrupted collector.
Every receipt therefore reports `upstream_coverage` as `unknown`.

1. Obtain the prior journal anchor, the authorized signer and the committed
   next anchor from independently protected state. Apply the current key
   policy and authorize access for this exact historical interval. A proposed
   next anchor returned by publication has not yet been committed.
2. Supply those inputs and explicit byte and frame ceilings in
   `contracts.JournalExportContext`. Pass a trusted private directory handle
   and segment basename to [`journal.ExportPublishedSegment`](../../src/core/syswarden-core/journal/export_linux.go).
   A missing checkpoint, pending publication, invalid signature, different
   signed fork, partial tail or late read or close failure yields no receipt.
3. Keep the segment, checkpoint, signature and trust inputs private. To
   check a receipt offline, [`contracts.VerifyJournalExport`](../../src/core/syswarden-core/contracts/v5/journal_export.go)
   takes its exact bytes, those three original byte sequences and the
   independent context. It authenticates the originals again and compares
   every byte of the rebuilt receipt. No key or identity from the receipt
   selects the source.
4. A recipient without the originals needs a separately authenticated result
   from the custodian. The receipt alone carries no signature or authority.
   Allow disclosure only after review. Repeated digests, byte sizes and counts
   can reveal correlations or confirm guesses about known inputs.

The [synthetic example](../../src/core/syswarden-core/contracts/v5/testdata/journal-export-two-events.json)
uses schema `syswarden.journal-export.v1`. Its compact JSON uses the exact
field order below, no trailing newline and at most 512 bytes. The fixture
file's final line feed is outside the wire representation. The verifier
rejects unknown versions, reordered or duplicate fields, alternate whitespace
and added fields. Never normalize a submitted receipt before verification.

| Field | Source |
| --- | --- |
| `schema` | Fixed version identifier |
| `integrity` | `authenticated_segment` after full verification |
| `upstream_coverage` | `unknown` |
| `checkpoint_sha256` | SHA-256 of the exact canonical checkpoint |
| `origin_sha256` | SHA-256 of the origin binding defined below |
| `segment_sha256` | SHA-256 of the exact binary segment, including framing |
| `segment_bytes` | Verified byte count as a decimal string |
| `frames` | Number of verified frames as a decimal string |

For the origin binding, concatenate ASCII `syswarden/journal-export/origin/v1`,
one zero byte, the 32-byte authorized Ed25519 public key, the 64-byte detached
signature and the checkpoint bytes. Digests use lowercase hexadecimal.
The receipt exposes no raw keys, signatures, source identifiers, event fields,
timestamps, paths or caller-provided digest strings. The binding does not
preserve an old authorization decision. A verifier must check the signer
against independently supplied scope and validity limits again.

For a private [integrity proof](INTEGRITY_PROOF.md), use `ReadBoundWindow`
with authorization for the entire raw window. It returns owned bytes and
the SHA-256 of the canonical receipt from that same locked read. A pending
publication, invalid anchor, busy lock or failed close returns neither.

## Account for each attempt

[`Segment.AppendAccounting`](../../src/core/syswarden-core/journal/append_accounting_linux.go)
returns one consistent snapshot even after close. Each completed call counts
once. Until saturation, `Attempts` equals the sum of the following outcomes.

| Outcome | Meaning and response |
| --- | --- |
| `Acknowledged` | The write, synchronization and readback succeeded. Retain the returned cursor. |
| `Full` | A byte or frame limit prevented the write. Stop accepting dependent work until there is capacity. |
| `Pressure` | The filesystem would lose the recovery reserve or cannot support a checkpoint. Preserve the input and obtain a new capacity assessment. |
| `Conflicts` | The expected cursor differed. Reconcile ownership before submitting new work. |
| `Invalid` | The observation failed encoding. Correct the input without inserting fictional events. |
| `Unavailable` | No write was attempted. Check for closure, freezing, an exhausted sequence or an earlier failure. |
| `Uncertain` | A write was attempted without a verified acknowledgement. Preserve the bytes for reviewed recovery. |

A retry against a poisoned handle counts as unavailable. It never writes a
second copy. Counters saturate visibly instead of wrapping. Reopening starts
new counters. They count attempts on one handle and cannot reconstruct losses
across a process exit, the upstream queue or a service restart. Never treat a
failed append as proof that no bytes reached storage.

## Rotate without evicting evidence

Use [`InspectRotationCapacity`](../../src/core/syswarden-core/journal/retention_linux.go)
for a read-only estimate. A failed inspection returns no usable subtotal.
Check `Pressure` and `RecoveryRequired` independently. A pending checkpoint
can require recovery even with ample space. A clean layout cannot authenticate
a signature or grant permission to retire a file.

[`CreateNextSegment`](../../src/core/syswarden-core/journal/rotation_linux.go)
requires a complete ordered list of retained publications with their own
independent trust inputs. It checks each segment and the chain between them,
rechecks directory capacity and creates the successor exclusively under one
cooperating-writer lock. It checks cancellation between segments and before
creation. Once creation begins, synchronization must finish. The next
publication must match the complete predecessor anchor even when another
valid checkpoint names the same event cursor.

Keep the ordered list, authority keys and anchors immutable during rotation.
The writer retains a bounded copy and compares it with the original before
creation. It also checks the directory and every authenticated segment and
checkpoint again after the last cancellation check. Replacing an earlier
file with an identical copy can leave the inventory counts unchanged.
The [rotation tests](../../src/core/syswarden-core/journal/rotation_linux_test.go)
show that the identity change still stops creation. Preserve all copies,
reconcile the retained interval and obtain fresh authority on refusal.
Metadata sampling cannot detect every change between checks.

Use a separately trusted [continuity store](JOURNAL_CONTINUITY.md) and obtain
fresh authority before each operation. The initial `CreateSegment` primitive
does not check retained history. Never use it to bypass a refused rotation.
On interruption, preserve every uncheckpointed file and follow the
[reviewed recovery procedure](JOURNAL_RECOVERY.md). A previously verified
segment remains readable even when its successor is incomplete.

The [proposed profile](PERFORMANCE_BUDGETS.md) allows up to 60 segments,
including the active writer. The estimate counts allocated blocks in the
private directory and budgets 480 MiB for segments, 24 MiB for metadata
and 8 MiB for recovery. It considers temporary checkpoint files, free blocks,
inodes and read-only mounts. Btrfs can report both inode counts as zero
because it [allocates inodes dynamically](https://btrfs.readthedocs.io/en/stable/Administration.html).
A zero available count in a fixed pool still prevents rotation. Unknown files,
links, unsafe ownership or an oversized inventory prevent a usable estimate.

The lock coordinates cooperating local clients. It cannot reserve disk space,
control unrelated writers, account for other directories or enforce filesystem
quotas. Rotation can reread up to 59 retained segments under this lock, one at
a time, with an additional digest pass. No automatic archival, time-based
eviction or deletion policy is enabled. Stop dependent mutations when
mandatory evidence cannot be retained.

## Reproduce the component checks

Run from the repository root on Linux AMD64 with the pinned Go toolchain.

```sh
go test -p=1 -count=1 -run '^TestJournalExport' ./src/core/syswarden-core/contracts/v5
go test -p=1 -count=1 -run '^Test(SegmentAppendAccounting|ExportPublishedSegment|RotationCapacity|JournalRotation)' ./src/core/syswarden-core/journal
go test -p=1 -count=1 -race ./src/core/syswarden-core/contracts/v5 ./src/core/syswarden-core/journal
```

The tests use synthetic observations, a public test key and private temporary
directories. They exercise ambiguous signed history, an interrupted writer,
late failures, a full inventory and concurrent submissions. The separate
cross-UID and authority executable gates require their dedicated fixtures.
The component tests do not establish device power-loss durability, a timed
reboot recovery, sustained production throughput or release IVV.

## Request a historical receipt through the candidate core

The [core entry point](../../src/core/syswarden-core/main.go) now accepts
one argument, `--v5-journal-receipt`, from an authorized local launcher.
Keep the service invocation argument-free. Unknown and extra arguments
stop startup. After the removal and native update checks, a review exits
before loading the service configuration or starting any network, logging
or firewall work. A refusal never selects the service path.

Use only an independently verified candidate binary. An older executable
can ignore arguments and start its service. Never probe for this feature
by invoking an unknown version. This is a private descriptor protocol,
not an interactive command or a source of new grants.

1. Authenticate the requester and the permitted recipient. Resolve the
   current signer policy and both historical continuity anchors from
   independent protected records. Verify the approved executable before
   opening the handoff. Do not copy trust from the segment.
2. Open the private journal directory read-only on descriptor 3. Use a
   directory owned by the reader with mode 0700. Keep exclusive control
   of both the directory handle and the review process.
3. On descriptor 4 pass the compact Go JSON encoding of
   [ReviewGrant](../../src/core/syswarden-core/journal/review_linux_amd64.go)
   in declaration order. Use at most 8,192 bytes without a newline.
   Set `Schema` to `syswarden.journal-review.v1`, `Device` and `Inode`
   to the opened directory identity and `Segment` to its exact segment
   basename. Set `From` and `Until` to positive Unix seconds covering
   at most 60 seconds with an exclusive end. `Trust` is the independently
   resolved `JournalExportContext`, including both scan bounds.
4. Use an anonymous non-executable memory file owned by the reader,
   mode 0400 and read-only at offset zero. Require the write, grow,
   shrink, seal and execute seals. Use a fresh private anonymous pipe
   for stdout. Reject named pipes and mixed output. Close unrelated
   descriptors before starting the process. Maintain a private read lease
   through delivery. The reader holds the cooperating journal lock during
   authentication and the final clock, descriptor and metadata checks.
   It closes the segment and releases the lock before writing the receipt
   so a stalled recipient cannot delay a cooperating writer. The launcher
   still owns the external read lease. The reader checks elapsed time
   against the remaining grant before writing.
   These observations cannot rule out every intervening change.
5. Require successful exit and one exact receipt before accepting anything.
   Verify it independently against the protected original with
   `VerifyJournalExport`. Discard output on failure. Recheck access,
   expiry and revocation before further delivery.

The seals protect bytes, not the identity of the launcher. An arbitrary
caller can prepare its own inputs and can inspect only what its operating
system rights permit. Do not grant extra privileges to run a review.
A trusted launcher must enforce revocation, recipient control and deadlines
during delivery. The reader samples authorization again before writing.
It cannot retract released bytes. It neither consumes a grant nor advances
an anchor. Fresh authorization and immutable package verification on an
installed host still need independent validation.

## Check an existing receipt with a separate comparison grant

A reviewer can now compare the exact output from the private receipt
command with a new authenticated read of the original publication. This
is a second operation. Obtain a new authorization for the comparison and
resolve both continuity anchors and signer policy independently. Never
take these values from a receipt, the journal or an earlier grant.

Use the same verified candidate, directory, access restrictions, sealed
memory file requirements, time limits and private launcher as above.
The service remains argument-free. For the comparison child use exactly
`--v5-compare-journal-receipt` and the following descriptors.

| Descriptor | Input |
| --- | --- |
| 3 | Private journal directory opened read-only |
| 4 | Independently authorized canonical `ReviewGrant` with schema `syswarden.journal-compare.v1` |
| 5 | Original receipt bytes in a separate sealed read-only memory file at offset zero, at most 512 bytes |

The two schemas cannot substitute for one another. Keep the receipt
unchanged, including field order and the absence of a trailing newline.
The comparison reproduces the receipt under the journal lease and checks
the entire byte string. It does not interpret any receipt field as an
instruction, key or selector. A pending checkpoint, a changed descriptor,
expired authorization or unresolved removal blocks the comparison.
Resolve a pending publication through the original recovery procedure.
The comparison never repairs it or advances the journal cursor.

Require successful process exit and empty standard output. Treat any
other outcome as no match or an incomplete check. The child never
returns a corrected receipt. Keep the comparison outcome private and
recheck recipient authorization and freshness before relying on it.
A match says nothing about current enforcement, events lost before
collection or permission to distribute the original evidence.

## Compare two receipts across a rotation

Use a verified candidate that implements `--v5-compare-journal-pair`.
Pass that option alone to a dedicated child. Never probe an unknown
service executable with review arguments. The trusted launcher must
authorize disclosure of the relationship between two publications.
Possession of two single grants does not establish that permission.

1. Supply the private directory on descriptor 3 as above.
2. On descriptor 4 provide at most 8192 bytes of canonical Go JSON for
   `ComparePairGrant`. Use schema `syswarden.journal-compare-pair.v1`,
   the directory device and inode, and positive Unix seconds for
   `From` (inclusive) and `Until` (exclusive), at most 60 seconds apart.
   Pin exactly two distinct `RetainedSegment` entries in `Publications`,
   earlier first. Obtain both authorities and anchors independently of
   the journal and receipts. The entire expected next anchor of the
   first publication must equal the starting anchor of the second.
3. Put the original earlier and later receipts on descriptors 5 and 6
   respectively, at most 512 bytes each. Apply the same private, sealed,
   read-only memory file requirements to descriptors 4 through 6.
4. Require exit status zero with empty standard output. Discard the
   result on any error or delay beyond the approved interval.

Both publications are checked under one writer exclusion. No partial
result is returned. Both UTC samples limit the elapsed time available
for final checks, including single-receipt review. Recovery remains
separate. A match establishes historical adjacency for those pins only.
It cannot establish that the second entry is the latest or replace a
trusted grant issuer.

## Deliver a pair to a private reviewer

A launcher that has separate permission to disclose both receipts and
their ordering can use `--v5-journal-pair-receipt` alone on the verified
core executable. Keep the same private directory on descriptor 3. Use a
sealed, read-only memory file on descriptor 4 with the same two independent
pins, directory identity, canonical encoding, 8192-byte limit and time
window as above. Set the grant schema to `syswarden.journal-review-pair.v1`.
A comparison grant cannot authorize delivery, and a delivery grant cannot
authorize comparison.

Connect standard output to a new, empty anonymous pipe dedicated to the
recipient. Do not share either endpoint with other jobs or capture the
output in a service log. The core checks both publications under a single
directory lock, repeats the checks and releases the lock before writing
one bounded frame. Require a successful exit, EOF within the approved
interval and at most `MaxJournalPairBytes` bytes. Discard all bytes on
failure or timeout. No partial result is usable.

The frame consists of the ASCII header `syswarden.journal-export-pair.v1`,
an LF, the earlier receipt, an LF and the later receipt without a final
newline. Each receipt retains its original bytes. The two records must
share the full boundary anchor. `SplitJournalReceiptPair` only checks
framing. Before relying on the pair, seal the two unmodified records
separately and compare them as above with a fresh, independent comparison
grant. This historical review cannot authorize a service operation,
repair a journal or establish current enforcement.
