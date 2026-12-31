# Operator-approved file integrity baselines

[WP04](https://github.com/duggytuxy/syswarden/issues/226) introduces an inactive
Linux AMD64 [core component](../../src/core/syswarden-core/integrity).
It compares an approved selection twice, before and after operator review.
Only the exact signed statement can become an accepted local baseline.
There is no installed collector, signing service, CLI command or policy change.
The component writes no monitored content or permissions. Reading can update
access times depending on the mount. Package activity never grants trust.

## Example decision

An operator reviews a configuration file and signs its proposed baseline.
An update then replaces that file with another inode containing identical
bytes. The second observation differs. The component refuses the proposal,
records `baseline_changed` and keeps the previous head. Review the replacement
and sign a fresh challenge if it is intended. An installer receipt alone cannot
approve it.

## What must be trusted separately

- Establish one trusted local directory descriptor and a stable root identifier
  through provisioning. Validate the mount, ancestors, filesystem and reader
  privileges separately. `InspectRoot` describes an already trusted descriptor.
  Do not enroll a root just because it is present.
- Bind the root identity, sorted relative paths and exact cluster, node and
  membership epoch to an independently protected scope. Changing the selection
  or root requires explicit enrollment. Retain the old history.
- Resolve a dedicated operator identity, key ID, validated Ed25519 public key,
  permitted generation interval and validity window from a trusted registry.
  Require the applicable operator authentication and revocation checks before
  proposing and approving. Use a separate key for journal checkpoints.
- Protect the previous baseline head and journal position independently.
  Serialize updates across processes. `InitialHead` is only for a separately
  authorized empty history. Missing, rolled-back or unreadable storage must
  stop the operation.
- Supply a trustworthy wall clock and a bounded local filesystem with a trusted
  procfs. The caller owns descriptor lifetime, access control, signing UI,
  protected persistence and recovery. Do not change input slices during a call.

## Create or replace a baseline

When policy requires a specific directory entry, use the
[location-bound session](INTEGRITY_LOCATION.md#choose-the-boundary).
The descriptor-only procedure below identifies the directory independently
of its current name.

1. Bind [`NewSession`](../../src/core/syswarden-core/integrity/session_linux_amd64.go)
   to the approved scope, expected head and exclusive cursor of an open
   [journal segment](JOURNAL_STORAGE.md). A copied session shares the lock
   and challenge with the original.
2. Resolve authority again and call `Propose`. Inspect the complete private
   statement with `DecodeStatement`. Check the operation, operator, root,
   file list, content and attribute digests, permissions, ownership, previous
   record and expiry. Compare to the independently verified predecessor for
   replacements. Keep the exact original bytes.
3. After explicit operator consent, sign the exact output of `SigningMessage`
   with the enrolled external operator key. Keep the original document and
   detached signature in protected storage. Neither the private key nor any
   package manager receives automatic approval authority here.
4. Call `Approve` with the original document, signature, root descriptor and
   fresh authority. The session verifies the single pending challenge and
   compares a new observation to every reviewed field. A changed selection,
   changed authority, bad signature, cancellation or expiry stops approval.
   An ambiguous second proposal invalidates the first.
5. On success, use `Current` to obtain the accepted head and acknowledged
   journal position **before** freezing, closing or handing off the writer.
   Checkpoint the journal and commit the exact signed
   record, head and journal continuity under the caller's independent
   compare-and-commit policy. Reconcile any uncertain outcome before reuse.
   A session accepts at most one transition. A replacement needs a new session.
6. On restart, verify the retained record with `VerifyBaseline` using both
   protected heads and the independently resolved authority for that record.
   A historical verification does not observe the live filesystem or renew an
   approval. A lost session cannot resume an outstanding challenge.

The maximum review window is five minutes, shortened by authority expiry.
The session checks the signed UTC window and a local elapsed-time deadline.
The end instant is exclusive. The decision uses the time recorded for the
audit append. Synchronization may finish later. An audit failure releases no
head and disables that session.

The session also remembers when it recorded the proposal. A clock step
back before that decision, or during the approval capture, invalidates the
challenge even if the new time still falls inside the signed window.
Investigate the clock and obtain a fresh proposal. Check the original
audit outcome before continuing.

Keep the current authority and review inputs under exclusive custody
through each call. Immediately before recording a proposal or approval,
the session compares the supplied path list and public key with its
enrollment copies. Approval also compares the supplied document and
signature with the bytes it verified. This catches a callback reusing a
buffer during capture. It cannot detect a change restored between checks
or make concurrent writes safe.

If these comparisons fail, the session rejects the transition and clears
the challenge across session copies. The independently protected head
stays unchanged. Check the audit outcome, resolve authority again and
obtain a fresh proposal and approval before retrying. The
[review input tests](../../src/core/syswarden-core/integrity/review_inputs_linux_amd64_test.go)
exercise both decision points.

### Budget descriptors for the approved selection

For a location-bound session, call
[LocationPolicy.CaptureDescriptors](../../src/core/syswarden-core/integrity/capture_policy_linux_amd64.go)
on the independently approved scope before starting work. Set
`DescriptorLimit` to the positive allowance available for one capture
and its monitor. A zero value retains the built-in selection limits.
A negative or insufficient allowance refuses a new session, monitor or
restart before opening the next writer. Keep the same policy for transfer
and supply it again on restart.

Count the trusted directory duplicate and each enrolled directory through
the root. Add one descriptor per distinct watch target, including the root,
each selected file and each shared parent once. Allow four more for
inotify, a root duplicate, procfs and a binding check. For example, two
enrolled names and the three paths `example.conf`, `nested/a` and
`nested/b` need an allowance of twelve. Capture can reuse this budget
because it omits the root watch target while checking directory attributes.

The [budget checks](../../src/core/syswarden-core/integrity/capture_policy_linux_amd64_test.go)
cover this selection and a refusal before restart rotation. No descriptors
are reserved. Budget separately for the caller, runtime, journal, retained
history review and simultaneous sessions. Check the installed service's
actual open file limits and consumption. A later resource failure can
still interrupt capture or reduce watch coverage.

### Enroll the directories beneath a monitored root

If an approval depends on specific intermediate directories, set
[LocationPolicy.Descendants](../../src/core/syswarden-core/integrity/capture_policy_linux_amd64.go)
before opening the session. For each distinct directory beneath the root,
use a trusted descriptor and independently confirm its relative path,
`InspectRoot` identity and `InspectDirectoryAttributes` digest. Protect
the resulting `DirectoryPin` list alongside the location policy and
supply it again on restart. The signed file statement stays unchanged.

List directories in order of first use, from the root down each approved
path. For `example.conf`, `shared/a`, `shared/deep/b` and `shared/deep/c`,
supply `shared` then `shared/deep` once each. A nil list keeps the previous
capture behavior. A non-nil list requires full coverage. The component
resolves only the approved paths and checks the held directory identities
and visible attributes before and after the content reads. Each pass has
a separate 256 KiB aggregate directory attribute limit. The directory
checks reuse the capture descriptor allowance.

A missing or disputed enrolled directory blocks approval and leaves a
monitor scan incomplete. Preserve the refusal or interruption. Confirm
the approved directory independently before obtaining a fresh proposal
or requesting reconciliation. An absent file in an intact directory can
still produce a missing-file comparison. The
[selection tests](../../src/core/syswarden-core/integrity/selection_policy_linux_amd64_test.go)
replace a directory while retaining the original file inodes, change a
directory attribute and restore the enrolled selection. These checks cover
capture instants only. They cannot establish continuous custody, hidden
attribute visibility or historical enrollment from the signed files.

### Restrict which files an operator may approve

For a fixed selection with an independently reviewed reference, set
`LocationPolicy.ApprovalFiles` to the complete ordered list of private
`File` records. Include each exact path, device, inode, owner, group, mode,
size, content digest and visible attribute digest. Protect the reference
with the scope and directory enrollment. Never copy a pending proposal
or a monitor observation into this policy to make a refusal disappear.

An omitted list keeps the ordinary approval procedure. An explicitly
empty, incomplete or misordered list fails admission. The session copies
the list, compares it with both captures and records a refusal on mismatch.
A match still requires the operator signature and the existing journal
commit. Independently authorize a new reference before approving a planned
replacement, including one with identical content on a different inode.

`NewMonitor` and `RestartMonitor` compare the reference with the signed
selection. A conflict at restart blocks the new writer before rotation.
Later monitoring compares the live files with that approval as usual.
For example, the [file enrollment tests](../../src/core/syswarden-core/integrity/approval_files_linux_amd64_test.go)
refuse a different reference and still detect new content after downtime.
For a historical review, recover the independent enrollment for the
replacement generation. A signature alone cannot establish which private
enrollment applied at the time.

### Keep directory pins through the first scan

When a single protected operation covers approval and monitoring in one
active journal segment, use [BoundSession.StartMonitor](../../src/core/syswarden-core/integrity/bound_session_linux_amd64.go)
before closing the session. Keep the original directory policy under
exclusive custody. Independently confirm the accepted head, signed record,
operator authority and exact approval cursor. Supply that record and cursor
to the transfer. Preserve the protected commit and checkpoint requirements.
If the commit requires freezing or rotating this writer first, use the
separate [restart procedure](#restart-monitoring-after-an-approved-replacement).

On success the monitor owns the original descriptors, including each
enrolled ancestor and any attribute pins. Every session copy loses access
to the writer. Closing a session copy leaves the monitor running. Poll
immediately with a fresh head and close the monitor on every exit. The
first scan still reports a startup gap. Its clock cannot precede the
actual approval decision, even within the signed review interval.

An intervening decision, frozen writer or lost directory blocks transfer.
Preserve the accepted record and reconcile the interruption independently.
Restoring a changed directory cannot revive a stopped session. The
[transfer test](../../src/core/syswarden-core/integrity/approval_transfer_linux_amd64_test.go)
also checks drift before the first poll and an attribute change afterward.

### When journal custody changes

Session creation, `Propose`, `Approve` and `Current` verify the
[active writer](JOURNAL_STORAGE.md#check-the-live-writer) at the exact
expected position. Closing a bound session still permits `Current` while
the caller retains that writer. A failed check returns `ErrAudit`, clears
any pending challenge and stops every copy of the session. A refusal at
this boundary can leave no new journal event.

If custody changes after a successful approval, preserve the signed bytes
and any acknowledged record. A failed `Current` releases neither head nor
cursor and cannot undo the previous decision. Reconcile the journal and
protected heads before deciding which record was committed. Never infer
that a missing acknowledgement permits another submission.
The [regression](../../src/core/syswarden-core/integrity/writer_linux_amd64_test.go)
introduces a competing pending checkpoint before proposal, during review,
during replacement capture and after approval.

## Capture boundaries

[The reader](../../src/core/syswarden-core/integrity/capture_linux_amd64.go)
checks the approved root on the same held descriptor used for path resolution.
It pins all files before reading content. It uses `openat2` beneath the root
with no symlinks, magic links or mount crossings. A readable open targets the
held regular file through procfs. A second pass recomputes the observations
and checks every path binding. Unsupported operations and incomplete reads
fail the whole selection.

During each capture the reader also holds every distinct intermediate
directory below the enrolled root. Allow up to 480 additional temporary
descriptors for 32 paths with 15 parents each. Before reading each file on
both passes, the reader checks the root and every parent of that path.
For example, if permissions change on a shared parent after the first
file, the next read stops even if both files still resolve. The reader
also checks the full selection after the last read. A change to a directory's
identity or metadata during capture invalidates every row, even when the
same file remains at the same path. A concurrent sibling change can cause
this refusal. Retry with a fresh observation once the tree is stable.
These [directory checks](../../src/core/syswarden-core/integrity/capture_linux_amd64_test.go)
apply within one capture. Intermediate directories do not become signed
baseline entries.

For a [location-bound approval](INTEGRITY_LOCATION.md), each readable
open also requires the enrolled path **above** the root to remain valid.
The same rule applies during monitoring. If an ancestor was replaced but
the original files still resolve, the reader stops before opening their
contents. A failed location check stops that session or monitor, even
after restoration. Preserve the refusal and verify enrollment independently
before restarting. The [open checks](../../src/core/syswarden-core/integrity/active_location_linux_amd64_test.go)
use file notifications to check proposal, approval and monitoring separately.

Budget for at most 64 additional location checks across both passes.
Each reuses the enrolled descriptors. With a directory attribute policy,
allow two temporary descriptors and up to 256 KiB of visible attribute
data per check, at most 16 MiB of additional attribute reads per capture.
A change between the last check and the open can still escape detection.

| Input | Bound or rule |
| --- | --- |
| Root | One pre-opened directory per scope, with device, inode, UID, GID and mode |
| Selection | 1 to 32 sorted paths, no duplicates or file-as-parent ambiguity |
| Relative path | At most 512 bytes, 16 components and 255 bytes per component |
| Component | ASCII letters, digits, dot, underscore and hyphen. No leading hyphen, trailing dot, empty component or traversal |
| Regular file | A single link and unique inode on the root device. At most 1 MiB per file and 8 MiB total per pass |
| Visible extended attributes | At most 64 names, 8 KiB name list and 64 KiB of values per file. At most 256 KiB combined per pass |
| Statement | Up to 48 KiB of canonical JSON |

The statement binds each relative path, device, inode, UID, GID, low 12 mode
bits, size, SHA-256 of exact file bytes and a digest of visible extended
attributes. Permission bits use decimal strings. For example, octal `0600`
is encoded as `"384"`. The reader also compares modification and change times
within a capture. It cannot provide an atomic filesystem snapshot or detect
a change after its final check. Treat missing privileges, hidden attribute
namespaces, remote filesystems, root reprovisioning and unsupported kernels
as separate deployment decisions. Do not claim complete ACL or capability
coverage without verifying the actual reader's view.

## Wire format and verification

[The v1 contract](../../src/core/syswarden-core/integrity/baseline_linux_amd64.go)
uses compact Go struct-order JSON with no trailing newline. Numbers use
canonical unsigned decimal strings. UTC timestamps use RFC3339Nano. Digests
and the 32-byte random challenge use lowercase hexadecimal. Verification
rejects alternate encodings, additional fields and unknown versions.

For each row below, concatenate the ASCII domain, one zero byte and the listed
inputs. Hash with SHA-256 except for the operator message, which is signed
directly with Ed25519. The signature has 64 raw bytes.

| Domain | Inputs in order |
| --- | --- |
| `syswarden/integrity/scope/v1` | Canonical scope JSON |
| `syswarden/integrity/initial/v1` | ASCII scope digest |
| `syswarden/integrity/xattrs/v1` | Raw names sorted by byte order, each followed by its value. Prefix each name and each value with its own four-byte unsigned big-endian length |
| `syswarden/integrity/approval/v1` | Exact canonical statement |
| `syswarden/integrity/record/v1` | Detached signature followed by the exact canonical statement |

The `signer_sha256` fingerprint is SHA-256 of the public key bytes. Generation one uses
`create` and the scoped initial head. Every later `replace` names the preceding
signed record and increments its generation exactly once.

## Audit and recovery

The [audit adapter](../../src/core/syswarden-core/integrity/audit_linux_amd64.go)
records a bounded v5 event. It gives no network address, severity, package
attribution or enforcement verdict. Proposals refer to the document digest.
Acceptance refers to the signed record digest. Refusals refer to the pending
proposal or an opaque reference to the current head. Keep this journal private.
Use the [redacted export](JOURNAL_EXPORT.md) for a separately authorized receipt.

For `baseline_rejected` or `baseline_expired`, check operator authority, key
selection and time. For `baseline_changed`, `baseline_unavailable` or
`baseline_ambiguous`, investigate the selection and previous state. No
refusal authorizes a retry with an earlier signature. On `ErrAudit`, retain
the journal and private originals and follow [reviewed recovery](JOURNAL_RECOVERY.md).
Do not infer acceptance from the presence of a signed document or an
incomplete journal append.

### Replay a recorded approval

After [authenticating the published journal](JOURNAL_PUBLICATION.md),
use [`VerifyBaselineAudit`](../../src/core/syswarden-core/integrity/audit_replay_linux_amd64.go)
for a private historical review. Supply the original signed baseline,
independently protected previous and accepted heads, operator authority
and exact consecutive proposal and approval frames. Obtain the cursor
before the proposal and the cursor after acceptance from trusted history.
An unverified local file cannot supply its own trusted boundaries.

The reader checks the operator signature and both heads, then the two
frame positions, canonical events, node identity and ordered decision
times. The proposal references the exact document and the approval
references the signed record. A refusal, incomplete pair or different
record releases no position. A successful `AuditPosition` permits
[historical comparison](INTEGRITY_RECONCILIATION.md#replay-a-contiguous-scan)
only. Reconstruct it from authenticated evidence after restart. Never
use it to resume a challenge, restore a writer or advance an anchor.

The [reopen test](../../src/core/syswarden-core/integrity/recovery_linux_amd64_test.go)
checks two attempts in the same signed publication. Only the accepted
pair passes. The [decision tests](../../src/core/syswarden-core/integrity/audit_replay_linux_amd64_test.go)
also cover clock reversal and alternate histories with valid framing.

For a dedicated publication starting with the approval pair, use the
[complete scan audit](INTEGRITY_RECONCILIATION.md#review-a-complete-scan-window).
Authenticate the cursor before the proposal and the final cursor of the
entire window independently. The reader verifies both decisions at the
start and rejects a second approval, a substituted reference or an
unfinished final group. Even a valid earlier match is withheld on failure.
Preserve the publication intact and investigate which authority or
boundary differs. Never trim a mixed journal to make a review succeed.

### Verify an approved replacement

When the operator replaces a baseline, retain both dedicated publications
and the private rows for every completed comparison. Use
[`VerifyReplacementAudit`](../../src/core/syswarden-core/integrity/replacement_linux_amd64.go)
under a separate grant for both publications, their relationship and the
drift and attribution counts. An ordinary incident review stays within
one approval.

1. Authenticate each operator and journal signer independently for the
   relevant generation and checkpoint. Check revocation, key provenance
   and access before reading. Keys may rotate within one role. Keep
   operator, journal and package witness keys separate across both windows.
2. Resolve both protected baseline heads and both checkpoint anchors
   for each publication. The accepted head of the first must equal the
   predecessor of the second. The first end anchor must equal the second
   start anchor, including the checkpoint sequence and previous checkpoint
   digest. Matching event cursors alone leave room for a different signed
   history.
3. Supply the two `AuditPublication` values in order. Keep the original
   bytes, trust inputs and read authorization stable under one private
   lease. The reader verifies both signatures on each side and replays
   [every scan](INTEGRITY_RECONCILIATION.md#compare-scans-across-a-replacement).
   The signed replacement proposal cannot start before the latest
   verified decision time in the first publication. A stale warning
   reporting a backward clock step cannot lower that time.

On failure, discard both reports. Preserve the originals and verify the
independent anchors, authority history and clock evidence before another
read. Never use a successful review to restore a writer or advance trust.
The [component checks](../../src/core/syswarden-core/integrity/replacement_linux_amd64_test.go)
exercise key rotation, a different signed predecessor and a signed
checkpoint fork over identical events. They do not establish installed
key custody, revocation or isolation against a separate local account.

For a [private incident comparison](INTEGRITY_HISTORY_REVIEW.md#follow-one-incident-across-a-replacement),
authorize the enrolled location separately before entry. Supply the trusted
parent descriptor and [directory attribute policy](INTEGRITY_LOCATION.md#check-directory-attributes)
used by both generations. The reader verifies both signed approval records
and holds the original directories through replay. It checks every name,
identity and visible attribute digest after each authorization lookup.
Substituting an ancestor can invalidate the comparison even if the same
approved directory reappears under its original name. Preserve the evidence,
verify enrollment independently and start a fresh review after recovery.
The reader samples directory bindings only. It never learns a new root
or recaptures monitored file contents.

### Read a replacement after restart

When the same monitored location remains enrolled, use
[`LocationPolicy.ReadReplacementAudit`](../../src/core/syswarden-core/integrity/retained_linux_amd64.go).
Keep the trusted parent, directory chain and visible attribute digests
under independent protection. Supply two `RetainedAudit` records with
their original operator approvals, checkpoint trust, segment names and
private scan comparisons. Hold permission for both histories, their
relationship and the location throughout the read.

The reader checks the [latest committed pair](JOURNAL_CUSTODY.md#read-the-two-latest-publications-together)
and keeps every enrolled directory open through replay. If an ancestor
changes, stop even if the original monitored directory still occupies
the same path. Preserve the old and new entries and reconcile the
enrollment independently before another read. Never substitute weaker
location checks or derive new pins from the disputed tree. A successful
read cannot restore a writer or attest to current monitored file contents.

When using `ApprovalFiles`, supply the complete independent reference
for the **replacement**, even if the earlier generation had different
files. The reader checks it against the signed replacement and holds
it stable across the journal read. This also applies to
`ReadReplacementHistory` and [restart timelines](INTEGRITY_RECONCILIATION.md#recover-a-timeline-from-committed-publications).
A mismatch or a changed reference withholds every row. Preserve both
inputs and resolve the enrollment before retrying. Do not clear the
policy to proceed. The [retained review tests](../../src/core/syswarden-core/integrity/retained_timeline_linux_amd64_test.go)
distinguish a changed reference from later changes to the live file.

For a review spanning different file enrollments, set
`RetainedAudit.ApprovalFiles` on each publication requiring an independent
check. Recover the ordered selection from the protected enrollment for
that approval. For example, an earlier generation may have approved
different content on the same inode. Its last observed files may already
contain drift. Never use those observations as the original reference.

An omitted publication list adds no check. An empty list or a mismatch
with that publication's signed files blocks the read. The location
policy still applies to the replacement, even when both lists are
present. A successor keeps the same signed approval as the replacement.
Keep all references stable until the read or rotation returns. The
[enrollment test](../../src/core/syswarden-core/integrity/retained_enrollment_linux_amd64_test.go)
changes the earlier reference during authorization and verifies that no
new writer appears. Installed enrollment custody remains unverified.

### Restart monitoring after an approved replacement

Use [`LocationPolicy.RestartMonitor`](../../src/core/syswarden-core/integrity/restart_linux_amd64.go)
only with explicit review, rotation and monitoring grants. Resolve the
current baseline head separately. Supply both original approvals and
comparisons, the full retained interval and a fresh writer name and limits
in `MonitorRestart`. The two adjacent approval publications and every
later scan publication must match the end of `History` exactly. Keep
the parent, enrollment and inputs under exclusive custody across both
the replay and [rotation](JOURNAL_CUSTODY.md#rotate-after-restart).

Set `MonitorRestart.Resolve` to an independent, bounded lookup of the
protected head and the operator authority still accepted for its signed
approval. Reject revoked or unavailable records. The lookup must honor
cancellation and avoid calling back into the journal. Reading the
historical record itself cannot establish current authorization.

The monitor verifies the signed replacement against `Current` and the
resolved authority before and after replay. A third lookup runs after
rotation custody closes, while the writer still holds the journal directory
lock. All three must agree on the whole grant, including its time and
generation ranges. Hold independent authorization through handoff.

In the [restart fixture](../../src/core/syswarden-core/integrity/restart_linux_amd64_test.go),
an early grant change or file substitution leaves the successor name
unused. Revocation, a new head, a changed grant or cancellation at the
last lookup withholds both handles and leaves an empty successor for
review. The fixture uses an in-memory registry. Installed key custody,
revocation distribution and protected head recovery still require tests.

For each restart since the replacement, add its signed publication to
`Successors` in order. Supply the unchanged replacement approval and the
private comparisons for that publication. Keep the operator, journal
and package witness keys separate across the entire history. Use
`LocationPolicy.ReadReplacementHistory` for a read without rotation.
It checks the [committed interval](JOURNAL_CUSTODY.md#read-a-longer-history-after-recovery)
under one restart lease. A scan can report drift or a coverage gap.
Only a fresh operator approval can change the baseline.

A disputed location, changed approval or substituted policy withholds
both handles. A late refusal can leave an empty successor. Preserve it,
the original approvals and the prior publications for independent review.
Do not fall back to descriptor-only monitoring. On success, immediately
[reconcile the selection](INTEGRITY_RECONCILIATION.md#compare-after-a-replacement-restart).
The [successor tests](../../src/core/syswarden-core/integrity/successor_linux_amd64_test.go)
substitute an earlier valid approval and withdraw a comparison before
rotation. They also change the supplied approval during the final lease
close and require the uncertain writer to remain unavailable.

## Reproduce the component tests

Run from the repository root on Linux AMD64 with the pinned Go toolchain.

```sh
go test -p=1 -count=1 -v ./src/core/syswarden-core/integrity
go test -p=1 -count=1 -race ./src/core/syswarden-core/integrity
go test -p=1 -count=1 -run '^TestIntegrityRetainedApprovalAndAudit$' ./src/core/syswarden-core/integrity
```

The [synthetic vector](../../src/core/syswarden-core/integrity/testdata/approval-v1.json)
has a fixture-only final line feed outside the signed bytes. Tests verify an
independently generated signature. The live group-change fixture requires a
second mapped group. Record any skip explicitly. Separate installed tests must
exercise UID changes, mount boundaries, visibility of privileged attributes,
service isolation, trusted enrollment, recovery and release IVV. Continuous
drift observation and package attribution belong to [WP05](https://github.com/duggytuxy/syswarden/issues/227).
