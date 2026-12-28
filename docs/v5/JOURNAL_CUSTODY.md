# Coordinating independent journal restart custody

Status: inactive WP03 component for v5.00.0. Stable remains v4.10.4. This slice
implements a coordinator and an explicit trusted-backend contract. It does not
provision an authority, expose an operator endpoint or connect the journal to
production. An inactive [local filesystem backend](LOCAL_CUSTODY_STORAGE.md) now
implements the contract with explicit enrollment and a bounded protected ledger.
The original in-memory backend double remains test-only.

The [local continuity store](JOURNAL_CONTINUITY.md) requires independent initial
and current anchors. Its [reviewed recovery](JOURNAL_RECOVERY.md) can resynchronize
one complete extra record but cannot, by itself, retain the resulting restart
state independently. Coordinating these two storage boundaries requires an
explicit interrupted-operation protocol. Calling two successful writes an atomic
transaction would hide the interval between them.

## Independent authority and custody

`RestartCustody.Acquire` grants an authorized, bounded, exclusive local lease for
one independently provisioned journal/node/epoch scope. `RestartLease.State`
returns the original anchor, current retained head, current scoped key authority
and either no pending intent or exactly one intent. None is inferred from the
journal directory, continuity file, a publication receipt or a caller-supplied
next anchor. A missing backend or invalid state fails closed.

The backend is part of the trusted computing base. Its requirements are not
optional implementation details:

- Provision scope, storage provenance, initial head and key policy through an
  independent authenticated authority. Never silently bootstrap from evidence.
- Exclude journal producers from custody storage and protect its ancestors and
  credentials. Establish OS isolation separately from the existing file-mode
  checks. Root compromise or replacement of both history and independent state
  remains outside the local threat model.
- Serialize every writer and key-policy change across processes until lease
  closure. Acquisition must be nonblocking or bounded. A lease cannot silently
  expire while the coordinator holds it. Remote leases and HA fencing are not
  implemented by this interface.
- Return owned key bytes and authoritative durable state. A cached success or
  the arguments of the preceding write are not sufficient readback evidence.
- `Prepare(intent)` atomically compares the current head with `intent.Before`,
  requires no pending work and durably records the exact intent before success.
- `Finish(intent)` compares the complete pending intent, atomically advances the
  head to `intent.After` and clears the pending intent before success. It must
  preserve the initial anchor and current authority. There is no blind update,
  reset, automatic cancellation or fallback to a zero digest.
- Treat write errors as possibly persisted operations. Retain the resulting
  state, release leases on every exit and never convert uncertainty into a retry.
- Authenticate recovery principals, enforce scope and current approval policy,
  and durably audit authorization. `AuthorizeRecovery(digest)` checks an
  independently recorded approval. The digest itself is not a credential.
- Prove bounded storage, transaction durability, rollback resistance and process
  failure behavior before any production activation. A same-process memory map,
  a second unprotected file or an acknowledgement without persistence does not
  satisfy this contract.

The inactive [local admission component](CUSTODY_ADMISSION.md) now verifies
signed policy and exact Unix peer operation grants. It does not replace the
independent recovery authorizer or protected deployment boundary. The
[policy-storage follow-up](CUSTODY_POLICY_STORAGE.md) provides an outer policy
lease and lifetime checks for the four high-level coordinator entry points.

The current coordinator checks state shape, scope, comparisons and readbacks. It
cannot make a dishonest or faulty backend durable, isolated or authenticated.
There is deliberately no permissive built-in backend.

## Prepare, commit locally, finish custody

A `CustodyIntent` binds the exact before/after anchors, segment basename, whole
segment and checkpoint-bundle SHA-256 values, byte/frame budgets, key ID,
public-key digest and authorized sequence range. It contains no private key or
raw event payload. It is private coordination state, not a new public wire
schema. A backend must retain every field exactly. The local backend specifies
its private persistent codec separately.

```mermaid
sequenceDiagram
    participant C as Trusted coordinator
    participant T as Independent custody backend
    participant A as Local anchor store
    participant J as Published journal segment
    C->>T: Acquire exclusive scope lease and read state
    C->>A: Lock and require exact retained head
    C->>J: Lock and authenticate actual complete publication
    C->>T: Prepare exact intent and read it back
    C->>J: Reverify, synchronize files and directory
    C->>A: Append derived anchor, synchronize and read back
    C->>T: Compare pending state under both local locks
    C->>A: Recheck the ledger
    C->>J: Recheck the original publication
    C->>J: Close local journal descriptors
    C->>A: Close local anchor descriptors
    C->>T: Atomically compare and finish the intent, then read back
    C->>T: Close lease
    C-->>C: Return success only if every step succeeded
```

`CommitCustodiedPublication` holds the custody lease for the entire operation.
Lock order is custody, anchor directory, journal directory. It derives the next
anchor from the actual signed publication with the independently resolved key.
It does not accept a mutable `Publication.Next` or an application-provided next
anchor. It compares custody again before preparing and verifies the prepared
state before any new local anchor is appended.

After preparation it rechecks the publication, synchronizes its files and
journal directory, checks the complete local continuity state, then appends and
synchronizes the derived anchor. It closes the local handles before finishing
custody. The custody lease still excludes all integrated writers during this
interval. Production integration must route every writer through this lease;
mixing direct low-level anchor writes with the coordinator violates the trust
contract. Advisory file locks cannot stop an untrusted same-UID writer.

Success requires exact final custody readback and successful lease closure.
Any error returns a zero result. No phase is automatically retried and no stored
bytes are removed, repaired, truncated or rolled back. A publication rejected
before preparation leaves custody stable. An uncertain prepare can leave a
pending intent even when no local append occurred.

## Changes during the last custody lookup

On resume the coordinator keeps the ledger locked until it has checked
the protected state again and reread the local chain. During recovery
inspection and application it reconstructs the exact plan after the last
pending-state lookup under both local locks. A normal commit checks the
ledger and original publication again at that boundary. Include these
bounded reads in the operation budget.

The [readback tests](../../src/core/syswarden-core/journal/custody_readback_linux_test.go)
replace a ledger, segment or checkpoint with identical bytes or add a
pending checkpoint during that lookup. A complete local append can remain
on disk. Preserve it together with the original publication and pending
intent. A stale plan cannot establish recovery. Investigate independently
before requesting a new inspection. A trusted exclusive lease must still
span local closure, atomic finish and final custody readback.

## Read the latest committed publication

Use [`CustodiedWindow.ReadBoundWindow`](../../src/core/syswarden-core/journal/custody_window_linux_amd64.go)
when a decision requires the latest committed journal segment. Supply
independently authorized custody, a separate local anchor directory,
publication handles and a bounded read context. Authorize private event
access before entry. Keep the inputs and directories under exclusive
custody throughout the decision.

Before acquiring custody, the reader compares each segment's stored
length and declared frame interval with its own limits. It also checks
the checkpoint size ceiling. A retained read must meet every individual
limit even if the combined window has room. A refusal releases no prefix
or receipt. Verify the independent cursors and budgets and preserve both
files for review. Never raise limits solely to fit disputed storage.
The [budget tests](../../src/core/syswarden-core/journal/retained_linux_amd64_test.go)
also exercise exact byte and frame limits. File lengths alone cannot
authenticate a publication.

The reader takes the custody lease, then the read-only local anchor lock
and finally the publication lock. It requires no pending intent, the
current signer policy and the exact last two anchors in the complete
local chain. It checks the signed publication, reads custody again and
rechecks the ledger and publication before closing. A failure at any
step, including closure, withholds both private bytes and receipt digest.
No head is advanced or repaired. The local custody backend still syncs
its own ledger on acquisition.

After the lease closes, `CheckHead` and both single and retained window
reads reacquire the local ledger lock without waiting. They compare the
complete chain with the verified state, including the digest over records
before the requested interval. Budget one extra bounded ledger read. If
[another reader holds the lock](../../src/core/syswarden-core/journal/custody_window_linux_amd64_test.go),
resolve the contention and request a new authorized review. No partial
window or receipt is available. These samples cannot prove continuous
exclusion between reads.

Even a new checkpoint with no events supersedes the earlier publication.
Use ordinary [historical review](JOURNAL_EXPORT.md) under separate read
authority for an older checkpoint. Never substitute it for a failed
current read. `CheckHead` can recheck continuity after a grant lookup,
but cannot authenticate event bytes by itself.

For a review spanning multiple lookups, call
[`CustodiedWindow.WatchHead`](../../src/core/syswarden-core/journal/custody_window_linux_amd64.go)
before the first lookup. Run the returned check after each lookup.
Stop on a missing check or any failure. A competing custody lease or a
new pending intent can leave the local ledger unchanged. Each check
acquires custody independently, checks the pinned signer and adjacent
anchors and requires a clean close. The local backend synchronizes its
own store on each acquisition. No journal lock spans the external lookup.
The checks detect competing leases still held at the next acquisition
and changes visible at a check. They cannot detect a lease acquired and
released between samples that leaves no observable change. Keep the
caller's exclusive operation lease throughout.

`CheckHead` and `CustodiedWindow.ReadBoundWindow` observe the private
directory and its named ledger before acquiring custody and after releasing
it. The publication read also checks its directory, segment and checkpoint
across that interval. An identical copy substituted during acquisition or
closure stops the read. The checks ignore access time and never follow
replacement links. Other directory changes can also stop review.

An identical replacement already present before a fresh call can pass
that call. Use `WatchHead` to keep the original ledger identity across
calls. Keep the publication identity across calls too when the decision
depends on the same pair of signed files.

Preserve both files after a replacement. Reconcile the independent head
and signer policy before authorizing a fresh read. Metadata samples
cannot detect every change between observations. Retain the exclusive
lease and the full signed publication checks.

The [restart tests](../../src/core/syswarden-core/journal/custody_window_linux_amd64_test.go)
exercise a reopened local custody store, pending completion, a torn
ledger, late replacement and signer changes. Physical power loss,
storage exhaustion and installed custody isolation remain open.

### Read the two latest publications together

For an authorized [baseline replacement review](INTEGRITY_BASELINES.md#read-a-replacement-after-restart),
use [`CustodiedWindow.ReadAdjacentWindows`](../../src/core/syswarden-core/journal/adjacent_linux_amd64.go)
with the two independent `RetainedSegment` records in order. Resolve
both signers and all three checkpoint anchors beforehand. The reader
checks the final two transitions in the continuity ledger, the current
restart authority and both signed publications under one custody lease
and an exclusive journal directory lock. Each publication retains its own limits.

A pending commit withholds both windows. Preserve both publications and
follow the [recovery matrix](#interrupted-operation-matrix). An empty
successor also advances the checkpoint sequence, so an older pair can
remain valid historical evidence without qualifying for this read.
The [recovery fixture](../../src/core/syswarden-core/journal/adjacent_linux_amd64_test.go)
simulates a failure before custody completion and verifies a fresh read
only after independent approval and successful recovery.

### Read a longer history after recovery

Use `CustodiedWindow.ReadRetainedWindows` to verify a continuous interval
ending at the current commitment. Authorize the complete private read
and supply each segment, signer, anchor and limit in order. Up to 60
publications share a total of 16 MiB of event data and 2,048 frames.
The reader checks each transition against the continuity ledger, including
checkpoints with no events. It rechecks the segment and checkpoint bytes
under the journal lock after the final custody lookup. A failed check
or lease close withholds the entire interval.

Custody release can perform more I/O after both local locks close. For
single and multiple publication reads, the reader then takes a fresh
nonblocking journal lock and compares each segment and checkpoint with
the authenticated bytes. It opens one pair at a time. Even with matching
metadata, a byte difference or a competing lock withholds all results,
including the latest receipt digest. Preserve the originals and resolve
competing access before a new review. This extra pass cannot establish
continuous exclusion. Keep the independent operation lease throughout.

The [recovery test](../../src/core/syswarden-core/journal/retained_linux_amd64_test.go)
interrupts the third commit after the anchor append and reopens local
custody. The unresolved intent blocks the read. After independent approval,
recovery and another reopen, all three original publications must verify.
Omitting the empty middle publication still fails. This simulates a failed
completion call. Installed crash recovery and physical storage failures
require separate tests.

### Rotate after restart

Use [`CustodiedWindow.CreateNextSegment`](../../src/core/syswarden-core/journal/restart_rotation_linux_amd64.go)
under an independent rotation grant. Supply the entire retained interval
in order, its original limits, an unused name and the new writer limits.
Every retained checkpoint transition must match the end of the continuity
ledger. The current signer must cover the last publication and the next
checkpoint. A pending intent, full ledger, missing history or storage
pressure blocks rotation. The coordinator checks custody again under
both local locks before creating the file.

After custody closes, rotation authenticates each retained publication
again under the new writer's directory lock, one pair at a time.
Budget this additional read before setting a deadline. Use
`CreateReviewedNextSegment` when the consumer also needs to recheck a
grant at handoff. Its bounded lookup runs before that final read and
must avoid reentering the journal. A refused lookup or a changed
publication leaves the successor unavailable for appends.

On success the new writer holds the directory lock. Its first append must
start at the committed cursor. Sign, publish, close and commit separately.
If the lease fails to close after creation, preserve the empty successor
alongside its predecessors. The [rotation tests](../../src/core/syswarden-core/journal/restart_rotation_linux_amd64_test.go)
show why automatic retry is unsafe. The new name can already exist while
the retained head has not advanced. Stop and reconcile the full inventory
under independent recovery authority before attempting further writes.

## Interrupted-operation matrix

| Last independently retained state | Observed local state | Permitted behavior |
| --- | --- | --- |
| Stable head, no intent | Exact matching complete continuity | `ResumeCustodiedAnchor` verifies and synchronizes local state before returning the retained head. |
| Stable head, no intent | Unexpected complete or partial tail | Refuse ordinary resume. Local bytes cannot authorize new custody. |
| Pending intent | No extra local anchor | Block resume and further commits. Cancellation or re-execution requires a future reviewed protocol. |
| Pending intent | Partial, corrupt, missing or multiple extra anchors | Preserve evidence and refuse this recovery path. |
| Pending intent | Exactly one complete extra anchor matching the exact authenticated intent | Inspect a private plan, require independent approval, resynchronize locally, then finish custody. |
| New stable head, intent cleared, caller received an error or no reply | Complete local continuity matching the new retained head | Resume from independent custody after full local verification. Do not repeat the old commit. |
| New stable head | Missing, changed or older local continuity | Refuse resume. Do not roll custody back to match disk. |

A prepare, finish, readback or closure failure can occur after durable progress.
The error alone cannot distinguish every interval. A subsequent authorized
operation reads custody anew. It never chooses the newest-looking local head.
Pending state blocks even when the old local head remains intact. This is an
intentional availability cost: the coordinator does not guess whether a failed
operation executed.

## Reviewed recovery with custody

`PlanCustodiedRecovery` obtains its initial/current anchors, publication selector,
budgets and key authority from the independently retained pending state. It
requires the existing one-complete-extra-anchor recovery conditions and compares
the authenticated publication against every intent field. Read-only inspection
neither writes nor synchronizes local artifacts. It returns owned private plan
bytes only after local handles and the custody lease close successfully.

`ApplyCustodiedRecovery` reconstructs the plan and compares its exact approved
digest before invoking the backend's independent authorization policy. It then
checks custody again, resynchronizes the publication and complete anchor with the
existing recovery operation, closes local handles, and finishes the exact pending
intent. A changed key policy, intent, publication or resource invalidates the
operation. Revocation must never be bypassed to make a pending transaction finish;
a key-policy change that makes the intent ineligible requires separate review.

Passing the digest from a freshly returned plan straight to Apply is not approval.
The backend must reject that request unless the independent principal/scope-bound
approval exists. Dashboard authentication is not implemented by this component.
The future authority can be local and operate without the optional dashboard.

Once custody has advanced and cleared the intent, repeating recovery with the old
plan fails before authorization. This does not change the lower-level recovery
API's idempotent resynchronization contract. Single-use decision records, audit
retention and recovery UI remain backend and service responsibilities.

## Verification and remaining work

Synthetic tests use real private journal files and a deliberately nonpersistent
custody double. They exercise empty/nonempty publications, exact ordering,
concurrent requests, preflight failures, every custody read boundary, ambiguous
prepare/finish outcomes, partial and complete local writes, sync and close
failures, changed publications, mismatched intents, authorization denial,
revocation, stale plans and zero-result error behavior. Full-core regression
continues to cover existing BunkerWeb behavior.

These checks validate coordination behavior, not physical power-loss safety or
production activation. The local backend has separate component tests. Authority isolation,
bootstrap, key lifecycle, recovery for prepared-but-unwritten and partial/corrupt
tails, retention, visible acquisition loss, redacted exports and native IVV remain
open in #225. Shared consumer integration remains open in #224. This component
does not change BunkerWeb synchronization, source-owned bans, TTL, retry/HA
semantics or independence from dashboard identity. Neither issue is complete.
