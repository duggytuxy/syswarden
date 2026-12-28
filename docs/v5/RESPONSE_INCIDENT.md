# Which incident led to this response?

This Linux AMD64 development path connects a signed response proposal to
one historical decision in a bounded journal window. It records an intent
and can explain an attempt after the writer exits. It does not activate a
rule, isolate a host, move a file or install a command.

Consider two evaluations with the same verdict. A reviewer selects one of
them. Substituting the other must change the incident digest even if the
screen would look identical. If the selected decision is unavailable, the
reader refuses the link. If an unrelated expected source is missing, the
reader reports the gap alongside the selected decision.

## Prepare a proposal

1. Authorize the private journal read independently of the response.
   Hold a lease over immutable inputs. Obtain the expected node and epoch,
   both continuity anchors, authorized checkpoint key, replay limits,
   required sources, relation and evaluation pins and original documents
   from protected storage. Derive none of these from an untrusted display.
2. Run [`ResponseBasis.Replay`](../../src/core/syswarden-core/incident/response_basis_linux_amd64.go).
   It uses one locked publication read for the window and receipt, then
   authenticates the selected event and policy decision. The digest binds
   the receipt, signer, selection, sorted replay plan, supplemental document
   hashes with multiplicity, reviewed facts and evaluation time. Reordering
   inputs preserves the digest. Replacing a document or adding a duplicate
   changes it. Missing sources and degradation describe the window.
   Evaluation, missing claim and contradiction counts describe the incident.
3. Review the exact incident ID and digest, node, epoch and policy digest
   in the [signed plan](RESPONSE_PLAYBOOKS.md). Review target, ownership,
   preserved access, rollback and approval independently. An evaluation
   cannot select a target, authorize a change or demonstrate causation.
4. Sign and approve the plan using separate authorities. Store the plan
   and incident digests independently. Use
   [`BeginForIncident`](../../src/core/syswarden-core/response/linked_linux_amd64.go)
   under the existing exclusive execution lease. The resolver must check
   authority, revocation, ownership and current time on both calls. A
   change to any input invalidates the lease. A clock reversal or crossing
   the inspection's Unix second requires a fresh inspection.
5. On success, preserve the pending receipt and protected head. Follow the
   [transaction procedure](RESPONSE_INVESTIGATION.md#record-one-attempt)
   for each authenticated observation. On an uncertain write, preserve
   the log and reconcile it before doing anything else. Never fall back to
   the older unlinked path on failure.

The profile uses existing plan fields and leaves older review formats
unchanged. A digest that cannot be reconstructed cannot be upgraded by
matching only a verdict, a name or the latest event.

### Check the whole window at plan issuance

The response reader uses `ResponseBasis.ReplayAtIssue` for admission and
later comparisons. It checks the checkpoint, every journal receipt,
recorded relationship and supplied decision, action outcome, snapshot
or evidence descriptor against the plan's issue time. A later input
withholds the link even if the selected verdict is unchanged. For example,
a later event could hide a missing source. Use the original private window
and preserve any later records separately.

The [timing checks](../../src/core/syswarden-core/incident/response_basis_linux_amd64_test.go)
use declared receipt, evaluation, recording and collection times. The
source observation clock does not determine order. A successful comparison
cannot independently prove publication time or repair a missing record.

For a response, each receipt must also precede or coincide with its
checkpoint. Each supplied decision referring to a journal event must
identify the same event bytes and have an evaluation time at or after
receipt. The [order checks](../../src/core/syswarden-core/incident/response_basis_linux_amd64_test.go)
include decisions outside the selected pair. A conflicting declared
time withholds the response link regardless of delivery order. Keep the
originals available for historical replay and investigate clock quality
separately. Never edit timestamps to force agreement.

If the journal lacks an event, compare its declared digest across all
supplemental decisions, expected evaluations and relationships. Two
different digests for the same event ID withhold the response link even
when the selected decision used a different event. Preserve both inputs
for historical replay and resolve the discrepancy against the authorized
source. Agreement on a missing event supplies neither its receipt time
nor proof that the event occurred.

A relationship must also be recorded at or after both available endpoints
and its supporting evidence descriptor. Compare the receipt time for an
event and the recorded, evaluation or collection time for other inputs.
Missing inputs remain visible as gaps. An unrelated later decision within
the plan window does not change this relationship's earliest possible time.

For redacted or derived evidence, compare each supplied parent descriptor
with the child's declared parent digest. The parent's collection time must
precede or equal the child's. A mismatch withholds the response link in
either delivery order. Historical replay remains available. An absent
parent supplies no timestamp and leaves that step unverified. All children
and incident relationships naming that missing descriptor must still agree
on its digest. These checks neither retrieve payloads nor establish how a
transformation ran.

## Investigate a lost acknowledgement

For an incident-linked attempt, call `IncidentReview.InspectAcknowledgement`.
Resolve `RecoveryAccess` independently before and after the read under one
immutable lease. Include the redacted capsule for the protected prefix and
the exact proposed observation. The signed plan, approval, journal, current
peer selection and disclosure grant must all verify. A restart can leave
`Selection.History` empty for the two recovery checks. Any supplied receipt
must still match the verified prefix. See the [two possible results](INCIDENT_GAPS.md#did-the-writer-finish-recording-the-observation).
Do not fall back to the unlinked reader when verification fails.

For an unlinked attempt with the original protected receipt, use
[the read-only diagnostic](RESPONSE_INVESTIGATION.md#review-after-an-interruption)
to distinguish an unchanged prefix from a complete append. A partial write,
unexpected record or head disagreement requires independent reconciliation.
Do not retry an action, truncate a log or promote a review receipt into
permission to append.

## Check the signed observation after an interruption

Suppose the writer stopped after recording a rollback result. The
`proposed_present` diagnostic establishes that the expected record is
there. To review what the evidence signer attested to on either side of
that record, use
[`IncidentReview.ReviewRecoveredAppend`](../../src/core/syswarden-core/response/linked_linux_amd64.go).
It repeats the comparison under the log lock. An earlier diagnostic
cannot substitute for that comparison.

1. Keep the last acknowledged head and its redacted capsule as the prefix.
   Obtain the exact proposed observation, expected next head and the digest
   of the next redacted capsule from protected records outside the disputed
   log. Obtain both capsules under the same current evidence trust snapshot.
   Limit each to 1 KiB. If either is unavailable, stop the signed review.
2. Obtain a fresh grant for the successor display. In
   `RecoveredAppendAccess`, set `RecoveryAccess` to the authorized prefix
   pins, proposal and review grant. Supply `NextHeadSHA256` and
   `NextCapsuleSHA256` separately. Keep the prefix capsule in
   `IncidentReview.Capsule`. Pass the next capsule to the method. Hold one
   immutable lease across both grant lookups and both peer checks. Revoke
   the grant on any change to the files or their custody.
3. Expect exactly one matching append. Its observation time must be at
   or after the prefix signature and at or before the successor signature.
   The record chain orders events within a second. A signature dated after
   the assessment, a fork with the same status, an extra record or a
   changed grant prevents display. Preserve the bytes on refusal.
4. Match the private frame to the independently authorized **successor**
   row. For example, a failed rollback still shows `failed` and a missing
   rollback confirmation. A successful rollback with withheld evidence
   shows `rolled_back` and a redacted result. Check the actual host, access
   and ownership separately. Neither display advances the protected head,
   proves durable storage or authorizes another operation.

### Review two received capsule files

When both redacted capsules arrive as files, use
[`IncidentReview.ReviewReceivedAppend`](../../src/core/syswarden-core/response/linked_linux_amd64.go).
It checks the same single observation and returns the same private
successor display. Keep the local transaction log, signed event journal,
original replay plan, approval, trust and independent pins under separate
custody from the transfer.

1. Authorize both file reads before calling the reader. Open two distinct
   private copies under the [received file rules](EVIDENCE_CAPSULE.md#verify-a-received-file-against-local-history).
   Leave `IncidentReview.Capsule` nil. Pass the prefix file first, the
   successor file second and the current `RecoveredAppendAccess` resolver
   last. Neither file provides a grant.
2. Keep the same lease throughout. The reader compares the bytes and file
   metadata after each of the two grant checks and two peer checks. It
   leaves both handles open and preserves their offsets. Only access time
   is excluded from the metadata comparison because reading may update it.
3. Keep the original incident requirements even when an expected source
   was missing. A replay that drops that requirement can yield the same
   verdict and hide a gap. Its digest no longer matches the signed plan.
   A changed journal anchor, incomplete publication, changed file or
   withdrawn grant also leaves the reviewer without a frame. Preserve
   both files and reconcile the local history independently.

## Compare a known incident offline

A disconnected verifier with separately authorized local evidence can use
[`OfflineReview.VerifyReceivedIncident`](../../src/core/syswarden-core/response/offline_incident_linux_amd64.go).
Supply one [received redacted capsule](EVIDENCE_CAPSULE.md#verify-a-received-file-against-local-history),
the local transaction directory and the original signed journal and replay
inputs. Keep all three under one immutable lease. Resolve read permission,
the independent plan and incident pins and trusted time on both lookups.
Stop if current authority or time cannot be established offline.

The private comparison returns the historical transaction state, capsule
assessment and the same six explanation lines used by the incident view.
It requires neither a peer connection nor a retained writer receipt.
For example, dropping a missing source from the original replay plan can
preserve the verdict while hiding a gap. The
[offline tests](../../src/core/syswarden-core/response/offline_incident_linux_amd64_test.go)
show that this substitution prevents the entire comparison. Keep the
explanation private. It grants no display access, action or head update.

## Require current custody for disclosure

For an [outcome export](EVIDENCE_CAPSULE.md#authorize-a-redacted-outcome-export),
use [`ResponseBasis.WithCustody`](../../src/core/syswarden-core/incident/response_basis_linux_amd64.go)
to restrict a copy of the replay plan to the
[latest committed publication](JOURNAL_CUSTODY.md#read-the-latest-committed-publication).
Missing custody, pending recovery or a superseded checkpoint blocks this
review. The original plan remains available for authorized historical
investigation. Never drop the custody requirement to obtain an export.

For a custodied review,
[`ResponseBasis.WatchPublication`](../../src/core/syswarden-core/incident/response_basis_linux_amd64.go)
checks the [independent head and local ledger](JOURNAL_CUSTODY.md#read-the-latest-committed-publication)
before the first grant, after each grant and peer lookup and after
replay. A competing lease still held at a check blocks the incident
frame. Changes that leave no trace between checks can go undetected.
The [custody tests](../../src/core/syswarden-core/response/custody_linux_amd64_test.go)
exercise this interruption at all four lookups without changing the files.

The reader checks borrowed evidence immediately before and after each
custody lookup, including the signed replay. If a grant callback changes
the approval signature, review stops before another lookup can restore
the old bytes. A change during replay also stops review before the
second grant. Keep all inputs immutable throughout.

Replacing the ledger with an identical copy also stops disclosure.
Keep the original and replacement private, reconcile the head and
obtain a fresh lease and selection.
The [review tests](../../src/core/syswarden-core/response/outcome_export_linux_amd64_test.go)
exercise all four lookups and compare the separately authorized
historical explanation, including its missing source.

Compare the independently replayed incident digest and all six explanation
lines with the approved selection. A missing source stays visible even
when rollback succeeded. The [recipient tests](../../src/core/syswarden-core/response/outcome_export_linux_amd64_test.go)
pass the released capsule to a separate process with its own synthetic
verification inputs. It reconstructs the same explanation and timeline
without receiving display text or the sender's disclosure grant.

## Compare the incident after a pending restart

The [pending restart review](RESPONSE_INVESTIGATION.md#review-after-losing-a-pending-receipt)
replays the same selected decision from the independently pinned signed
journal. Compare its six explanation lines with the private display and
offline report. Preserve the original source requirements, including any
missing source. A matching verdict alone cannot establish that the replay
still describes the same incident.

The [agreement tests](../../src/core/syswarden-core/response/pending_restart_linux_amd64_test.go)
compare all three paths for each playbook. Omitting a required source or
removing the selected decision withholds the entire reminder. A degraded
incident remains degraded and supplies no independent action authority.

## Compare the decision with a verified outcome

Use the [inspection history comparison](EVIDENCE_CAPSULE.md#compare-a-complete-inspection-history)
to review the same selected decision after verification or network rollback.
Keep the original source requirements, evaluation, resolved records and
signed journal under the same authorization as the private timeline.
Compare all six explanation lines with the authorized incident view.
Restoration of the owned state cannot repair a missing incident source
or remove the degraded classification.

The [recipient tests](../../src/core/syswarden-core/response/outcome_process_linux_amd64_test.go)
run a separate verifier process for all three playbooks. It receives
neither the displayed explanation nor an expected result. The parent
compares a digest of its answer with the original explanation, timeline
and capsule assessment. Dropping a required source or resolved record
prevents the comparison even with an unchanged signed capsule.

## Review a known head

With a verified head, obtain the current peer selection and a separate
redacted review grant. Supply the original request, protected head,
approval and capsule digests, independently pinned incident and plan,
journal inputs and [capsule trust](EVIDENCE_CAPSULE.md) to
`IncidentReview.Read`. The reader verifies the ledger and redacted capsule
before reopening the journal. It rechecks the grant and peer selection
before returning a view. Keep the journal, plan, approval, capsule root and
capsule signer keys separate. Withdraw the grant on any input change.

Only the private, short-lived `syswarden.response-incident.v1` display
leaves this reader. Send the exact digest and authorized selection through
an independent trusted channel. Never export the frame as a signed proof.
The [CLI renderer](../../src/core/syswarden-cli/pkg/incidentreview/response.go)
requires scope, subject and revision. The
[terminal view](../../src/core/syswarden-tui/pkg/investigation/linked.go)
reconstructs the subject from the selected row. Open the detail and press
`e` to toggle an attached view. Invalidate the view immediately on revocation.

In the [synthetic example](../../testdata/contracts/v5-response-incident.json),
the policy decision says `block`, one source is missing and the response
history says `verified`. The observation is redacted. A reviewer cannot
infer either complete evidence or active protection from this display.

## Choose the evidence required for display

Select the review before reading the evidence. `IncidentReview.Read`
shows signed history with a matching retained receipt. For a stronger
check, use one of the [status readers](../../src/core/syswarden-core/response/status_linux_amd64.go).

| Question | Reader | Additional evidence |
| --- | --- | --- |
| Does the proposal still pass inspection? | [`ReadPending`](RESPONSE_INVESTIGATION.md#display-an-inspected-proposal) | Current target, access, ownership and approval checks |
| Can the expiry observation be reconstructed? | [`ReadExpiry`](EVIDENCE_CAPSULE.md#compare-a-network-expiry) | Original application, verification and expiry inspections |
| Did rollback lack a confirmation? | [`ReadUnresolvedRollback`](RESPONSE_INVESTIGATION.md#inspect-an-unresolved-network-rollback) | Original inspections through rollback intent and any recorded failure |
| Can the observed outcome be reconstructed? | [`ReadOutcome`](EVIDENCE_CAPSULE.md#display-a-reconstructed-outcome) | Original private inspections through verification or confirmed rollback |

All four require the latest committed journal under independent custody.
Authorize all private reads before entry. Supply the selected peer, signed
redacted capsule and independently resolved disclosure grant. After restart
the protected head and approval must still be available. The in-memory
receipt may be absent. Any supplied receipt must match the complete replay.

The [agreement tests](../../src/core/syswarden-core/response/status_linux_amd64_test.go)
compare the private frames and offline explanations with the original
missing source intact. The same display format carries no evidence of
which checks ran. Keep the review decision private and separate from the
frame. Never substitute the historical reader after a failed status check.

### Compare the incident after expiry

After a restart, obtain a fresh authorized peer row, the protected head
and the three inspections. Use `IncidentReview.ReadExpiry` to compare
the redacted display with the private offline explanation. Check all six
incident lines, including any missing source. The display says `expired`
and withholds the observed state. Only the private comparison distinguishes
a lingering effect from the original owned state. Neither establishes when
a rule changed. The [agreement tests](../../src/core/syswarden-core/response/expiry_linux_amd64_test.go)
show that dropping a missing source withholds both results. When using
[recorded peer reads](PEER_READS.md#resume-with-private-replay-history),
a conflicting replay head at the final peer check also blocks the display.

### Compare an unresolved rollback

For a signed `partial` or `failed` network rollback, compare the six
historical explanation lines from `IncidentReview.ReadUnresolvedRollback`
with the [private inspection](RESPONSE_INVESTIGATION.md#inspect-an-unresolved-network-rollback).
Keep missing sources visible. The display checks the original files
and the peer grant. It omits the fresh local measurement and native
source states. The [restart tests](../../src/core/syswarden-core/response/unresolved_linux_amd64_test.go)
withhold both comparisons if the original missing source is omitted.

## Reproduce the checks

From the repository root on Linux AMD64, use an unprivileged account and
a private temporary directory on a supported local filesystem.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race \
  ./src/core/syswarden-core/incident \
  ./src/core/syswarden-core/response \
  ./src/core/syswarden-core/capsule \
  ./src/core/syswarden-cli/pkg/incidentreview \
  ./src/core/syswarden-tui/pkg/investigation
```

The [writer test](../../src/core/syswarden-core/response/interruption_linux_test.go)
exits a child after a synchronized append and before receipt delivery.
It covers 15 transitions for each network playbook and six for quarantine.
Three separate truncated copies per transition model 108 incomplete writes,
including a missing final newline. The parent checks exact bytes, independent
heads, both evidence disclosures and refusal to append twice. This models
process exit and short writes using synthetic observations. It does not
simulate power loss during synchronization or validate real host changes.

The [signed recovery tests](../../src/core/syswarden-core/response/append_review_linux_amd64_test.go)
compare the private frames from memory and received files byte for byte
with an independent review of the next head after a writer exits. They
cover network expiry, rollback intent, success and failure, and
quarantine verification. They also check refusal
of a torn or conflicting log, incorrect journal anchor, substituted object,
changed capsule, out-of-order signatures and revoked access.

The [received file tests](../../src/core/syswarden-core/response/received_append_linux_amd64_test.go)
also truncate the segment and checkpoint separately, replay a decision
with a missing source omitted and change each file during authorization.
The reader returns no partial display in any of these cases.

## Remaining acceptance

| Issue | Component evidence | Still required |
| --- | --- | --- |
| [#225](https://github.com/duggytuxy/syswarden/issues/225) | Locked signed window, receipt, truncation refusal and recovery against original anchors | Native durability, retention and capacity tests |
| [#228](https://github.com/duggytuxy/syswarden/issues/228) | Selected decision, timeline, substitutions and visible gaps across restart | Live source correlation, independent quality checks and installed consumer agreement |
| [#230](https://github.com/duggytuxy/syswarden/issues/230) | Pending intent, grant changes and comparison of one exact append against both protected heads | Real write and sync interruption, lease integration, head custody and recovery access |
| [#231](https://github.com/duggytuxy/syswarden/issues/231) | All three signed playbooks linked to the selected incident through interrupted observations | Native effects, expiry, preserved access and authorized restoration |
| [#232](https://github.com/duggytuxy/syswarden/issues/232) | Both redacted capsules, signature times, current selection and two independent display adapters | Operational custody, installed readers and export privacy validation |

These checks contribute component evidence only. Release IVV remains open.

## Keep the journal stable during an incident read

Hold a private read lease over the journal directory, signed segment,
checkpoint and review inputs. The read, acknowledgement diagnostic and
successor comparison now check the directory and both names before the
first grant lookup and after every grant and peer lookup. A replacement
with identical bytes still stops disclosure. The two received capsules
remain independently checked. No result can advance the journal head.

If the reader refuses after rotation or another directory change, preserve
both publications. Reacquire the lease, independent continuity anchors,
peer selection and disclosure grant before a fresh review. Never copy a
previous verdict into a new attempt. The metadata check ignores access
time and cannot prove what happened between observations. The locked
journal read, signature checks and original source requirements still apply.

The [replacement regression](../../src/core/syswarden-core/response/received_append_linux_amd64_test.go)
checks each file at all four callbacks, including the final peer lookup
after replay. It preserves both originals and replacements.

## If the transaction advances during review

The private transaction directory and the selected response log must also
stay stable until the read finishes. The incident reader checks their
metadata before the first grant and after each grant and peer lookup.
Ordinary `ReviewEvidence` checks the same objects around both peer lookups.
The reader checks the named entry without following links and ignores
access time. No other process should publish in the directory during
review. An unrelated directory change can invalidate the result.

For example, the writer might record a valid verification while the
reviewer checks an earlier application. If that append arrives during the
final peer lookup, the [reader refuses the stale result](../../src/core/syswarden-core/response/linked_linux_amd64_test.go)
and preserves the later record. A refusal supplies neither a frame nor
an acknowledgement diagnosis. Preserve the log, reacquire the lease,
reconcile the independent head and request fresh access. Never retry
the host action based on a missing result. Sampling cannot detect all
changes between checks or establish durable head custody.
