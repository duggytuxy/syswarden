# Reviewing a response and its evidence

This development path connects five work packages. It has no installed
listener, mutation service, terminal command or production trust source.
The examples use a synthetic selection. No operator should enable a
permission or change a host to run the component tests.

| Issue | Input | Result |
| --- | --- | --- |
| [#230](https://github.com/duggytuxy/syswarden/issues/230) | Reviewed plan, distinct human approval, current inspection | [Durable intent and subsequent observations](../../src/core/syswarden-core/response/store_linux.go) |
| [#231](https://github.com/duggytuxy/syswarden/issues/231) | One of three [signed playbooks](RESPONSE_PLAYBOOKS.md) | Exact preview with access, ownership, expiry and recovery requirements |
| [#232](https://github.com/duggytuxy/syswarden/issues/232) | Independently recovered attempt and permitted observations | [Capsule](EVIDENCE_CAPSULE.md) with separate authenticity and completeness results |
| [#233](https://github.com/duggytuxy/syswarden/issues/233) | Authorized collector selection and current registry | [Peer rows](PEER_READS.md) with current, stale or absent evidence |
| [#234](https://github.com/duggytuxy/syswarden/issues/234) | Independently pinned private projection | [Read-only terminal model](../../src/core/syswarden-tui/pkg/investigation/view.go) |

## Record one attempt

The caller must hold an exclusive operation lease and supply trusted time
in Unix seconds. Verify current membership, policy, incident, access, key
enrollment and recovery evidence independently. Resolve aliases to actual
principals. A hash, Boolean or signed plan alone cannot perform those checks.
Keep the plan signer separate from the human approver and evidence signer.

1. Review the exact preview. Verify the plan signature against the independent
   selection. Check the target, owner, before state and exclusions again at
   the time of recording. Network plans also require local expiry readiness.
2. The human approver must differ from the initiator and executor. Sign the
   bytes from `Approval.Message` with a separate Ed25519 key. Verify fresh
   MFA at approval and execution. The exclusive deadline is the earliest of
   plan expiry, grant expiry and five minutes after approval. Keep it separate
   from the absolute effect deadline.
3. Call `Begin` with a trusted, already opened directory. It records `pending`
   exactly once per cluster, node, epoch and action. Changing the attempt ID
   cannot open a second slot. There is no host operation in this code.
4. Save the acknowledged head, preview and approval digest in independent
   protected storage. Before any future operation, recheck authority and the
   current head. After a response, use `Record` only with an authenticated
   observation bound to that plan and previous head.
5. On restart use `Recover` with the independent pins. Stop on any uncertainty.
   A missing acknowledgement, empty slot, torn write or head mismatch needs
   separate reconciliation. Do not retry an action from a file or receipt.

For an incident that requires the latest committed publication, pass
`basis.WithCustody(source)` to [`BeginForIncident`](RESPONSE_INCIDENT.md#prepare-a-proposal).
The reader checks independent custody before the first approval lookup
and after each lookup. If another operation still holds custody at a
[check](../../src/core/syswarden-core/response/custody_linux_amd64_test.go),
the reader refuses the attempt before creating its log. Reconcile any pending journal
work and obtain a fresh lease and inspection before a new assessment.
Do not retry with the historical basis.

The [state machine](../../src/core/syswarden-core/response/transaction.go)
separates the following historical claims.

| Transition | Required evidence |
| --- | --- |
| Pending to applied | Exact owned after state, preserved access and an unexpired window |
| Applied to verified | Separate observation digest, matching after state, intact access and ownership before effect expiry |
| Pending, applied or verified to expired | The effect deadline has elapsed. Preserve the observed state. Cleanup is unproven. |
| Pending or applied to failed or partial | Preserve the observed outcome and uncertainty. Neither status establishes absence. |
| Applied, verified, expired or partial to rollback intent | Reconcile the exact owned effect and preserved access. Only the preapproved network compensation is eligible. Show partial until verification. |
| Rollback intent to rolled back or failed | Require a different observation of the original owned state and preserved access for success. Otherwise record failure or retain uncertainty. |

A quarantine cannot authorize its own restore. A separate approval and an
unoccupied, independently checked destination are required. No restoration
is implemented here. Use the [private review](#review-a-separate-restore-approval)
to compare a new decision with the verified quarantine.

For every observation after intent, supply the digest of a fresh verifier
record bound to that attempt and previous head. Two checks may find the
same state. They still require separate evidence. Recording, restart replay
and acknowledgement diagnosis refuse the plan or approval digest, any
digest pinned in the plan, any preceding head and any earlier observation
digest from the attempt. This includes the original artifact evidence and
network access checks. Current and earlier state and ownership digests
cannot serve as verifier evidence, even when a partial, failed or expired
attempt records an unexpected state or owner. Distinct digests alone
cannot establish that the verifier checked the right object. Preserve any
conflicting history exactly and reconcile it independently. Do not repair
it by changing a digest.

## Compare verified outcomes after restart

For a new incident-linked attempt, retain the
[typed inspections](RESPONSE_PLAYBOOKS.md#compare-typed-inspection-records)
from the first application onward. Keep the original signed request,
approval, initial inspection and independent baseline. Preserve each
inspection and its digest separately from the transaction. Protect the
acknowledged head after each append. Never recreate a missing inspection
from the expected state or the transaction under review.

After a restart, use the [private comparison](EVIDENCE_CAPSULE.md#compare-a-complete-inspection-history)
with independently authorized local records. The verifier reconstructs
the initial intent from the original approval and inspection time. It
then rebuilds each transition from the retained checks and compares the
result with the protected final head, local log and signed capsule.

Read the timeline in order. A verified application describes the owned
state at inspection. Only a separate rollback result showing the original
owned state can confirm restoration. For a rolled back attempt,
`RestoredAtOrAfterExpiry` compares that observation time with the original
effect deadline. `EffectExpired` describes the later assessment time.
Neither establishes when a live rule actually ceased to apply.

An expired attempt, rollback intent or signed failure alone cannot pass
this comparison. Preserve the uncertainty in the ordinary historical
review and reconcile independently. Never retry an action from a refusal.
The [synthetic tests](../../src/core/syswarden-core/response/outcome_linux_amd64_test.go)
also exercise a review that crosses the deadline after early restoration.

## Review an application interrupted before verification

If the last protected head records `applied`, `partial` or `failed`
without a verification or rollback attempt, keep that history intact.
This comparison works for all three playbooks after loss of the in-memory
receipt. A disputed head still needs [acknowledgement review](RESPONSE_INCIDENT.md#investigate-a-lost-acknowledgement)
first.

1. Authorize the private reads and retain exclusive custody. Obtain the
   original request, current custodied journal, signed redacted capsule
   and [inspection files](EVIDENCE_CAPSULE.md#compare-a-complete-inspection-history).
   Supply one application, partial or failure inspection. If a partial
   or failed result followed application, supply both in that order.
   Resolve each digest independently and leave unused slots empty.
2. Call [`OfflineReview.ReviewUnverifiedApplication`](../../src/core/syswarden-core/response/unresolved_linux_amd64.go).
   Supply a fresh [effect inspection](RESPONSE_PLAYBOOKS.md#inspect-an-incomplete-application)
   before and after replay. Compare the returned timeline and original
   status with the latest measurement time. Even two observations of
   `effect_present` cannot supply a missing verification. Two observations
   of `original_state` cannot establish that the operation never ran.
3. For an independently authorized peer display, use
   [`IncidentReview.ReadUnverifiedApplication`](../../src/core/syswarden-core/response/status_linux_amd64.go)
   with the same inspection files and protected pins. This historical
   view withholds measurements. An unattempted rollback remains
   `not_applicable`. For a missing rollback result use the
   [separate comparison](#inspect-an-unresolved-network-rollback).

Neither path issues a receipt, changes the log, permits a retry or
qualifies for verified outcome export. The [restart tests](../../src/core/syswarden-core/response/application_linux_amd64_test.go)
reopen synthetic histories. Native interruption, access preservation
and recovery of a disputed durable head still need independent testing.

## Investigate a network deadline after restart

For a verified block or isolation, keep the signed effect deadline
separate from the time of the [expiry inspection](RESPONSE_PLAYBOOKS.md#measure-an-expired-network-effect).
Recover the protected head and order the three private inspections by
transaction step. Use the [expiry comparison](EVIDENCE_CAPSULE.md#compare-a-network-expiry)
even if the in-memory receipt was lost. Read the final timeline entry
alongside `EffectUntil`.

- `original_state` means the inspection matched the original owned state.
  It cannot establish the exact time or cause of the change.
- `effect_present` means the inspection still matched the approved effect.
  Reconcile ownership, access and the local expiry mechanism independently.

Both histories stay `expired`. Neither result authorizes a retry, an
export or a rollback. A missing inspection leaves the question open.
The [restart tests](../../src/core/syswarden-core/response/expiry_linux_amd64_test.go)
model a delayed inspection by reopening the local transaction. They do
not exercise a host reboot or an installed timer.

## Reconcile a lost expiry receipt after verification

For #230, keep the independently acknowledged verification head and
its signed redacted capsule. If the expiry write is uncertain, use
[`OfflineReview.ReviewDisputedExpiry`](../../src/core/syswarden-core/response/unresolved_linux_amd64.go)
under one exclusive lease. Authorize the prefix, signed successor,
current incident journal and [three original inspections](RESPONSE_PLAYBOOKS.md#measure-an-expired-network-effect)
before reading them. Pin the successor independently of the disputed
log. Missing bytes, a torn record or a further append stop this review.

Read `EffectUntil` as the scheduled deadline. The final timeline entry
dates `ExpiryInspectionState`. Compare it with the fresh `ObservedState`
at `ObservedAt`. Even if those measurements differ, the history remains
`expired`. Preserve the evidence and investigate any discrepancy.
This read cannot advance a protected head, issue a receipt, confirm
cleanup or authorize a retry.

The [synthetic persistence checks](../../src/core/syswarden-core/response/disputed_expiry_linux_amd64_test.go)
compare complete records after a simulated acknowledgement loss with
the ordinary expiry reader. They also withhold a result after a short
write. Physical power loss and native timer behavior remain untested.

## Reconcile a lost rollback intent after verification

For a verified block or isolation, retain the signed verification or
subsequent expiry as the acknowledged prefix. When the rollback intent
write is uncertain, pin its proposed head and signed capsule separately.
Use `OfflineReview.ReviewDisputedRollbackIntent` under one private lease
with the current incident journal and all original inspections. Supply
application and verification, the expiry measurement if recorded, then
the exact rollback intent. The owned effect must still have been present
at the last recorded inspection before the intent and at the intent.

Compare both fresh measurements with the ordered history. Even if the
original state has returned, the history stays `partial` with a missing
rollback result. A missing write, a later result or a change to unrelated
policy stops this comparison. Keep both records and reconcile the
protected head independently. This review grants no retry or append.

The [recovery test](../../src/core/syswarden-core/response/disputed_rollback_linux_amd64_test.go)
simulates acknowledgement loss after synchronization. It leaves native
rollback, power loss and continuous access checks open.

## Reconcile a lost final rollback acknowledgement

For #230, when the network rollback intent is acknowledged but the final
write is uncertain, use `OfflineReview.ReviewDisputedRollbackOutcome`.
Keep the signed intent as the prefix. Pin the signed terminal observation
independently as the successor. Retain the application, verification,
optional expiry, intent and terminal inspections in order. Authorize all
reads under one exclusive lease on the original records and current
incident publication. Repeat the ownership, access and unrelated policy
checks around replay.

Read `History` before comparing `ObservedState`. A signed failure stays
`failed` with a missing confirmation even when the original state has
returned. A signed return stays `rolled_back` with a redacted result even
if the effect is present again. Investigate any disagreement. Preserve
the records and resolve the protected head independently. This comparison
cannot retry a rollback, advance the head or prove timely restoration.

The [regression](../../src/core/syswarden-core/response/disputed_rollback_linux_amd64_test.go)
models both outcomes before and after a recorded expiry. A missing write,
reused capsule, unverified application or loss of access prevents review.

## Review expiry before verification

When a block or isolation reaches its deadline directly from `pending`
or `applied`, keep the signed prefix and the later `expired` record.
Use [both capsules](EVIDENCE_CAPSULE.md#compare-a-signed-expiry-after-an-interruption)
with the current custodied incident journal. Require one exact expiry
append and [two fresh inspections](RESPONSE_PLAYBOOKS.md#measure-an-expired-network-effect)
that agree across replay.

Read `ExpiryInspectionState` at the final timeline entry, which can be
later than `EffectUntil`. Compare it with `ObservedState` at `ObservedAt`.
The states can differ. The [restart tests](../../src/core/syswarden-core/response/unverified_expiry_linux_amd64_test.go)
preserve both measurements without inferring application, timely cleanup
or rollback. The history remains `expired` and grants no retry or export.

## Review a disputed rollback after unverified expiry

For #230, first establish the exact expiry head independently. This path
applies only when the deadline inspection still showed the owned block or
isolation. Keep the application inspection if one exists. A timeline may
also go straight from intent to expiry. Never insert an application or
verification record to fill that gap.

Use the [original playbook checks](RESPONSE_PLAYBOOKS.md#measure-an-unverified-effect-before-rollback)
and the two redacted capsules under one exclusive lease. Compare the signed
prefix with exactly one disputed append. If the intent itself is uncertain,
resolve it before evaluating a later step.

| Acknowledged prefix ends in | Disputed append | Offline review method | Historical state and rollback evidence |
| --- | --- | --- | --- |
| Expiry | Rollback intent | `ReviewUnverifiedRollbackIntent` | `partial`, result missing |
| Rollback intent | Failure | `ReviewUnverifiedRollbackFailure` | `failed`, result missing |
| Rollback intent | Return to the original state | `ReviewUnverifiedRollbackResult` | `rolled_back`, result redacted |

Compare `ExpiryInspectionState` with the later `ObservedState` separately.
A fresh sighting of the original state cannot complete a missing result.
The [reopened histories](../../src/core/syswarden-core/response/expiry_rollback_linux_amd64_test.go)
use synthetic observations. They provide no writer receipt, retry authority,
verified export or evidence of live cleanup.

## Review a rollback intent before verification

After an interruption, a network attempt can have a signed `applied`
or `partial` observation followed by a disputed rollback intent. A partial
application and the intent can both display `partial`. Check the ordered
steps and the rollback result to distinguish them.

Use [both signed records](EVIDENCE_CAPSULE.md#compare-a-rollback-intent-without-verification)
with `OfflineReview.ReviewUnverifiedRollbackIntent` under one private
lease. Require exactly one additional intent and the original incident
publication. Repeat the [local inspection](RESPONSE_PLAYBOOKS.md#measure-an-unverified-effect-before-rollback)
before and after replay. Keep the effect deadline separate from the
inspection time. Even if the latest observation shows the original
state, the signed history remains `partial` and the result stays missing.
The [restart checks](../../src/core/syswarden-core/response/unverified_rollback_linux_amd64_test.go)
use synthetic measurements. This comparison cannot authorize a retry,
confirm rollback or release a verified outcome.

## Reconcile a disputed failure after an unverified rollback intent

An acknowledged network rollback intent can be followed by a failure
whose receipt was lost. When the application was never verified, use
`OfflineReview.ReviewUnverifiedRollbackFailure` under one private lease.
Start from the independently protected intent head. Keep the two
[signed capsules and original inspections](EVIDENCE_CAPSULE.md#compare-a-failure-after-rollback-intent)
and the latest custodied incident publication available throughout.

Repeat the [network checks](RESPONSE_PLAYBOOKS.md#inspect-a-network-rollback-failure)
before and after replay. The timeline must end in `rollback_intent` then
`failed`. Compare the fresh state and measurement time with the original
deadline separately. Even an `original_state` measurement after expiry
leaves the signed failure intact and the rollback result missing.

If any check fails, keep the records private and reconcile ownership,
access and the timer independently. The [restart tests](../../src/core/syswarden-core/response/unverified_failure_linux_amd64_test.go)
use synthetic observations. This review issues no writer receipt, export
or permission to repeat the operation.

## Reconcile a disputed rollback result before verification

For #230, a block or isolation may have a signed rollback intent after
an application or partial observation, with no separate verification.
If the acknowledgement for the return to the original state was lost,
use [`OfflineReview.ReviewUnverifiedRollbackResult`](../../src/core/syswarden-core/response/unresolved_linux_amd64.go).
Authorize both redacted capsules and the private files under one exclusive
lease. Resolve the acknowledged intent head independently. Reconstruct
the application, any partial observation, intent and one exact result
against the latest custodied incident publication.

Repeat the [ownership and access checks](RESPONSE_PLAYBOOKS.md#inspect-a-network-rollback-result)
before and after replay. Compare the last timeline entry with `EffectUntil`
and the fresh measurement at `ObservedAt`. A historical `rolled_back` result
can coexist with a later `effect_present` measurement. Investigate that
disagreement independently. Neither measurement supplies the missing
application verification or establishes when a live rule changed.

The [restart checks](../../src/core/syswarden-core/response/unverified_result_linux_amd64_test.go)
also reject a failure, a missing prefix, reordered inspections and lost
custody. This private comparison grants no retry, receipt, head update
or verified outcome export. Native effect and persistence tests remain open.

## Inspect an unresolved network rollback

After an interruption, a protected head can end at rollback intent
(`partial`) or a recorded failure (`failed`). Keep the original deadline.
If the head itself is disputed, first
[reconcile the acknowledgement](RESPONSE_INCIDENT.md#investigate-a-lost-acknowledgement).

1. Authorize the private reads and retain exclusive custody. Obtain the
   [redacted capsule and inspection files](EVIDENCE_CAPSULE.md#verify-an-unresolved-rollback)
   and the latest committed incident journal.
2. Call [`OfflineReview.ReviewUnresolvedRollback`](../../src/core/syswarden-core/response/unresolved_linux_amd64.go).
   On both sides of replay, independently check the current grant,
   [target and policy](RESPONSE_PLAYBOOKS.md#inspect-a-network-rollback-failure)
   and trusted time. Each inspection must match its lookup second.
   Keep any [native coverage report](OPTIONAL_OBSERVATION.md#check-coverage-during-rollback-review)
   separate from evidence of the owned effect.
3. Read the timeline and signed history alongside the latest measurement
   time. `original_state` means the owned state matched the original
   baseline at both checks. `effect_present` means it still matched
   the approved effect. Neither establishes when the state changed or
   whether rollback ran. Preserve the missing result in both cases.

On disagreement, preserve the files and reconcile access, ownership and
the local timer independently. No result grants a retry, an append or
an export. The [synthetic restart checks](../../src/core/syswarden-core/response/unresolved_linux_amd64_test.go)
reopen an existing log. Native rollback and interruption during storage
synchronization remain unverified.

## Review a separate restore approval

For one verified quarantine, authorize access to the private records and
hold the exclusive operation lease. Keep the original plan, approval,
inspection records, protected head and signed redacted capsule. Require
the current journal checkpoint under independent custody. An incomplete
or failed quarantine cannot support this review.

1. Review the [object and destination](RESPONSE_PLAYBOOKS.md#check-a-quarantine-restore-destination).
   Obtain a separate human decision after reviewing the signed quarantine
   outcome. Sign `RestoreApproval.Message()` with the authorized Ed25519
   approval key. Retain the SHA-256 of the message followed by the detached
   signature independently. The approver must differ from the initiator
   and executor. Keep the approval key separate from the plan, journal
   and evidence keys.
2. Call [`OfflineReview.ReviewQuarantineRestore`](../../src/core/syswarden-core/response/restore_linux_amd64.go).
   Supply the approval, signature, original evidence and a resolver for
   fresh authority, MFA, trusted time and both inspections. The decision
   must cover the exact plan, head, capsule, recovery procedure, destination,
   principals, grant generation and approval window. The signed capsule
   cannot postdate the decision.
3. Read the quarantine verification, approval and review times separately.
   The exclusive approval deadline is the earliest of grant expiry, signed
   decision expiry and five minutes after approval. The old quarantine
   deadline cannot renew or shorten this separate window.

On refusal preserve the evidence, reconcile custody and review the current
state independently. Success returns only private times. It consumes no
approval and issues no receipt. The [component checks](../../src/core/syswarden-core/response/restore_linux_amd64_test.go)
leave one-time consumption, protected recovery writes and verification
after a real restore open for native testing.

## Withhold an unresolved outcome

Before [releasing a redacted capsule](EVIDENCE_CAPSULE.md#authorize-a-redacted-outcome-export),
reconcile the entire attempt against the protected final head. An
acknowledged verification can precede a rollback intent whose append
succeeded but whose acknowledgement was lost. The older signed capsule
can still verify against the earlier prefix. It cannot describe the
complete log. Preserve the proposal, both histories and all inspection
records for [interruption review](RESPONSE_INCIDENT.md#investigate-a-lost-acknowledgement).

Expiry alone, an open rollback intent and a signed rollback failure
also withhold this export. Use the ordinary historical view to retain
their actual status. The [refusal tests](../../src/core/syswarden-core/response/outcome_export_linux_amd64_test.go)
reopen the exact durable attempt after each refusal. Disclosure grants
no permission to append, restore, retry or change an independent head.

## Recheck a pending incident

Use [`RecheckPendingIncident`](../../src/core/syswarden-core/response/pending_linux_amd64.go)
only for an acknowledged pending attempt under continuous exclusive custody.
Keep the original request and inspection intact. Supply the original
receipt and [incident inputs](RESPONSE_INCIDENT.md#prepare-a-proposal).
Resolve a fresh `PendingInspection` before and after the locked reads.

1. Recheck current authority, revocation, incident and plan pins, approval
   digest and protected head. Independently resolve the exact typed plan,
   target and current inspection. Copying these values from the original
   proposal cannot establish the current state.
2. Both assessments must agree within the current inspection's Unix second,
   after or at the intent and strictly before its approval deadline. The
   reader replays the original approval, log and signed incident. A later
   observation, a review receipt or any changed input stops the check.
3. Preserve the history on refusal and reconcile the independent head.
   The [regressions](../../src/core/syswarden-core/response/pending_linux_amd64_test.go)
   include a valid application recorded during the second lookup. The
   reader preserves that observation and refuses the pending claim.

Success records nothing and authorizes no effect or retry. A pending
record alone cannot establish that an interrupted host action never ran.
The caller still needs independent evidence, exclusive custody and native
checks at the point of effect.

### Review after losing a pending receipt

Use [`ReviewPendingAfterRestart`](../../src/core/syswarden-core/response/pending_linux_amd64.go)
only if independent custody retained the acknowledged intent head and
approval. Obtain permission for the private review, reacquire exclusive
custody and supply the original signed request and inspection. Resolve the
same fresh inputs described above twice. Never recover the expected head
from the disputed log.

The reader replays the complete local history against those pins and
requires the intent to remain the last record. Even a correctly pinned
applied state cannot supply a pending review. A changed grant, inspection,
incident or history withholds the entire result. Preserve the log and
reconcile the current state separately. The
[restart tests](../../src/core/syswarden-core/response/pending_restart_linux_amd64_test.go)
exercise a later write during the final inspection. Success provides
private review text and the original deadlines. It creates no receipt,
renews no approval and cannot establish whether an effect occurred.

### Display an inspected proposal

For a selected peer, use
[`IncidentReview.ReadPending`](../../src/core/syswarden-core/response/status_linux_amd64.go)
under the [incident display requirements](RESPONSE_INCIDENT.md#choose-the-evidence-required-for-display).
Resolve both `IncidentAccess` and `PendingInspection` twice. The signed
history must end at the protected intent. Both peer assessments must fall
in the inspection's Unix second. The frame expires no later than the
original approval deadline.

If a later observation arrives or the inspection changes, stop and
reconcile the protected head. The [display tests](../../src/core/syswarden-core/response/status_linux_amd64_test.go)
also exercise an expired proposal. Its authorized history still shows a
missing observation. It no longer qualifies for an inspected display.

## Storage and recovery boundary

The local writer compares the private directory and transaction file
metadata around replay and before an append. It takes a fresh file
observation after writing and checks both objects again after syncing
and reading the record back. A changed modification time can invalidate
an acknowledgement even if the bytes still match. The writer ignores
access time and allocated block counts. Preserve the log and independent pins
and follow the interrupted write procedure below. A later successful
comparison cannot establish that the earlier sync covered these bytes.
The [persistence tests](../../src/core/syswarden-core/response/persistence_linux_amd64_test.go)
simulate changes during sync. Keep the exclusive lease, since changes
between samples can go undetected.

Use a private local directory with mode `0700`, owned by the effective user
and group, with trusted ancestors and stable custody. Each action file is a
regular single-link file with mode `0600` and the same owner. The implementation
takes a nonblocking advisory directory lock, verifies the existing chain,
appends one canonical record, synchronizes file and directory, and reads
back the exact bytes before returning a receipt. The file limit is 16 KiB
and each line is bounded to 2 KiB. No repair path truncates a damaged file.

This private attempt history stores no raw object or credential. Keep it
separate from the [event journal](EVENT_JOURNAL.md), whose frames represent
observations under a different contract. The private file does not establish
its own authenticity. Protect retained inputs, independent heads, recovery
copies and deletion policy separately. Global serialization, quotas across
attempts, protection against privileged rollback, signature custody and
final reconciliation of lost acknowledgements remain external responsibilities.

## Review after an interruption

If `Begin` or `Record` returns an error, discard any claim of success.
Use `errors.Is(err, response.ErrCommitUncertain)` to identify a newly
created slot or attempted write that did not receive a final acknowledgement.
This error also matches `response.ErrHistory`. A synchronization failure
retains its underlying error. A duplicate intent refused before creation
does not imply another write attempt.

Stop and preserve the exact log, independent plan, approval, proposed
observation and any prior head. A new slot can be empty, partial or fully
populated. Without an acknowledged prefix, reconcile the original intent
and custody independently. Never remove the slot to make a retry possible.
A complete record can remain readable after a failed sync. Its presence
cannot establish durability after power loss.

First establish the last independently acknowledged receipt. If a writer
stopped before returning the next receipt, use
[`InspectAcknowledgement`](../../src/core/syswarden-core/response/recovery_linux.go)
with the exact proposed observation retained outside the log. It holds the
same directory lock during the comparison and rereads the complete file.

| Result | What the reader found | Next step |
| --- | --- | --- |
| `previous_only` | Only the complete protected prefix | Check the actual outcome independently. A missing record says nothing about a host change. |
| `proposed_present` | The prefix followed by exactly one matching canonical record | Reconcile custody, synchronization and the independently expected next head before relying on it. |
| Error | Missing, partial, conflicting, additional or unverifiable data | Preserve the file and stop. No automatic repair or repeated action is safe. |

The diagnostic returns no new head or permission. To review a known head,
supply `RecoverReviewed` with the original signed request and inspection,
the protected approval digest, the protected head and trusted current time.
Check signer and approver status independently before this call. Replay
checks the signatures at the original inspection time, the recorded start,
the exact approval deadline and the final record time. A review after
expiry is historical. Revoked keys fail and `Record` refuses review receipts.
The original journal and investigation encodings remain unchanged.

The [persistence tests](../../src/core/syswarden-core/response/persistence_linux_amd64_test.go)
inject errors at the write, file sync and directory sync boundaries of
private fixture logs. They also check a missing final newline and a change
to directory permissions before readback. The tests reopen each log and
compare its exact bytes after diagnosis. They do not simulate abrupt loss
of power or demonstrate recovery of real host effects.

For an incident-linked attempt with signed evidence on both sides of
the interruption, follow the [signed recovery procedure](RESPONSE_INCIDENT.md#check-the-signed-observation-after-an-interruption).
It checks the original incident and exactly one proposed append before
displaying the later history. A longer history needs separate review.

## Verify a redacted capsule offline

Use [`OfflineReview.VerifyRedacted`](../../src/core/syswarden-core/response/offline_linux.go)
when the independent verifier already holds the private attempt history.
Authorize that read separately. Transfer only the authorized
[capsule](EVIDENCE_CAPSULE.md), keeping the signed request, inspection,
history and trust material private.

1. Resolve the original request, current trust and the independent approval,
   head and capsule pins. Supply trusted current Unix seconds. A sender's
   capsule cannot establish these inputs.
2. Limit the history to 16 KiB and the capsule to 1 KiB before reading.
   Keep both immutable. Supply the entire canonical attempt log through
   its final newline. The verifier checks the signed playbook and approval
   at the original inspection time, replays every transition and checks
   the exact head, approval deadline and redacted projection. The evidence
   signature must cover the final observation and cannot predate it.
3. Inspect the returned observation and rollback markers separately.
   A pending attempt has no observation. A failed rollback has no confirmed
   result. Neither absence can be described as a withheld observation.
   A successful check returns an authentic, incomplete report. On error
   discard the zero report and preserve the original bytes.

This in-memory check authenticates the incident digest in the plan. It
does not reconstruct the incident timeline, establish current protection,
grant display access or return a receipt. Use the
[linked review](RESPONSE_INCIDENT.md#review-a-known-head)
for the journal and peer selection. Never use offline verification to
override a refused review.

### Compare checkpoints across an interruption

Use [`OfflineReview.VerifyRedactedProgress`](../../src/core/syswarden-core/response/progress_linux.go)
when an independent observer retained the exact earlier history and its
redacted capsule. Resolve both head pins and both capsule digests from
protected storage. Use the same signed attempt, inspection, approval and
current trust snapshot to verify both checkpoints. Keep the two histories
and all pins private and immutable throughout the call.

For example, preserve a pending attempt before a restart. After recovery,
the history may include both application and verification. The earlier log
must be a strict byte prefix of the later one. The first new record must
be no earlier than the previous signature, even when the last record is
newer. Equal Unix seconds are allowed because replay checks the order.
A separately signed partial outcome on a different branch of this attempt
cannot establish progress.

The result is the later redacted report. Identical histories, a torn record,
a replacement history or a key change that prevents verification under one
current snapshot require independent reconciliation. Keep the previous
checkpoint intact. This comparison cannot update it, prove that a write
survived power loss or authorize a retry.

## Check the selected evidence

For a plan bound to the original journal evaluation, use the
[linked incident review](RESPONSE_INCIDENT.md#review-a-known-head)
with a separate journal grant and the redacted capsule.

1. Authorize a single viewer and attempt for the duration of the read.
   Supply `ReviewAccess` from independent records. Pin the approval, head and
   capsule separately. Select `RedactedOnly` or `WithCommitments` explicitly.
   The frame revision tracks the displayed update. The peer revision tracks
   the viewer grant. They can differ.
2. [`ReviewEvidence`](../../src/core/syswarden-core/response/review_linux.go)
   checks the latest row with the original reader before reading and again
   before delivery. [`ReviewWindow`](../../src/core/syswarden-core/peerread/reader.go)
   checks the full grant and ordered membership locally. A new refresh
   supersedes prior rows, including when the refresh fails. An unavailable
   node may have valid historical evidence. Its link remains unknown.
3. Match the replayed receipt and node epoch, then verify the exact
   [capsule](EVIDENCE_CAPSULE.md) against the permitted disclosure. Its
   signature must cover the selected history and cannot predate the final
   observation. Neither the evidence root nor signer may double as the
   plan signer or human approver.
4. Deliver the private [review document](../../testdata/contracts/v5-response-review.json)
   with a separately authenticated SHA-256 digest. The fixture has a final
   newline for storage. Wire bytes are compact JSON without a newline.
   No target, observation digest, key or raw evidence enters the panel.
   `Complete` concerns disclosed observations only. A complete record may
   describe a failed action. A missing rollback result stays missing.
5. Call `AttachEvidence` only for the open detail. It checks the digest,
   exact encoding, 2 KiB limit, viewer, revision, identifiers, head, state
   and deadlines. Access expires at the earliest applicable viewer, peer
   or evidence trust deadline and at most 90 seconds after the original
   peer assessment or frame. Pause, refresh, leaving the detail, invalid
   input and expiry clear the proof. Invalidate the whole view on revocation.

## Read the terminal view

Authorize the complete selection and each disclosed field before constructing
`ProjectInvestigation`. Use one cluster, an exact identity and epoch for
each row, an independently authorized optional receipt, a viewer scope
digest and an increasing revision. Authenticate the exact frame digest
independently at delivery. Invalidate the view immediately on revocation,
logout or session loss. A new scope requires a new authorized view.

The terminal accepts up to 512 rows and 1 MiB. It rejects duplicate nodes,
unknown fields, noncanonical data and control characters. Expiry is rounded
down to whole seconds. A current link cannot establish enforcement. The HA
role stays unknown. The detail screen separates collection time, clock and
transport health from the incident, action, attempt, historical outcome,
record digest and effect deadline.

| Key | Read-only behavior |
| --- | --- |
| `j`, `k` or arrows | Move within the authorized selection |
| Enter | Open details for the selected node |
| `e` | Toggle historical evidence when a verified review is attached |
| `a` | Toggle an attached [alert explanation](ALERT_INVESTIGATION.md) for the same selection |
| Escape | Return to the same selection and discard the review |
| `p` | Pause or resume display. Collection continues. Resume needs a fresh update to show current data. |

A failed refresh clears unauthorized data. During pause the model drops
updates without queuing them and invalidates a changed selection. An
ordinary refresh preserves focus by cluster, node and epoch. A different
attempt closes the old detail view. No key authorizes a host change.

## Reproduce the component checks

Run from the workspace root on Linux AMD64 with the repository Go toolchain.

```sh
GOMAXPROCS=2 go test -count=1 -p=1 -race \
  ./src/core/syswarden-core/response \
  ./src/core/syswarden-core/capsule \
  ./src/core/syswarden-core/peerread \
  ./src/core/syswarden-tui/pkg/investigation
GOMAXPROCS=2 go test -p=1 -run '^$' -bench '^BenchmarkInvestigationNavigation$' \
  -benchmem ./src/core/syswarden-tui/pkg/investigation
```

The [shared synthetic frame](../../testdata/contracts/v5-investigation.json)
checks the Core and terminal representations independently. One local
500-row experiment measured 10,000 key-to-string operations per size.
The 95th percentiles were below 0.1 ms at 80x24, 120x40 and 180x60. This
excludes acquisition, transport, terminal I/O and compilation.

A disposable Linux AMD64 VM exercised 15 abrupt process stops after
acknowledged writes, six per network scenario and three for quarantine.
Independent processes recovered the recorded heads, checked the expected
states, verified offline capsules and rendered the corresponding read-only
views including an unavailable peer. The fixture used memory-backed storage
and synthetic host observations. No power-loss durability, real enforcement,
native rollback, eight-hour soak, live enrollment, deployment or release
acceptance is claimed. Track those results separately under the
[validation plan](VALIDATION_PLAN.md).

## Remaining acceptance

The [interrupted writer test](../../src/core/syswarden-core/response/interruption_linux_test.go)
runs each playbook in a separate child with a synthetic observation. The
child exits after appending and synchronizing the observation, before
the parent gets its receipt. The parent checks the exact file bytes,
refuses the previous head and verifies the independently computed next
head. This covers that process boundary only.

The [offline tests](../../src/core/syswarden-core/response/offline_linux_test.go)
use synthetic histories for all three playbooks. They cover stale evidence
after restart, a signed rollback claim that reuses the application record,
incorrect disclosure markers and a signature issued before verification.
These cases leave the installed export path and live observations untested.

| Issue | Component result | Still required |
| --- | --- | --- |
| #230 | Read-only replay and lost acknowledgement diagnosis | Native interruptions during writes and synchronization, recovery access and ownership checks |
| #231 | All three signed definitions checked at restart | Native postconditions, replacement checks and independently approved restoration where applicable |
| #232 | Pinned capsule, role separation, disclosure and signature time checks | Operational key custody and end-to-end export privacy validation |
| #233 | Latest selection checked twice without fetching peer data | Live enrollment, mutual authentication, rotation and partition testing |
| #234 | Pinned proof in read-only detail, including 80x24 | Installed shell integration, accessibility and extended load testing |
