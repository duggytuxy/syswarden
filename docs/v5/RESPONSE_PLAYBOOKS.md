# Signed response playbook previews

The [WP09 playbook validator](../../src/core/syswarden-core/response/playbook.go)
is an inactive development component for [#231](https://github.com/duggytuxy/syswarden/issues/231).
It previews one proposal and verifies the signed definition for the
[WP08 transaction code](../../src/core/syswarden-core/response/transaction.go).
It has no operator entry point, shell, script interpreter, firewall writer,
file mover or restore function. Existing integrations retain their own
[authority boundaries](SCOPE_AND_AUTHORITY.md#response-compatibility).

## Reviewing a proposal

For a proposal tied to one historical policy evaluation, follow the
[incident binding procedure](RESPONSE_INCIDENT.md#prepare-a-proposal).
The independent target review and approval still apply.

`PreviewPlan` returns a copy of the exact plan, its SHA-256, the proposed
change, preserved access, approval requirements and recovery instructions.
Review the node and epoch, the control owner and target, the incident and
revision, the initiator, the action and attempt, and both deadlines. Resolve
the pinned ownership, preconditions, before and proposed after states,
verification procedure and recovery plan from independent records. Stop on
any missing, changed, stale or ambiguous input. A digest identifies bytes
but cannot establish a successful check.

| Kind | Exact change and required evidence | Recovery boundary |
| --- | --- | --- |
| `temporary_network_block` | One canonical IPv4 or IPv6 unicast address on one node for at most 60 minutes. Reject prefixes, lists, hostnames, zones, mapped IPv4 and noncanonical spellings. | Expire only this owner's exact claim. Preserve other rules and claims on the same address. |
| `temporary_outbound_isolation` | One node for at most 15 minutes. Keep SSH, console recovery and HA available. No address selector is permitted. | Remove only the owned isolation claim and verify unrelated traffic policy and recovery access. |
| `artifact_quarantine` | One object with an immutable identity and owner, a changed content digest relative to a pinned baseline, original metadata, evidence and a distinct recovery copy matching the modified bytes. | Preserve evidence. Require separate restore approval, a fresh identity and ownership check and an unoccupied destination. A quarantine plan cannot approve a restore. |

Both network definitions require separate pins for SSH, console recovery,
HA, exclusions and independent local expiry. The resolver must establish
positive results for the current routes, ownership and target. Require
evidence of an armed local deadline that survives restart and loss of the
console. The fixed effect deadline runs from issuance. The plan must expire
by that deadline. A retry cannot extend it. Quarantine has no timed restore.

Preview and intent admission reject a digest reused across those five
checks. For quarantine, keep the baseline, modified content, metadata
and evidence digests distinct. The independent recovery copy must still
match the modified bytes. This check also applies to a new restore review.
If a proposal repeats a digest, collect the missing record and obtain
a fresh review. Keep earlier signed records unchanged for historical
comparison. [Admission tests](../../src/core/syswarden-core/response/transaction_linux_test.go)
exercise all three playbooks with matching signatures and approvals.
Distinct digests alone cannot establish that the checks succeeded.

For #231, supply two separate procedures for verification and rollback.
Neither procedure may reuse a digest from the access checks, artifact,
policy, catalog, incident, target, ownership, preconditions or expected
states. For example, the digest of a recovery copy cannot describe the
steps to restore it. Preserve the signed proposal for historical review
and request the missing procedures before a new approval.
`TestPlaybookAdmissionRequiresIndependentProcedures` exercises preview and
intent refusal on all three playbooks, including newly signed requests.

Require fresh MFA at approval and execution. A principal distinct from the
initiator and executor must approve the exact digest. The transaction must
start within five minutes of approval and before plan expiry. A playbook
signature alone grants no permission. Recheck the incident revision, target
and evidence under the operation lease immediately before any future change.
If the object was replaced, stop and retain the evidence for review.

For all three playbooks, keep the signed incident segment and checkpoint
under the same lease through both authority lookups in `BeginForIncident`.
The writer samples the journal directory and both names before the first
lookup and again after each lookup. Replacing either file with an identical
copy breaks that lease and prevents a pending intent. Preserve both copies,
reconcile the publication and obtain a fresh inspection before starting a
new review. The [intent tests](../../src/core/syswarden-core/response/linked_linux_amd64_test.go)
exercise both lookups without applying any host changes.

An acknowledged intent can become stale while it is pending. For the
[pending check](RESPONSE_INVESTIGATION.md#recheck-a-pending-incident),
resolve the complete plan again under the exclusive lease. Verify the
address and control owner for a block, all five access checks for both
network plans and the exact object, metadata, evidence and recovery copy
for quarantine. A replacement object can have the same content and a
valid target digest of its own. Its identity must still match the approved
plan. The [typed checks](../../src/core/syswarden-core/response/pending_linux_amd64_test.go)
use synthetic inputs. Installed identity checks at the point of effect
remain open.

If the writer loses an acknowledgement, keep the exact proposal and
both redacted capsules for [signed recovery review](RESPONSE_INCIDENT.md#check-the-signed-observation-after-an-interruption).
For [received files](RESPONSE_INCIDENT.md#review-two-received-capsule-files),
use the original signed playbook and independently pinned object identity.
An expired block still needs an independent cleanup check. An isolation
rollback intent leaves the outcome open. A verified quarantine gives no
permission to restore the artifact.

## Compare typed inspection records

For [outcome review](RESPONSE_INVESTIGATION.md#compare-verified-outcomes-after-restart),
obtain the original digest of unrelated policy independently before the
attempt. Have an authenticated verifier measure that policy again at
each step. Under the operation lease, supply the measurement and current
observations to [`Receipt.PrepareOutcome`](../../src/core/syswarden-core/response/outcome_linux_amd64.go).
Require the exact plan and previous head, node, epoch, control scope,
target, ownership, preserved access and unchanged unrelated policy.
Check every network safeguard again. For quarantine, resolve the exact
object, metadata, evidence and recovery copy again.

| Observation | Procedure and expected owned state |
| --- | --- |
| Applied, then independently verified | Approved verification procedure and proposed after state on both checks |
| Optional network expiry after verification | Local expiry check showing the owned effect still present at or after the deadline |
| Network rollback intent | Approved rollback procedure and the exact effect still present |
| Network rollback result | Same rollback procedure and a separate inspection matching the original before state |

Keep the returned private bytes unchanged and independently protect
their digest before passing the observation to `Record`. Preparation
alone writes nothing and cannot establish that a verifier observed the
host. Use `PrepareOutcome` for every step after intent in this profile.
A later typed rollback cannot supply an earlier missing verification.
Preserve failed, partial and unexpected observations through the
ordinary recording path. A quarantine still needs separate restore approval.
The [postcondition tests](../../src/core/syswarden-core/response/outcome_linux_amd64_test.go)
exercise substitutions without changing a host.

## Inspect an incomplete application

Before verification, use [`Receipt.PrepareApplicationFailure`](../../src/core/syswarden-core/response/unresolved_linux_amd64.go)
for a `Partial` or `Failed` inspection immediately after intent or
application. Use the approved verification procedure, confirmed ownership,
preserved access and unchanged unrelated policy. Record the original
owned state or the proposed effect only when independently measured.
Protect the returned bytes and digest before calling `Record`. Preserve
unexpected states or lost access through ordinary failure recording and
investigate separately. For application alone keep the original
`PrepareOutcome` inspection.

For the [restart comparison](RESPONSE_INVESTIGATION.md#review-an-application-interrupted-before-verification),
resolve a fresh `EffectInspection` at each lookup. Check the original
incident, owner, target, safeguards and unrelated policy under one lease.
For a block, verify the exact address. For isolation, verify the selected
scope. Check SSH, console recovery, HA, exclusions and local expiry on
both. For quarantine, resolve the exact object, metadata, evidence and
independent recovery copy. Stop on any change between measurements or
any observation outside its lookup second.

The [synthetic substitution tests](../../src/core/syswarden-core/response/application_linux_amd64_test.go)
include a replacement object with unchanged content and a recomputed
target digest. This inspection cannot reserve a target, authorize a
restore or verify native ownership at the point of effect.

## Measure an expired network effect

For a separate [expiry review](RESPONSE_INVESTIGATION.md#investigate-a-network-deadline-after-restart),
retain the original application and verification inspections. At or after
the signed effect deadline, measure the exact owned state using the
approved local expiry procedure. Call `Receipt.PrepareExpiry` with an
`Expired` inspection and the independent unrelated policy digest. Protect
the returned bytes and digest before recording the observation.

The same target, owner, SSH, console, HA, exclusion and policy checks
still apply. Only the original state or the approved effect can match.
Preserve any other measurement through the ordinary recording path and
reconcile it separately. The [inspection tests](../../src/core/syswarden-core/response/expiry_linux_amd64_test.go)
reject early observations, changed safeguards and quarantine. This check
neither arms a timer nor runs a compensation.

For #231, verify the preceding measurement even if the expiry check
finds the original state. A verified block or isolation requires a
verification of the owned effect with preserved access at the exact
recorded time. For a [disputed expiry](RESPONSE_INVESTIGATION.md#reconcile-a-lost-expiry-receipt-after-verification),
resolve the target, owner, timer, access safeguards and unrelated policy
again before and after replay. A replacement with a valid digest of its
own still stops review. The [synthetic checks](../../src/core/syswarden-core/response/disputed_expiry_linux_amd64_test.go)
also require both fresh measurements to agree. They provide no proof of
continuous access between observations.

If verification never occurred, use [`Receipt.PrepareUnverifiedExpiry`](../../src/core/syswarden-core/response/unresolved_linux_amd64.go)
only after intent or application. Retain the signed prefix and protect
the new inspection and its digest before calling `Record`. Use the same
local expiry procedure and signed deadline. For [restart review](RESPONSE_INVESTIGATION.md#review-expiry-before-verification),
resolve the exact address or isolation scope, owner, timer, access checks
and unrelated policy again at each lookup. Stop if the target changes
even when its new digest matches the replacement. Quarantine and verified
network effects remain outside this path.

## Measure an unverified effect before rollback

For a network block or outbound isolation, `Receipt.PrepareUnverifiedRollbackIntent`
requires an applied, partial or expired observation of the exact owned
effect with access preserved. Measure that effect again using the signed
rollback procedure. Check the target, owner, SSH access, console recovery, HA,
exclusions, local timer and unrelated policy. Preserve the private
inspection and protect its digest separately before recording the intent.
This procedure records evidence only. A failed application, a partial
observation of the original state or a quarantine requires separate review.

For #231, if expiry came directly after intent or application, verify the
[expiry inspection](#measure-an-expired-network-effect) before preparing
the rollback intent. It must show the owned effect using the local expiry
procedure. The rollback inspection must independently show the same effect
using the rollback procedure. Stop if the effect was absent at expiry,
ownership was uncertain or access changed. Preserve those observations
through ordinary recording. A verified application followed by expiry
still uses `PrepareOutcome` for the intent.

The [preservation checks](../../src/core/syswarden-core/response/expiry_rollback_linux_amd64_test.go)
exercise both network playbooks and reject changed safeguards at the final
lookup. Review any [disputed append](RESPONSE_INVESTIGATION.md#review-a-disputed-rollback-after-unverified-expiry)
with both signed records. This comparison cannot arm a timer or authorize
an effect.

At [restart](RESPONSE_INVESTIGATION.md#review-a-rollback-intent-before-verification),
resolve the complete plan and actual state twice. Both fresh measurements
must agree. A changed target, safeguard or ownership, stale measurement
or unexpected state stops the comparison. The original verification is
still missing. Native access preservation and actual rollback require
independent tests.

## Inspect a network rollback failure

For an acknowledged rollback intent, an independent verifier may report
a failed rollback while the original block or isolation remains in place.
Use [`Receipt.PrepareRollbackFailure`](../../src/core/syswarden-core/response/unresolved_linux_amd64.go)
only for that observation. Require the exact rollback procedure, owned
effect, unaffected policy and preserved access. Check the original plan,
owner, effect and access at each recorded point. The last application,
verification or expiry observation and the rollback intent must both
support the failure inspection. A later sighting of the owned effect
cannot establish who owned an earlier partial result. Protect the private
bytes and digest before calling `Record`. Preserve any other failure through
ordinary recording and investigate it separately.

For a [disputed failure before verification](RESPONSE_INVESTIGATION.md#reconcile-a-disputed-failure-after-an-unverified-rollback-intent),
retain the original applied or partial inspection and the acknowledged
rollback intent. The [ownership tests](../../src/core/syswarden-core/response/unverified_failure_linux_amd64_test.go)
also exercise ordinary failure recording when the earlier owner, access
or effect is uncertain. This review cannot confirm uninterrupted access
between measurements.

For a [fresh comparison](RESPONSE_INVESTIGATION.md#inspect-an-unresolved-network-rollback),
resolve the signed plan again at each lookup. Check the incident, epoch,
target, owner, SSH, console, HA, exclusions, timer and unrelated policy
against independently measured inputs. Supplying the expected plan alone
cannot establish any of these facts. A different target with a newly
computed digest still fails the [comparison](../../src/core/syswarden-core/response/unresolved_linux_amd64_test.go).
Quarantine requires its own separate restore process.

## Inspect a network rollback result

For #231, use `Receipt.PrepareOutcome` for the separate `RolledBack`
inspection only after checking the exact original owned state against
the approved rollback procedure. Both the preceding observation and the
rollback intent must show the owned effect and preserved access. A later
return to the original state cannot resolve missing ownership or access
at either earlier step. Preserve uncertain observations through ordinary
recording. Do not repair them by substituting the expected state.

For a [disputed result without application verification](RESPONSE_INVESTIGATION.md#reconcile-a-disputed-rollback-result-before-verification),
recheck the incident, owner, address or isolation scope, SSH, console,
HA, exclusions, timer and unrelated policy at both fresh inspections.
The [synthetic tests](../../src/core/syswarden-core/response/unverified_result_linux_amd64_test.go)
reject a replacement even with a recomputed target digest. Confirm
native ownership, uninterrupted access and actual recovery separately.

## Check a quarantine restore destination

Before a [separate restore review](RESPONSE_INVESTIGATION.md#review-a-separate-restore-approval),
identify the exact destination and its owner independently. Pin that
selection in `DestinationSHA256` and the approved recovery procedure in
`ProcedureSHA256`. Resolve the destination again under the operation lease.
Treat any occupancy, replacement, ownership ambiguity or lookup failure as
a reason to stop. A matching name alone cannot identify a destination.

Keep a separate record of the destination and its owner. The review
rejects a destination digest reused from the signed plan, approval,
capsule, transaction heads, private inspections or unrelated policy.
Even a newly signed decision and matching observations cannot turn
a quarantine record into a destination record. Preserve the originals
and obtain an independent destination assessment before another review.
The [destination tests](../../src/core/syswarden-core/response/restore_linux_amd64_test.go)
check these cases without changing the historical evidence.

Supply a fresh `RestoreInspection` before and after the signed history
check. Each inspection must match its own current Unix second. Both
lookups must agree on every other field. Reject clock rollback, stale
observations and approval expiry during review.

| Check | Required comparison |
| --- | --- |
| Current incident and scope | Resolve the complete plan again, including node epoch, target and control owner. |
| Quarantined object | Match the immutable identity, owner, modified bytes, original metadata, evidence and independent recovery copy. Equal content cannot identify a replacement. |
| Current protection | Confirm the quarantined state, preserved access and unchanged unrelated policy against the independently retained baseline. |
| Destination | Match the approved destination and owner digest and independently verify that the destination remains free. |

Neither network playbook can enter this review. The
[synthetic inspections](../../src/core/syswarden-core/response/restore_linux_amd64_test.go)
use supplied measurements. They cannot reserve a destination, verify
native ownership at the point of effect or restore any bytes. Preserve
the evidence and recovery copy through any separate recovery process.

## Review a pending playbook after restart

For a [lost pending receipt](RESPONSE_INVESTIGATION.md#review-after-losing-a-pending-receipt),
compare the independently resolved plan and inspection with the signed
original at both lookups. The result uses the same fixed change, access,
approval and rollback instructions as the original preview. It keeps
approval expiry separate from the effect deadline. A zero effect deadline
for quarantine grants no restore permission.

Keep the same [journal custody requirement](RESPONSE_INVESTIGATION.md#record-one-attempt)
for the pending check and the restart review. A competing custody lease
still held after the last inspection stops both paths for every playbook. The
[custody tests](../../src/core/syswarden-core/response/custody_linux_amd64_test.go)
recover the unchanged pending log after each refusal. A separate quarantine
restore review also rechecks its signature and approver key around the
custody lookups and immediately after replay.

The [typed restart tests](../../src/core/syswarden-core/response/pending_restart_linux_amd64_test.go)
change the owner, target, recovery safeguard or inspected state for each
kind. Recomputing a target digest for a replacement still invalidates
review. Preserve the signed plan privately for exact target comparison.
The reminder excludes target identifiers and cannot authorize execution.

For the read-only reminder, two fresh inspections can straddle a UTC
second boundary if less than one second elapses. Each observation must
match its own current second. All other fields, including the original
authority, owner, executor authentication, approval and head, must agree.
Check the original deadlines again at the end. Discard a slow or stale
review and start a fresh read. The separate pre-effect check continues
to require identical inspections.

For a [replayed Barracuda proposal](BARRACUDA_OBSERVATION.md#reopen-private-archives-and-recheck-a-proposed-block),
require a current independent client decision at both lookups. A receipt
from a later journal window cannot stand in for the original decision.

## Signed bytes and trust

The v1 definition uses compact JSON in `Plan` declaration order with the
schema `syswarden.response-playbook.v1`, bounded to 8192 bytes. All members
are present. Inapplicable strings are empty and the unused effect deadline
is zero. Integers are canonical base-ten strings. Time values are Unix
seconds. Pins are 64 lowercase hexadecimal SHA-256 digits with all-zero
placeholders refused. The target digest covers the ordered
`syswarden.response-target.v1` definition, including node identity, control,
reference, owner, kind, address and the complete artifact record.

Use only `EncodePlan` output for signing. `PlanSigningMessage` frames those
bytes with the ASCII prefix `syswarden/response-playbook/v1` followed by
one zero byte, the unsigned 64-bit big-endian document length, the exact
document and its raw 32-byte SHA-256 digest. The detached signature uses
a dedicated Ed25519 key. Keep it separate from the human approval key,
evidence keys and fleet credentials.

Provision `PlanTrust` independently. Supply the enabled, unrevoked signer
and public key, its validity interval and trust generation, the expected
plan resolved against current policy, catalog and registry records, and
the separately held approved definition digest. Never derive these inputs
from the received bytes. `VerifyPlan` requires the plan interval to fit
inside the key interval and the trusted assessment time to be at or after
issuance and strictly before expiry. It compares all submitted bytes to
the canonical expected plan. Duplicates, alternate encodings, unknown
members and trailing content fail even with a matching signature.
Callers must establish clock and trust freshness and serialize revocation
with admission.

## Verification still required

The [component tests](../../src/core/syswarden-core/response/playbook_test.go)
cover preview and signing vectors, malformed and substituted definitions,
key status, validity boundaries, access evidence and recovery constraints.
Native postconditions remain open. Before activation, verify protected key
provisioning and rotation, review independent implementation vectors, and
exercise actual access, expiry across restart, rollback, artifact replacement,
evidence retention and separately authorized recovery on applicable Linux
AMD64 profiles. Keep issue acceptance and release IVV pending those results.
