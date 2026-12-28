# Response evidence capsules and independent verification

Development contract for [WP10](https://github.com/duggytuxy/syswarden/issues/232).
The [component](../../src/core/syswarden-core/capsule) covers one historical
response attempt. No production trust provisioning, export service, CLI or
accepted release depends on it.

The [file integrity proof](INTEGRITY_PROOF.md) is a separate profile with
its own trust and signature domains. The response format below is unchanged.

## Dedicated evidence hierarchy

The evidence custodian owns an offline Ed25519 trust root. The response
evidence service owns a separate Ed25519 signing key for one node epoch and
exact control scope. Both keys must be generated independently inside their
respective protected stores with a cryptographic random source. Apply dual
control to root use, restrict leaf signing to authorized evidence projections
and keep private material out of exports, logs and verifier inputs. Never
import release, updater, package, playbook, approval, transport, journal or
custody keys into either role. Independent enrollment must establish key
provenance and purpose. A key fingerprint alone cannot establish either.

1. Authenticate the scope and the signer's public key out of band. The offline
   custodian signs a snapshot binding that key, its scope, generation, validity
   interval, status, assessment date and freshness deadline. Only an explicitly
   active key can sign or verify. A revoked key loses trust even for earlier
   statements. Use a new generation and fresh key for rotation. This profile
   has one active key per scope and no overlap.
2. Provision the root public key and exact current snapshot digest through a
   protected channel independent of the capsule and snapshot delivery. Record
   the latest generation and assessment date outside rollback-prone local
   storage. Serialize snapshot replacement with signing and assessment.
   Replace the pin on every status refresh, revocation or rotation. Reject
   rollback and retain previous snapshots privately for investigation.
3. Check trusted Unix time at signing and verification. Reject missing,
   expired or future trust, unknown status, wrong scope and absent pins.
   The signed freshness deadline bounds offline use. A disconnected reader
   cannot discover a more recent revocation. Suspend assessment if the
   current pin, trusted time or custody history is uncertain.
4. On compromise stop signing, revoke affected grants, quarantine outputs
   for the affected interval and distribute updated pins independently.
   On root compromise replace the root through a separately authenticated
   ceremony and re-enroll leaf keys. Preserve exact original bytes, compare
   against independent records and document unresolved gaps. Do not silently
   re-sign or rewrite history.

## Prepare and assess an attempt

1. Recover the exact authorized attempt against an independent journal head.
   Verify the input history, incident timeline, policy, signature catalog,
   signed plan, approval, effect deadline and compensation procedure before
   projecting their digests. Check permitted objects and transformation edges
   using the [descriptor rules](EVIDENCE_DESCRIPTOR.md). Preserve missing
   ancestors and withheld records. A digest match cannot resolve them.
2. Use [Receipt.Evidence](../../src/core/syswarden-core/response/evidence.go)
   with the authorized disclosure choice. Recheck recipient and scope before
   any transfer. The local input contains private identifiers and must stay
   private. Deterministic commitments allow correlation and guesses about
   low-entropy inputs. They provide no confidentiality guarantee.
3. The root signs `SnapshotSigningMessage(snapshot)` with Ed25519. The
   independently provisioned `Trust.SnapshotSHA256` is the lowercase SHA-256
   of this message, excluding its detached signature. Supply that pin, the
   root public key, the snapshot and its signature to both parties.
   `Sign(evidence, trust, signedAt, signer)` accepts a dedicated in-memory
   test key. Transfer only the signed capsule bytes through an independently
   protected channel. Production integration with protected key storage
   remains open.
4. On an offline machine, reconstruct `expected` from separately trusted
   local records and the exact permitted disclosure. Do not copy expected
   fields, pins or assessment time from the sender. Enforce the 1 KiB limit
   before reading the capsule. Call `Verify(data, expected, trust, now)`.
   Any error returns a zero report. Treat missing independent evidence or
   trust as inconclusive. The verifier performs no lookup, download or I/O.

Read `Authentic`, `Complete`, both observation statuses, `SignedAt` and
`SnapshotAsOf` separately. Authentication binds the signer's statement to
the expected projection. Completeness covers only the declared observation
pairs. It establishes neither full capture nor successful enforcement.
A historical record can verify after approval or effect expiry. Inspect
`ApprovalExpired` and `EffectExpired` separately. Never authorize execution,
a retry or rollback from this result.

| Marker | Meaning | Pair included |
| --- | --- | --- |
| 1, present | A state and evidence digest were recorded and selected for disclosure | Yes |
| 2, missing | The observation or confirmed rollback result is absent | No |
| 3, redacted | A recorded observation was deliberately withheld | No |
| 4, not applicable | Rollback was never attempted | No |

A present pair binds both digests. All other markers require both fields
empty. Missing or redacted observations make the report incomplete.
Only the rollback result allows marker 4. The journal commitment covers
the attempt history, including failures.

Obtain each disclosed verifier record independently. Reusing the digest
of a measured state, target, plan or other attempt commitment cannot
establish that a verifier ran. A rollback result also needs a different
record from the primary observation. The [projection checks](../../src/core/syswarden-core/capsule/capsule_test.go)
apply at signing and verification. Distinct digests alone cannot establish
authenticity. Keep local `Evidence` and `Observation` values private even
when selecting redaction. JSON encoding of either value fails. Only the
authorized signed bytes are eligible for transfer.

For a redacted response, start with the original private observation
pairs. `Receipt.Evidence(true)` uses `Evidence.Redact` to validate the
projection before removing either pair. It preserves missing and
inapplicable observations. An invalid pair, a reused verifier record or
an already masked input cannot supply a new redaction. Resolve missing
private originals under custody before trying again. The
[projection tests](../../src/core/syswarden-core/capsule/redaction_linux_amd64_test.go)
check the original and redacted records independently. Keep the original
bytes private and unchanged.

- `pending` requires a missing primary observation.
- `applied` and `verified` require a redacted observation or a present pair
  matching the planned postcondition.
- `expired` requires a nonzero effect deadline reached by signing time.
  Expiry alone supplies no observation.
- `partial` and `failed` preserve uncertain effects. An attempted rollback
  without a confirmed result requires the missing marker. The
  [signer and verifier](../../src/core/syswarden-core/capsule/capsule_test.go)
  reject a redaction marker that would imply a recorded confirmation.
- `rolled_back` requires a redacted result or a present pair matching
  the original precondition. Only plans with a separate effect deadline
  support rollback in this profile.

## Canonical v1 bytes

Use unsigned 64-bit big-endian integers for lengths, generations and Unix
seconds. Timestamps range from 1 to 253402300799. A zero effect deadline
means the plan has no separate expiry for its effect. Use exact ASCII IDs
under the v5 identifier rules and 64 lowercase hexadecimal characters for
each nonzero digest input. A tuple commitment is SHA-256 of its fields in
order, each prefixed by its byte length. Each output digest is 32 raw bytes.

Each signed message contains its ASCII domain followed by one NUL byte,
the payload byte length, the exact payload and SHA-256 of the payload.
Ed25519 signs the entire message. The capsule appends the 64-byte signature
directly. The snapshot uses a detached root signature. No trailing bytes,
extra fields, alternate ordering or unsigned extensions are allowed.

Both payloads use the same grant in this order.

1. SHA-256 of the raw Ed25519 signer public key.
2. Positive generation, `NotBefore` and `NotAfter`.
3. One tuple commitment covering cluster ID, node ID, epoch, control ID,
   target reference, target SHA-256 and owner ID.

The `syswarden/evidence-key/v1` payload contains the grant, `AsOf`,
`FreshUntil` and one status byte, 1 for active or 2 for revoked. Validity
and freshness include the start and exclude the end. A refreshed snapshot
can assess earlier signatures under the same unchanged grant. A change to
the key, generation, scope or validity invalidates that binding.

The `syswarden/response-evidence/v1` payload has this exact order.

1. Signing time and grant.
2. One tuple commitment covering incident ID, action ID, attempt ID and
   action state.
3. Approval deadline and effect deadline.
4. Nine separate single-field commitments covering the incident timeline,
   response journal head, policy, signature catalog, plan, approval,
   planned before state, planned after state and rollback procedure digests.
5. Primary observation followed by rollback result. Each begins with its
   one-byte marker. Only a present marker adds a tuple commitment covering
   the actual state digest and associated evidence digest.

The verifier uses the fixed signing-time offset and reconstructs every
other byte from the independent inputs. The
[component tests](../../src/core/syswarden-core/capsule/capsule_test.go)
include a deterministic vector, alternate construction of both frames,
tampering, truncation, cross-context checks, status refresh, rotation,
revocation and incomplete disclosure. Independent implementation review,
real custody and provisioning, end-to-end lineage checks, export
authorization and protected IVV remain outstanding.

## Verify a received file against local history

Use [OfflineReview.VerifyReceived](../../src/core/syswarden-core/response/received_linux.go)
on Linux AMD64 when the verifier already holds the original protected
journal. Keep that journal separate from the incoming transfer.

1. Authenticate the recipient and obtain permission to read both records.
   Supply the original signed request, inspection, current trust and the
   approval, journal head and capsule pins independently of the sender.
2. Open the protected journal directory and a private copy of the received
   capsule. Pass the capsule as a read-only regular file with one link,
   mode 0600 and the verifier's effective owner and group. Supply the
   assessment time independently. Keep both handles and inputs under
   exclusive custody until the call returns.
3. The reader checks the 1 KiB bound, reads from offset zero, checks the
   digest, recovers the local attempt under its existing lock and verifies
   the redacted projection. It checks the incoming bytes and metadata
   again. It also compares the private transaction directory and selected
   log metadata from before replay to the final read. A change to either
   can invalidate verification even when the capsule bytes still match.
   For the incoming transfer the open file is the object being assessed.
   The reader does not attest its pathname or change its cursor.
4. Interpret the two observation markers independently. The report remains
   incomplete even when the signature verifies. A missing journal, expired
   trust, wrong pin or capsule containing observation commitments yields
   a zero report and the same refusal. Preserve the evidence privately and
   reconcile the discrepancy before making any claim.

This check never sends the file or publishes the journal. Keep operational
custody, disclosure approval and recipient authentication in the protected
process. A historical assessment grants no action or rollback authority.

To verify the selected decision as well, use the
[offline incident comparison](RESPONSE_INCIDENT.md#compare-a-known-incident-offline).
The recipient must hold an independently authorized signed journal and
the original replay plan. A changed transfer, stale grant or expired
evidence trust during replay leaves no assessment or explanation. If an
approval expires during the comparison, the historical report reflects
that expiry at the final assessment. The
[recipient tests](../../src/core/syswarden-core/response/offline_incident_linux_amd64_test.go)
also check that a pending attempt still reports a missing observation.
Only the authorized capsule may cross the transfer boundary.

For an incident-linked attempt with a disputed append, follow the
[two-file recovery procedure](RESPONSE_INCIDENT.md#review-two-received-capsule-files).
It requires independent pins for both capsules and both transaction heads,
the exact proposed observation, local incident replay and current display
authority. Verifying two files separately cannot establish that the local
log contains exactly one additional observation.

## Compare a complete inspection history

[`OfflineReview.VerifyReceivedOutcome`](../../src/core/syswarden-core/response/outcome_linux_amd64.go)
adds a private comparison to the received redacted capsule check.
Only the authorized capsule may cross the transfer boundary. Its 1 KiB
limit and incomplete disclosure status remain unchanged.

1. Authorize all local reads before entry. Keep the signed incident
   journal, replay inputs, transaction, request, trust and inspection
   records under one immutable lease. Resolve the current grant,
   revocation and trusted time at both lookups.
2. Resolve `OutcomePins` independently at each lookup. Confirm the plan,
   incident, approval, final head and capsule digests. Supply the original
   unrelated policy digest and each [inspection digest](RESPONSE_PLAYBOOKS.md#compare-typed-inspection-records)
   in transaction order. Leave unused slots empty.
3. Pass distinct open inspection files in that order. Each must be
   read-only, regular, singly linked, mode 0600, owned by the verifier's
   effective user and group, and at most 4096 bytes. Verification needs
   two files. Confirmed network rollback needs four, or five when an
   expiry observation precedes rollback. The reader checks the exact
   canonical bytes and file metadata again around replay.
4. Compare the [historical timeline](RESPONSE_INVESTIGATION.md#compare-verified-outcomes-after-restart)
   and [incident explanation](RESPONSE_INCIDENT.md#compare-the-decision-with-a-verified-outcome)
   privately. A missing step, changed pin or stale authority withholds
   the entire result. No writer receipt or new protected head is issued.

The [local process tests](../../src/core/syswarden-core/response/outcome_process_linux_amd64_test.go)
use synthetic records, public verification keys and inherited descriptors.
Both processes run under the same user. Installed privilege separation,
signing custody and independent live measurements remain unverified.

### Display a reconstructed outcome

For a selected peer, use
[`IncidentReview.ReadOutcome`](../../src/core/syswarden-core/response/status_linux_amd64.go)
under the [incident display requirements](RESPONSE_INCIDENT.md#choose-the-evidence-required-for-display).
Use the same ordered private inspection files and independent `OutcomePins`
as above. Resolve them alongside `IncidentAccess` at both grant lookups.
The reader checks the files again after each grant and peer lookup and
requires the reconstructed head to match the signed history.

The [display tests](../../src/core/syswarden-core/response/status_linux_amd64_test.go)
withdraw an inspection at each lookup and change individual pins. No
partial frame leaves the reader. A successful frame still withholds the
observations and cannot authorize export or establish present protection.

## Compare a network expiry

Use [`OfflineReview.VerifyReceivedExpiry`](../../src/core/syswarden-core/response/outcome_linux_amd64.go)
under the same private file, pin and authorization rules as the
[inspection comparison](#compare-a-complete-inspection-history). Require
the current custodied journal, a signed redacted `expired` capsule and
exactly three files in order. Supply application, verification and
[local expiry](RESPONSE_PLAYBOOKS.md#measure-an-expired-network-effect)
inspections with their independent digests. Leave both remaining slots empty.

Keep the measured state and timeline private. The capsule remains
incomplete and reports no rollback attempt. The [incident display](RESPONSE_INCIDENT.md#compare-the-incident-after-expiry)
withholds that measurement. The [verification tests](../../src/core/syswarden-core/response/expiry_linux_amd64_test.go)
reject a substituted measurement even with its revised file digest.
Neither `VerifyReceivedOutcome` nor `ExportOutcome` accepts this expiry
history as a confirmed outcome.

## Compare a signed expiry after an interruption

For [expiry before verification](RESPONSE_INVESTIGATION.md#review-expiry-before-verification),
authorize all private reads and retain exclusive custody throughout
[`OfflineReview.ReviewUnverifiedExpiry`](../../src/core/syswarden-core/response/unresolved_linux_amd64.go).
Pin the original approval, prefix head and prefix capsule in `OfflineReview`.
At both lookups supply the same approval, successor head, successor capsule
and private inspection digests in `EffectInspection.OutcomePins`.

The pending prefix keeps its missing observation. An applied prefix
requires the original application inspection first. End with the expiry
inspection and leave unused slots empty. Both capsules must use the
redacted disclosure under one current trust snapshot. The inspection
time must fall between the two signatures, inclusive. The [offline tests](../../src/core/syswarden-core/response/unverified_expiry_linux_amd64_test.go)
reject a torn append, changed pins and disclosed commitments. Keep both
states and the timeline private. The capsule remains incomplete.

If the expiry is acknowledged and the owned effect remained, follow the
[rollback comparison after expiry](RESPONSE_INVESTIGATION.md#review-a-disputed-rollback-after-unverified-expiry).
For a disputed intent, pin the expiry capsule as the prefix. For a disputed
failure or result, pin the acknowledged intent capsule instead. Keep the
expiry inspection after any application inspection and before rollback
intent. Each comparison requires its own redacted successor and current
pins. Neither capsule supplies the missing application verification.

## Compare a rollback intent without verification

For [restart review](RESPONSE_INVESTIGATION.md#review-a-rollback-intent-before-verification),
pin the redacted application capsule and its head independently. For the
successor, supply a separate redacted capsule for exactly one rollback
intent. Resolve its digest and head at both local measurements. The
intent time must fall between the two signatures, inclusive.

Retain the application inspection, the partial inspection or both in
order, followed by the private rollback intent inspection. The
[offline comparison](../../src/core/syswarden-core/response/unverified_rollback_linux_amd64_test.go)
reconstructs that exact append and checks the current custodied journal.
A reordered history, additional result or changed inspection invalidates
the comparison. Keep the missing rollback result and all measurements
private. No export or confirmed outcome is available through this path.

## Compare a failure after rollback intent

For [failure review without an earlier verification](RESPONSE_INVESTIGATION.md#reconcile-a-disputed-failure-after-an-unverified-rollback-intent),
pin the redacted rollback intent capsule and its head independently.
Require a distinct redacted successor for exactly one failure. Its
observation time must fall between the two signatures, inclusive.
Reconfirm the successor pins and current trust throughout the comparison.

Supply three or four separately pinned private files in order. Start
with the application inspection, the partial inspection or both. For
expiry before verification, start with the expiry inspection preceded by
any application inspection. Follow with the rollback intent and failure
inspections. The primary observation is redacted and the rollback result
stays missing in both capsules.
The [comparison tests](../../src/core/syswarden-core/response/unverified_failure_linux_amd64_test.go)
reject mismatched histories, disclosed commitments, substituted inspections
and interrupted custody. This comparison authorizes no disclosure.

## Verify an unresolved rollback

For the [local restart comparison](RESPONSE_INVESTIGATION.md#inspect-an-unresolved-network-rollback),
use the same [private file and pin requirements](#compare-a-complete-inspection-history).
Supply the original application, verification and rollback intent
inspections in order. Include a recorded expiry before rollback intent
and a recorded failure after it. This requires three to five files.
The redacted capsule must match the protected head, the redacted primary
observation and the **missing** rollback result.

The [comparison](../../src/core/syswarden-core/response/unresolved_linux_amd64_test.go)
checks each private file against the history. It refuses a substituted
failure inspection even with a revised file digest. A fresh measurement
remains separate from the signed history. Preserve it privately and
leave export withheld. Installed disclosure testing and operational key
custody remain open.

## Authorize a redacted outcome export

[`OfflineReview.ExportOutcome`](../../src/core/syswarden-core/response/outcome_export_linux_amd64.go)
returns the exact bytes of one previously signed redacted capsule for a
verified application or confirmed rollback. It signs nothing and provides
no transport. The disclosure decision is separate from permission to read
private evidence, perform the original action or display its history.

1. Authenticate the intended recipient independently. Obtain permission
   for all private reads and retain exclusive custody through delivery.
   Supply the protected recipient digest separately from the grant.
2. Resolve a current `OutcomeExportGrant` before and after replay. Require
   the same enabled, unrevoked revision, recipient, redacted disclosure,
   interval, evidence trust snapshot, incident checkpoint and all
   [inspection pins](#compare-a-complete-inspection-history). The upper
   time limit is exclusive. Reject a clock reversal or unavailable authority.
3. Use the [current journal replay](RESPONSE_INCIDENT.md#require-current-custody-for-disclosure)
   and complete private inspection history. The sender checks custody
   before the first grant and after each grant. It checks the capsule
   and private inspections around each custody lookup and immediately
   after replay. A competing lease still held at a check, pending recovery,
   [unresolved rollback](RESPONSE_INVESTIGATION.md#withhold-an-unresolved-outcome)
   or a capsule containing observation commitments yields no bytes.
4. Deliver only the returned capsule under the approved recipient binding.
   Keep the grant, journal, inspections, explanation and audit private.
   Discard the result if custody or authority changes before delivery.
   The unchanged capsule format does not bind or authenticate a recipient.

Keep the [continuity ledger](JOURNAL_CUSTODY.md#read-the-latest-committed-publication)
and its directory stable across both grant lookups. Even a byte-identical
replacement with the same committed head stops the export. Preserve the
originals, investigate the change under private custody and obtain fresh
authorization. A separately verified capsule remains historical evidence.
Its signature alone cannot authorize transfer after a refusal.

An offline recipient requiring the latest publication must use its own
`ResponseBasis.WithCustody` for `VerifyReceivedOutcome`. Loss of custody
after replay withholds the whole report. The
[interruption tests](../../src/core/syswarden-core/response/custody_linux_amd64_test.go)
also check that a changed inspection during the last custody lookup
prevents release of the signed capsule.

The [export tests](../../src/core/syswarden-core/response/outcome_export_linux_amd64_test.go)
check exact byte equality, incomplete disclosure, recipient changes and
independent verification. Installed recipient authentication, signing
key custody, delivery controls and durable disclosure auditing remain open.

## Diagnose a disputed write with one capsule

When only the acknowledged prefix is signed, use
[`OfflineReview.InspectReceivedAcknowledgement`](../../src/core/syswarden-core/response/offline_incident_linux_amd64.go)
under the same private read permissions and file requirements. Supply the
independently retained proposal and incident pins in `OfflineProposal`
before and after replay. The proposal must be no earlier than the prefix
signature and no later than the initial assessment, including when the
proposal is absent from the log.

- `previous_only` means the file ended at the acknowledged prefix.
- `proposed_present` means exactly one matching observation followed it.

Neither result authenticates a successor capsule or proves an effect.
The [diagnostic tests](../../src/core/syswarden-core/response/offline_diagnosis_linux_amd64_test.go)
compare both results with private review. Torn or extra records, expired
trust or changed evidence yield no state. Preserve the evidence and seek
independent reconciliation. Never retry a disputed action from this result.

## Compare one disputed append offline

An authorized recipient who lost an append receipt can use
[`OfflineReview.VerifyReceivedAppend`](../../src/core/syswarden-core/response/offline_incident_linux_amd64.go)
without opening a display session. Keep the signed journal, replay plan,
transaction log and both private, read-only capsule files under exclusive
custody. The files must be distinct and each must satisfy the 1 KiB bound
and access requirements above.

1. Supply the acknowledged prefix head, approval and capsule digests in
   `OfflineReview`. Obtain the exact proposed observation, successor head
   and successor capsule digests independently of the disputed log and
   transfers. Return them with the incident pins in `OfflineAppendPins`.
   The authorization provider checks access to both records and supplies
   current pins and time before and after replay.
2. The verifier compares the acknowledged prefix with the local log under
   one lock. It requires exactly one additional observation matching the
   proposal. The proposal must fall between the two capsule signing times,
   including either endpoint. Both redacted signatures must verify under
   the same current trust. The verifier replays the selected incident and
   checks both open files again before releasing a result.
3. Keep the successor's historical status, evidence report and explanation
   private. They issue no receipt or authority to act. A missing pin,
   changed transfer, torn suffix or other mismatch withholds all three.
   Preserve the records and investigate independently. Never retry a
   disputed append on the strength of this comparison.

The [offline append tests](../../src/core/syswarden-core/response/offline_append_linux_amd64_test.go)
discard the in-memory receipt and compare five synthetic histories against
independent successor reviews. Installed recipient access and protected key
custody still require separate validation.
