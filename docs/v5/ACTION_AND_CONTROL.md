# v5 action history and scoped control reports

Status: executable WP02 development contracts for review. Refs #224 and #230.
These records have no production consumers and do not implement a response
engine or kernel verifier. The published stable version remains v4.10.4.

## Separate questions, separate records

An observation, policy decision, historical action and current control answer
different questions. The [policy decision](POLICY_DECISION.md) records what
the evaluator decided. `syswarden.action-outcome.v1` records one reported
outcome of one identified attempt. `syswarden.control-snapshot.v1` records
what a separate verifier reported about one owner's exact control.

```mermaid
flowchart LR
    D[Policy decision] -. Separate future authorization .-> A[Action attempt]
    A --> H[Historical outcome record]
    K[Runtime inspection of exact control] --> V[Verifier report]
    V --> C[Scope and freshness metadata checks]
    H --> R[Read projection]
    C --> R
```

There is deliberately no arrow that turns action history into current
protection. A verified action may later expire, be rolled back, be replaced
by an administrator or become unobservable. An unreachable node does not
prove its control absent. A reachable node does not prove it effective.

The [evidence descriptor](EVIDENCE_DESCRIPTOR.md) separately pins stored object
bytes and transformation lineage. A descriptor or hash match alone does not
prove that an action succeeded or that a control is effective.

These are declared statements. A forged well-formed statement can pass the
codec. Authenticated producers, authorized scope, immutable journal context,
resolved target/plan definitions and validated evidence are mandatory before
trusted display. The metadata helpers below do not provide those guarantees.

## Exact scope and ownership

Both records carry a complete `NodeIdentity` plus a `ControlScope`:

| Scope member | Meaning |
| --- | --- |
| `control_id` | Opaque identifier for one defined control. It is not a global protection flag. |
| `target_ref` | Reference to an immutable exact target definition. A mutable fleet group, display name or IP alone cannot substitute for it. |
| `target_sha256` | SHA-256 of the exact resolved target-definition bytes. Changing bytes under the same reference breaks binding. |
| `owner_id` | Explicit owner of this control/claim. It is not authority to mutate another source or a shared resource. |

Comparison requires exact equality of all scope members and the cluster,
node and opaque epoch. The caller resolves expected scope from independently
authenticated, authorized records. Copying the incoming record's scope into
the expected context would defeat this boundary.

Target bytes are not a newly defined executable language. This slice neither
resolves them nor defines a target catalog or signed plan format. The inert
synthetic target/plan fixtures only exercise byte binding. Later resolvers
must verify that their immutable definitions agree with the declared owner,
control, identity and plan. An opaque identifier does not establish ownership.

## Historical action outcome

The [action contract](../../src/core/syswarden-core/contracts/v5/action.go)
requires an outcome ID, action ID, attempt ID, identity, scope, reporter,
recording time, clock quality, exact plan reference and plan byte digest.
It includes separate authority, reason, evidence and verification references
with explicit field availability.

| `state` | Declared historical meaning, once its evidence is validated |
| --- | --- |
| `pending` | The identified attempt has not reported an applied effect. No execution or approval is implied. |
| `applied` | The executor reported an effect, without a verified outcome claim. |
| `verified` | The reporter claims the planned outcome was verified at that point, with an explicit verification record. |
| `expired` | The attempt's authority/plan lifetime was reported expired. This does not establish cleanup or the absence of a runtime effect. |
| `rolled_back` | The reporter claims rollback was verified, with an explicit verification record. A rollback attempt alone cannot use this state. |
| `failed` | The attempt failed, including rejected preconditions or failed rollback. The exact reason/evidence must describe it; no absence of partial effects is inferred. |
| `partial` | Effects are incomplete or only partly established. This must not render as success. |
| `unknown` | The outcome cannot be established. Do not silently map it to pending, failed, applied or safe. |

Every non-unknown outcome requires a present reason and evidence reference.
Reported effects (`applied`, `verified`, `rolled_back`, `partial`) also require
an identified authority reference. Verified/rolled-back reports require a
present verification reference. A present reference does not prove success:
other states may reference negative verification findings. Readers must not
recompute the outcome by testing only whether that reference exists.

`CheckActionOutcomeBinding` compares the exact identity, scope, action,
attempt and plan reference/digest with independently resolved context.
Success may describe failure or uncertainty. The helper does not verify the
reporter, authority or evidence, approve a retry, establish idempotence or
authorize rollback. Different attempts cannot borrow one another's outcome.

Records are immutable historical statements. Decode/re-encode does not select
the latest attempt, enforce legal state transitions, create a durable commit
or suppress replay. Clock-skewed timestamps remain representable and do not
invent a total order. These execution/journal obligations remain WP03/WP08.

## Independent control snapshot

The [control contract](../../src/core/syswarden-core/contracts/v5/control.go)
requires a snapshot ID, identity, exact scope, observer, collection time,
report expiry, observation time, clock quality and basis. It contains explicit
state, effect expiry, evidence and optional historical action references.

`state.value` is either `effective` or `absent`, only when a value is known.
These values refer to the exact resolved control definition and this owner.
They never mean that the entire host is protected, an address is trusted or
all traffic is allowed. Proving one owner's claim absent says nothing about
another owner's independently effective claim on the same resource.

The basis is `live_verification`, `cached` or `unavailable`:

- A valued state needs an observation timestamp and evidence reference.
- A present state needs live verification with present observation/evidence.
- Cached state, observation time, effect expiry and evidence values must stay
  stale. Collecting an outage report cannot refresh an old measurement.
- Unavailable verification cannot carry valued state/measurement/expiry/evidence.
  A separately identified historical action link may remain visible.
- Missing, unavailable, stale, partial, rejected and not-applicable states
  remain explicit. The decoder never upgrades them to a current result.

`effect_expires_at` is independent of the report's `valid_until`. A temporary
effective control has its own observed expiry, even when the read report is
still fresh. `not_applicable` means the verifier positively established that
this control has no expiry; it is not a default for missing TTL information.
An absent control has no active effect expiry and uses `not_applicable`.

`action_ref`, when known, identifies an immutable `ActionOutcome.outcome_id`.
It is an explanatory link, not evidence of current protection. A control may
be observed without any known prior action. Scope-authorized reference
resolution still needs to validate any claimed relationship before display.

## Contextual currency and expiry

`CheckCurrentControlSnapshot` requires expected current identity/scope,
caller time and an explicit positive maximum age. It accepts only complete,
present live-verification metadata with a declared synchronized clock. A
caller must authenticate and validate the actual evidence separately. The
function is not a cryptographic or kernel verifier.

Let `O` be observation time, `C` collection time, `U` report expiry and `A`
the caller's maximum age. The metadata check requires:

```text
O <= C <= now
now < U
now < O + A
```

For an effective temporary control, it additionally requires:

```text
O < effect_expires_at
now < effect_expires_at
```

Exact expiry is rejected. The effective deadline is the earliest of these
limits; a later collection, report lifetime or historical action never extends
the measurement's age or the control's TTL. An unknown, partial or stale TTL
cannot become an indefinite effective control. A clock-skewed, incomplete or
expired record can still be decoded for a visibly historical/degraded view.

The shared 24-hour `MaxSnapshotLifetime` is a wire ceiling for report lifetime
and caller maximum age, not an operational default. WP01 must define shorter
freshness policies appropriate to each actual verifier/control. Verification
time and collection time must use the comparable trusted clock domain required
by that policy; declaring `synchronized` is not evidence of synchronization.

A successful check may describe **absence**. Consumers must read the explicit
state and cannot use the helper's nil error as a generic protected indicator.
No boolean enforcement inference or mutation is performed by these APIs.

## Encoding, migration and BunkerWeb compatibility

Both codecs reuse the existing strict bounded parser: 16 KiB documents,
128-byte ASCII identifiers, exact required members, canonical UTC timestamps,
bounded nesting/collections and no unknown fields. Invalid Unicode, duplicate
decoded keys, aliases, nulls, wrong types, trailing documents and unsupported
schemas fail without returning a partially usable record or echoing input.
Output is compact struct-order JSON without a final newline, not JCS or an
approved signing/execution format.

Frozen v4 events and their conservative projections cannot attest these
records. Nor can a policy decision or node reachability snapshot. All are
rejected by these codecs instead of manufacturing plan, ownership or runtime
verification. Action and control schemas are rejected by each other's codec.

The [BunkerWeb wire/runtime contract](BUNKERWEB_COMPATIBILITY.md) is unchanged.
No existing integration request gains these new mandatory fields or requires
a human approval, dashboard or browser. An eventual integration adapter must
use actual retained source/TTL/HA authority and evidence, not guess it from an
IP or action label. `authority_ref` does not prescribe interactive approval:
existing explicitly enabled automatic integration authority remains separate
from future human-initiated fleet transactions.

## Validation and remaining work

Synthetic golden vectors cover verified/failed/unknown action outcomes and
effective/absent/cached/unavailable control reports. Tests cover every outcome
and availability state, exact retry/plan/target/owner binding, clock skew,
measurement age, report expiry, independent control TTL, hostile JSON,
unknown versions, cross-schema and frozen v4 rejection. Two bounded fuzz
targets cover round trips, zero output on failure and cross-owner rejection.

This is targeted development validation. It does not demonstrate an actual
firewall effect, durable response engine, reference resolver, partner IVV,
cross-consumer agreement or full v5 Upgrade acceptance. No runtime or server
is changed. WP02 remains open for incident schemas, the shared rate catalog,
remaining evidence relationships and consumer adoption. WP08 remains open for
response execution and all its acceptance criteria.

## Current state in block reviews

`ReviewBlock` keeps the recorded outcome separate from the control for the
[approved connection](EVENT_ENVELOPE.md). The decision and attempt need
synchronized clocks and must follow receipt in order. A measurement before
the recorded attempt leaves enforcement unverified. For an eligible live
measurement, use the earliest of its maximum age, exclusive validity limit,
observed effect expiry and any upcoming attempt deadline. Stop the current
claim at that boundary. Only a fresh absence measurement supports an absent
state for the selected owner.

The trusted resolver supplies `BlockSelection.AttemptUntil` in whole UTC
seconds from the approved attempt. Zero supplies no deadline. A paired
terminal read takes the deadline from the authenticated investigation
and refuses conflicting values before lookup. For an `expired` outcome,
the deadline is required and must precede or equal the recorded time.
Once the deadline passes, a new observation can show either presence or
absence without changing history. Never infer the attempt deadline from
the reported control expiry.

For a verified presence or absence, the private review retains the
verifier's collection time separately from the observation time. The
collection must fall between observation and review, including both
endpoints. A verification gap withholds both timestamps. The collection
time stays out of the terminal attachment and public JSON.

The reader does not contact the firewall. The caller must authenticate
the evidence, resolve the exact target and plan, and supply trusted time
again before disclosure. No state in this projection authorizes a write.

Before looking up any private record, validate the [block selection](../../src/core/syswarden-core/contracts/v5/block_review.go).
It requires nonzero SHA-256 digests for the policy, approved plan and
control target as well as the four record digests. An all-zero reference
cannot identify a resolved object even when the historical records agree.
Obtain the missing binding from the trusted resolver. Preserve the original
history and never fill the gap with a digest supplied by the viewer.

## Authorize a private terminal detail

Use [ProjectBlockDetail](../../src/core/syswarden-core/contracts/v5/block_detail.go)
only after independently resolving the viewer, investigation digest, scope,
revision and exact attempt. Authorize the address, reason and control fields
separately. A valid investigation alone cannot disclose a source address.
Never use a digest supplied by the recipient as the source of authority.

The `syswarden.block-detail.v1` attachment binds the exact investigation
bytes without a trailing newline. Its separate authenticated digest covers
the complete attachment. It carries a native detection layer, the policy
reason, one historical outcome and one fresh owner-specific measurement.
Missing or stale evidence withholds the attachment. Round the earlier of
the grant and measurement deadlines down to whole seconds and discard any
partial final second. The [terminal](TERMINAL_ENFORCEMENT.md) further
limits display by the node report and investigation lifetime. This read
does not authorize an action or make the whole node healthy.

### Compare the reported expiry with the attempt deadline

The [review](../../src/core/syswarden-core/contracts/v5/block_review.go)
compares the two UTC instants before rounding the display lifetime. An
expiry one nanosecond before or after the attempt deadline differs from
an exact match. This comparison never changes the historical outcome or
extends the observation. A verification gap withholds the comparison.

For an authorized review, `BlockReview.CheckExpiry` checks the reported
direction against both deadlines and verifies which deadlines limit the
evidence. Discard the result on a conflict. Show a difference only when
both the attempt deadline and the reported expiry are present. An exact
match then gives zero. Missing endpoints cannot establish a match.
Keep the full UTC times for long intervals. The comparison uses the
existing fields and leaves the versioned documents unchanged.

For a compatible terminal, opt in with `BlockDisclosure.CompareExpiry`.
The `syswarden.block-detail.v2` attachment adds the authorized
`AttemptUntil` in whole UTC seconds, omitted for zero, and the required
`ExpiryRelation`. The latter is `earlier`, `aligned` or `later` for a
finite expiry. With an attempt deadline, a verified absence gives
`absent` and an explicitly indefinite control gives `no_expiry`. Without
a deadline the value is `no_deadline`. Missing expiry information for
an active control prevents private detail delivery.

The default remains v1. The page and launch grant keep their original
schemas, but the new attachment changes both authenticated digests.
Never downgrade a rejected attachment. The [shared example](../../testdata/contracts/v5-block-comparison.json)
has matching deadlines and an earlier review cutoff.

### Show when the outcome was recorded

The [v3 example](../../testdata/contracts/v5-block-timing.json) adds
`RecordedAt` to the v2 attachment. Use it only with a compatible terminal
and explicit authority to read the outcome timestamp. Set both
`BlockDisclosure.ReadOutcomeTime` and `BlockDisclosure.CompareExpiry`.
Requesting only the timestamp fails before lookup. The v1 and v2
encodings omit the timestamp and keep their original bytes.

The timestamp comes from the selected outcome in canonical UTC with
fractional seconds when present. It must fall at or before both the
investigation time and the verifier observation. If the outcome is
`expired`, it must also fall at or after the attempt deadline.
The [delivery tests](../../src/core/syswarden-core/contracts/v5/block_page_test.go)
check the shared example and a one-nanosecond boundary. The additional
field changes both digests without extending the review.

## Pair one investigation with a block detail

A `syswarden.block-page.v1` document contains exactly one investigation,
its private detail and the earliest exclusive deadline. The [producer](../../src/core/syswarden-core/contracts/v5/block_page.go)
checks canonical bytes, grant scope, frame revision, cluster, node, epoch,
action, attempt and historical state. A record digest cannot grant access.
The parent must match the selected report's collection time and deadline.
Use the [recorded reader](PEER_READS.md) to recheck the authenticated
selection. Keep both documents private and never join them by address.

The launcher must independently authorize the page and the detail for
this viewer. A summary permission cannot disclose a source address.
Withdraw the whole pair on any disagreement or loss of authority.

## Bind a private block review to one terminal launch

Use `ProjectBlockDelivery` only after authenticating the viewer and selecting
the four records independently. The projection checks the one-node
investigation against the disclosure. Its exclusive deadline is the
earliest of the observation, disclosure, row and investigation limits.
The returned grant binds the complete page and the embedded detail
separately. A change to the authorized interval can change both digests.

The page and grant are private inputs. The pair does not marshal into a
public report. Never create a grant from a page submitted by a viewer.
The [recorded reader](PEER_READS.md) stages both inputs before rechecking
the selected peer. An authenticated launcher still controls delivery.

The investigation time also bounds its historical outcome. The outcome
must have been recorded at or before the investigation's whole-second
timestamp. A fractional second after that boundary is too late. Obtain
a new authorized investigation if the records cannot be ordered. A newer
verifier observation may update the current control state without
changing the earlier outcome.

An `expired` history requires the attempt's effect deadline to have elapsed
by the investigation time. Missing or later deadlines stop the private
lookup. The [delivery check](../../src/core/syswarden-core/contracts/v5/block_page_test.go)
also refuses an outcome recorded even one nanosecond before that deadline.
Keep the verifier's measurement separate. A fresh observation may still
show an effective control after the attempt expired. Investigate that
discrepancy before making a cleanup claim.
