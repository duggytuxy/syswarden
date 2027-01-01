# Replaying an incident window

The first [WP06](https://github.com/duggytuxy/syswarden/issues/228)
[replay component](../../src/core/syswarden-core/incident/replay.go) builds
a private, read-only view over one authenticated journal segment. It consumes
existing [relationship claims](INCIDENT_RELATION.md). The optional development
[comparison review](INTEGRITY_REVIEW.md) uses the same replay logic for
a private export and terminal adapters. No live producer, installed reader
or enforcement path is enabled.

## What the view means

A process observation and a file change can share an incident only through
independently authorized relationships. A shared IP, timestamp, reputation
entry or installation name creates no relationship. A supporting assessment
and a later contradiction both remain visible. A causal hypothesis is still
a hypothesis. The component cannot assign severity or execute a decision.

For example, the journal contains a file change at sequence 9, an exact repeat
at 10 and a network event at 11. The network sensor clock reports an earlier
time. Replay keeps sequences 9 and 11 in that order. If a pinned relationship
to a policy decision is missing, its incident still appears with the missing
pin. Receiving the decision alone cannot fill that gap.

## Prepare independent inputs

- Resolve the authorized cluster, node, membership epoch and exact window.
  Supply the [checkpoint authority](JOURNAL_CHECKPOINT.md), protected start,
  expected end, segment, checkpoint and signature. Apply current revocation
  and [continuity policy](JOURNAL_CONTINUITY.md) separately.
- Resolve an authenticated plan for that same window, including required native
  source IDs and one expected pin per relationship. A pin identifies the
  incident and relationship and includes the lowercase SHA-256 of
  `EncodeIncidentRelation`. Validate the correlator, exact rule and membership
  **before** issuing pins. Never enroll a claim from the submitted bytes.
- Supply the claim documents in any order. Separately authenticate supplemental
  node, policy, action, control and evidence documents with their ingestion
  identities. Only the signed segment may supply event endpoints.
- Call `incident.Replay` without mutating the inputs. Treat the returned
  timeline as private. It contains identifiers, reasons, timestamps and
  evidence references. A redaction and authorization policy is still required
  for any reader or export.

## Correlate a policy evaluation

For an independently authorized pairing, supply an `EvaluationPin` with
the exact event and decision references, policy reference and SHA-256 of
the original policy definition. Keep the final newline if one was present.
Never take expected inputs from the decision under review. Each immutable
policy reference must identify a single digest across the window, including
pins with missing decisions and supplemental decision records. A changed
policy definition requires its own reference. Supply at least
one evaluation or relationship pin and at least one required native source.

The [evaluation check](../../src/core/syswarden-core/incident/evaluation.go)
groups decisions for the same event under one stable incident ID. Join the
ASCII domain `syswarden/incident/evaluation/v1`, cluster, node, epoch, event
schema, event ID and canonical event digest with one zero byte between
fields. Prefix the lowercase SHA-256 hex of those bytes with `evaluation.`.
Decision IDs sort lexically inside the incident. Independently pinned
relationships can explicitly name that same incident.

`Bound` requires the authenticated event and exact decision, plus agreement
with the independently resolved policy under the [decision contract](POLICY_DECISION.md).
A missing event, missing decision or unavailable policy leaves a visible,
unbound evaluation. A mismatched digest rejects the window even if the
other endpoint is absent. Input equality neither reclassifies the event nor
proves an action ran. A historical decision can have an unavailable verdict.

## Compare a connection report with the policy decision

In the [private block review](FLEET_CONSOLE.md#private-block-details),
expand **Timeline and deadlines**. With separate time disclosure, the
[Core projection](../../src/core/syswarden-core/alertview/block_history_linux_amd64.go)
adds the native connection receipt and evaluation before the recorded
outcome. It checks all four record digests and the binding to the exact
event and policy. A shared IP cannot supply a missing link.

For example, the policy can request a block, the attempt can fail and
the verifier can still observe an active control. The records alone
cannot identify which operation established that control. Equal times
share one line. The receipt precedes the decision in display order even
on a tie. Sensor time stays private. An inconsistent sequence withholds
the timeline.

The [comparison tests](../../src/core/syswarden-core/internal/fleetconsole/block_trace_linux_amd64_test.go)
check the private page against Core. The timestamp comparison alone
creates no incident identity and adds no journal entry.

## Check the selected block against a signed incident

With a separate history grant, [`ResponseBasis.ReviewBlock`](../../src/core/syswarden-core/incident/block_replay_linux_amd64.go)
replays the exact evaluation from a signed journal window. Supply the
approved checkpoint digest, response basis digest and evaluation pin
independently of the records under review. Authorize the original
directory, anchors, signer and supplemental inputs before reading.
The response basis digest covers the journal receipt, plan, exact
supplemental deliveries and explanation.

The block must refer to the same event, decision, policy and node
generation. A conflicting reference to the selected outcome or control
snapshot stops the review, even if the historical endpoint is missing.
The replay keeps the original gaps. Current observations cannot fill
them. A later relationship cannot enter an earlier assessment.

The [signed synthetic checks](../../src/core/syswarden-core/peerread/block_incident_linux_amd64_test.go)
preserve the stable incident identity, contradictory assessments and
missing inputs across duplicate event delivery and reordered plans.
A successful join establishes which event the policy evaluated.
It cannot establish which operation produced the current control.
Agreement across live producers, terminal readers and exports remains
unverified.

## Ordering and refusal

[Journal verification](../../src/core/syswarden-core/incident/segment.go)
requires the entire authenticated segment and the expected final anchor.
Identical event IDs must have byte-identical payloads. The earliest occurrence
keeps its original numeric sequence. Supplemental documents and claims use
their v5 canonical digests, so harmless JSON formatting differences collapse.
The view sorts incidents by ID, claims within each incident by relationship
ID and missing native sources by ID. Display ordering never establishes
temporal or causal relationships across nodes.

Conflicting typed identities, competing digests for a missing endpoint,
changed rule bytes under the same reference, unauthorized claims, malformed
input or exhausted budgets reject the entire window. Preserve the originals.
Do not display the zero result as an empty or healthy incident history.

| Input per call | Limit |
| --- | --- |
| Journal | 8 MiB and 1024 frames |
| Expected relation and evaluation pins | 256 combined. Up to 256 submitted claim documents |
| Outgoing claims and evaluations per typed endpoint | 32 across the window |
| Supplemental records and required native sources | 512 records and 64 sources |
| Claims and supplemental records combined | 4 MiB, at most 16 KiB per document |

Duplicates count against input budgets before deduplication. No recursive
graph traversal, network lookup or unbounded historical search occurs.
Bound concurrent calls and retained windows independently.

## Read the gaps

- `MissingNativeSources` reports required IDs without a present native source
  label. Legacy projections remain visible and cannot satisfy this check.
  A matching label says nothing about the health or identity of a running
  sensor. Source authentication remains an ingestion responsibility.
- [Input binding](../../src/core/syswarden-core/incident/binding.go) preserves
  unresolved endpoints and descriptors. The descriptor identifies metadata.
  Its resolution cannot verify the payload or validate the claimed assessment.
- [Quality](../../src/core/syswarden-core/incident/quality.go) keeps the
  origin, clock information, reported availability and schema-specific detail
  separate from reference resolution. A cached control, unavailable verdict,
  partial action or [file monitor gap](INTEGRITY_RECONCILIATION.md) can remain
  fully identifiable. A recorded failure is a known historical outcome.
- `Incident.Degraded` reports missing claims, endpoint or evidence gaps,
  clock uncertainty and assessments other than present support.
  `Contradicted` preserves an explicit contrary assessment. The full timeline
  additionally accounts for unlinked observation gaps and missing sources.
  A clear flag only describes the supplied window and its declared plan.
  It establishes neither complete collection nor current protection.

## Verification

Run the development tests from the repository root with the pinned Go toolchain.

```sh
go test -count=1 -p=1 -v ./src/core/syswarden-core/incident
go test -count=1 -p=1 -race ./src/core/syswarden-core/incident
```

Synthetic tests cover duplicate delivery, skew, inconsistent identity, lost
sources, contradictions, a full window and an additional frame beyond the
signed boundary. Live process, authentication, file, network and WAAP source
integration, incident assignment, multi-window continuity, installed consumer agreement
and installed IVV remain open. No operational acceptance follows from replay.
