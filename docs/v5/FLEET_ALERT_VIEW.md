# Fleet alert view

The inactive [Core projection](../../src/core/syswarden-core/alertview/projection.go)
supports review of #315 with the historical event migration in #235. It reads a
bounded page of [v5 events](EVENT_ENVELOPE.md) from one independently authorized
[fleet selection](FLEET_STATE.md). It adds no service, endpoint or runtime change.

The [private alert investigation](ALERT_INVESTIGATION.md) rechecks one
authorized page before and after replaying a selected policy evaluation.

[Historical fleet triage](FLEET_TRIAGE.md) adds an explicit grouping
permission, an independent collector check and a bounded private display.

## Read boundary

Before each lookup, resolve current permission for the principal, group, fields
and exact page. Supply `Project` with that decision, the selected
`v5.FleetStateView`, its independent reference, the trusted read time and an
exclusive access deadline. Obtain the ordered event pins from a trusted source
separate from the observations under review. Never copy a submitted event's
claims into its expected pin.

- Only `authorized` allows reading. Disabled, revoked, stale and unknown access
  return `ErrUnavailable` with only the corresponding state. An unrecognized
  value maps to `unknown`. At the deadline an authorized read becomes stale.
- Each pin binds cluster, node, epoch, event ID, source ID and SHA-256 of
  `v5.EncodeEvent` bytes. The original sensor digest and a journal digest over
  differently formatted JSON cannot substitute for this pin. The authenticated
  ingestion route must match the selected member and the pin exactly. The event
  must carry present, matching node, event and source IDs.
- The limit is 1,024 pins and 1,024 inputs per call, including duplicates. The
  envelope codec limits each canonical event to 16 KiB. Bound reads before
  allocating inputs. The page carries no claim of complete fleet history.
- Event IDs are scoped by cluster, node and epoch. Identical retries collapse
  to the first authorized position. Every retry must match, even when only a
  withheld field changed. Missing, foreign, conflicting or invalid inputs reject
  the entire page with `ErrInvalidView`. A successful empty page requires both
  an empty selection of events and zero inputs.

## Reading the result

The page carries the selected group, selection digest and UTC read time. A
private row key derived from cluster, node, epoch and event ID keeps selection
stable across reordering. Treat it as sensitive and linkable. It grants no
permission to access a record.

Receipt age becomes stale at the supplied maximum age, which must be positive
and at most 24 hours. Future receipts fail. Source observation time and clock
quality remain separate, even when source time conflicts with receipt time.
Rows retain the reported L2 through L7 layer and severity, including missing,
partial, stale or unavailable states. They also show the format, subject kind
and availability of the address, observation code and evidence reference.

No row includes an address, free text, raw identifier, observation code value,
payload or evidence reference value. Historical v4 action labels cannot supply
a layer, severity, policy verdict or enforcement outcome. No reference is
resolved. Digest equality establishes byte identity only.

## Current structure is a separate read

Use [ProjectTopology](../../src/core/syswarden-core/alertview/topology.go)
for a newly assessed selection. Bind every ordered slot to its authorized
node identity, digest and independent acquisition window. Retain missing
members as unknown. Do not copy current status to an earlier event or use
event labels to reconstruct a lost observation. See the [clock and evidence
contract](ENFORCEMENT_HEALTH.md#receipt-and-clock-contract).

For [forwarding](FORWARD_OBSERVATION.md#portable-forwarding-observation),
obtain a separate field grant and exact v2 pins. Set `IncludeForward` on
the trusted `TopologyRead` only with that grant and call `ProjectForward`.
It refuses local-only access and v1 bytes. Every row reports local status
and forwarding separately. A missing observation marks both as unknown.
An expired observation marks both as stale. Neither state exposes prior
layer details. This projection supplies no evidence of an individual drop.

The separate [v2 triage grant](FLEET_COVERAGE.md#supply-an-authorized-assessment)
covers historical source counts. An ordinary page grant cannot disclose
those counts.

## Verification and limits

[Component tests](../../src/core/syswarden-core/alertview/projection_test.go)
use the shared IP and MAC fixtures and an in-memory migration plan. They exercise
scope changes, epoch substitution, revocation after a successful read, retry
conflicts, receipt expiry, missing fields and redaction.

Callers must discard old results on denial or error and reauthorize before
delivery, replay or export. This function cannot recall previously delivered
bytes. Authentication, durable replay protection, live revocation, browser and
stream handling, field permissions, filters, operator workflows and the
[fleet workload](FLEET_WORKLOAD.md) remain integration work. These component
checks do not establish native or release IVV acceptance.

## Bind receipt windows to an authorized page

For a complete v2 timeline, `ReadPinnedContext` checks the same exact
canonical bytes, viewer scope, selection, group, revision and time bounds
as `ReadPinnedTimeline`. The caller must independently authorize the
additional disclosure. A changed pin or expired page returns neither view.

`CoverageTriage.ReceiptWindows` validates the frame before grouping.
The group order follows first appearance, even if a later row arrived
earlier. Layer and severity qualifiers survive unchanged. The result
carries local positions and times without bucket or event fingerprints.
Only compare positions inside one authorized selection. See the
[window definitions](FLEET_RECEIPT_TIMELINE.md#compare-a-group-with-nearby-arrivals)
and [viewer permissions](FLEET_CONSOLE.md#review-observations-in-context).

## Compare a filtered timeline under one lease

Use `ReadReceiptContext` when an authenticated reader needs both receipt
times and group comparisons. Resolve the exact query and the context,
timeline, grouping and coverage permissions together on both grant reads.
The reader evaluates every peer and event before applying the filter.
Even an excluded event can shorten the page lifetime. A change to the
viewer lease invalidates both results. Check the lease again at delivery.

`CoverageTriage.VisibleReceiptWindows` takes one decision per event in
original page order. Only the trusted reader constructs this mask. A nil
or mismatched mask fails. An all-false mask yields no windows. The first
appearance of a group on the original page fixes its relative order even
when that first event is hidden. Remove empty groups and compact the
numbers before matching the timeline. Only visible receipts set the time
bounds and contribute to counts. Within each group, `Instants` counts
distinct UTC receipt times at full precision. `Peak` is the largest
number of receipts with exactly the same timestamp in that group.
For three receipts at one time and two at a second time, the count
is five, the number of instants is two and the peak is three.
Filtering out the first three leaves one instant and a peak of two.
These values describe arrival patterns. They establish no event rate
or causal relationship.

Coverage and collector gaps describe all
peers on the authorized page. Never compare positions across queries.

For pinned bytes, call `ReadPinnedFilteredTimeline` or
`ReadPinnedFilteredContext` under the same authorization rules as a live
read. Both require a nonempty timeline query. The context reader also
requires explicit access to window comparisons. A missing filter, a
severity-gap request or an unsupported time window fails. An empty
result retains the authorized coverage and deadline. Check the original
pin and independently resolved query again before disclosing a result.

## Read a declared policy page

Use `ProjectDeclared` for [v3 observations](NATIVE_ENFORCEMENT.md).
Resolve `IncludeForward` and `IncludeDeclared` independently for the
authorized selection. Both are required. Verify every ordered member,
receipt digest and acquisition bound even for expired rows. A malformed
or substituted row withholds the entire page. A genuinely absent sample
can appear as `unknown` beside a fresh or stale observation. The page
does not disclose node names, generation numbers or the rules themselves.
