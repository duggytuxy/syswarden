# Read one historical alert and its policy decision

A historical decision can say `block` while the outcome remains unknown.
The [live alert feed](ALERT_NAVIGATION.md) can filter recent kernel and
WAF observations. It has no journal lookup. The private development
adapters below require a separate, authenticated history selection.

## Check the selected event

1. Authorize the exact [fleet page](FLEET_ALERT_VIEW.md), viewer scope,
   display revision and disclosure of a single evaluation. Resolve the
   journal authority, start, end, checkpoint digest, required sources,
   relationship and evaluation pins and supplemental records separately.
   Never populate expected fields from unreviewed claims.
2. Call [`ReadAlert`](../../src/core/syswarden-core/alertview/review.go)
   with the grant resolver, fleet view, ordered selection inputs and
   [incident replay plan](INCIDENT_REPLAY.md). The fleet assessment must
   match the first read time. Every supplied event, including a retry,
   must match the selected page before any explanation can be released.
3. [`ReviewAlert`](../../src/core/syswarden-core/incident/alert.go)
   authenticates the journal through replay. It requires the same cluster,
   node, epoch, event reference and expected evaluation. The incident ID
   derives from the identity and the canonical event reference. The reader
   selects the exact decision even if another evaluation of the same event
   has the opposite verdict. An IP address, receipt time or screen position
   cannot establish this relationship.
4. The grant resolver runs again after replay. A changed ordered selection,
   deadline, authority, evaluation, revision or checkpoint cancels the read.
   Discard previous output on failure. A later retry requires a new
   authorization. The private projection expires at the earliest applicable
   deadline. The fleet assessment is valid for this read for at most 90
   seconds. A present receipt cannot outlive its original age limit.
   If a receipt ages out during replay the output marks it stale.
5. Protect the exact compact JSON and its separately authenticated digest.
   Recheck authorization before rendering or exporting. On logout,
   revocation or loss of the trusted clock, discard the view immediately.

## Read the explanation

The [shared format](../../src/core/syswarden-core/contracts/v5/alert_review.go)
is limited to 2 KiB. It carries the private viewer scope, revision, validity
interval, node identity, incident ID and nine printable lines. The first
three lines identify the evaluation incident and the **expected** event
and decision by digest. Restore the `evaluation.` prefix to compare the
first line to the incident ID. A decision digest remains visible even when
the selected record is missing. The last six lines of the
[synthetic signed-window example](../../testdata/contracts/v5-alert-history.json)
read as follows.

```text
Journal seq 1 / receipt present / clock unknown
Layer L4 / observed severity unavailable
Intent block / severity high / inputs bound
Evaluations 1 / unbound 0 / contradictions 0
Missing sources 0 / missing claims 0 / window degraded
Enforcement: unverified
```

Here the observation supplied no severity. The selected decision recorded
high severity and a block intent. The unknown clock degrades the window.
The receipt age refers to local delivery only. The block still needs an
independent execution record and a fresh check of the current control.

| Evidence | Display |
| --- | --- |
| Missing event or invalid journal signature | No review |
| Expected decision absent | Missing intent and severity, unbound inputs |
| Decision present but policy inputs unavailable | Unavailable intent and severity, unbound inputs |
| Conflicting input binding | No review |
| Bound stale or partial classification | Preserve both the qualifier and its value |

Evaluations, unbound pairs, contradicting relationships and missing claims
refer to the selected incident. Missing native sources and degradation
refer to the entire authorized replay window. Contradictions count explicit
relationship assessments. Do not infer them from different policy verdicts.

## Consume the same private frame

- [`AlertText`](../../src/core/syswarden-cli/pkg/incidentreview/alert.go)
  requires the authorized viewer revision, node and incident, trusted
  digest and current time. It returns all nine lines with a final LF.
- In the [terminal model](../../src/core/syswarden-tui/pkg/investigation/alert.go),
  open the matching node detail before calling `AttachAlert`. Press `a`
  to toggle the explanation and `e` to switch to attached response evidence.
  The panel retains the node, report state and current enforcement qualifier.
  Pause, a refresh, leaving details, invalidation and expiry clear the alert.
  A failed alert attachment discards the old alert. The panel cannot extend
  the original investigation lifetime.
- The [format fixture](../../testdata/contracts/v5-alert-review.json) and
  signed-window example each have a final LF for storage. Omit that LF
  when checking the private frame. The adapters reject extra bytes, fields,
  noncanonical encoding and control characters.

The frame omits addresses, raw events, policy text and sensor names. Its
identifiers and digests are sensitive. Use an authorized private channel.
The live feed does not synthesize these records. This change starts no
listener and grants no remote or local response authority.

## Reproduce the checks

Run on Linux AMD64 with the repository toolchain from the workspace root.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race \
  -run '^Test(Alert|ReadAlert|ReviewAlert)' \
  ./src/core/syswarden-core/contracts/v5 \
  ./src/core/syswarden-core/incident \
  ./src/core/syswarden-core/alertview \
  ./src/core/syswarden-cli/pkg/incidentreview \
  ./src/core/syswarden-cli/cmd \
  ./src/core/syswarden-tui/pkg/investigation
```

## Remaining acceptance

| Issue | Component result | Still required |
| --- | --- | --- |
| #224 | One private, bounded incident explanation with explicit field states | Integration with the remaining consumers and export contracts |
| #228 | Exact event and decision replay with visible gaps and independent text comparison | Installed cross-consumer validation and broader incident coverage |
| #234 | Keyboard drill-down with matching historical lines at 80x24, 120x40 and 180x60 | Installed application integration, usability and sustained workload tests |
| #255 | Live source and address filtering with bounded session counters | Full taxonomy, search, shared all-layer integration and extended stream tests |
| #315 | Read authorization checked twice against one fleet selection | Live identity and role enforcement, transport, revocation and dashboard validation |
