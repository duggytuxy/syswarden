# Bundled signature inventory

This offline baseline tracks the bundled rules for
[#242](https://github.com/duggytuxy/syswarden/issues/242).
It records **78 rules with no linked behavioral evidence in this inventory**.
Tests elsewhere may exercise individual rules. The inventory makes no claim
about their results or about release acceptance under
[#236](https://github.com/duggytuxy/syswarden/issues/236).

## Reproduce the inventory

Run these commands from the repository root with Python 3.

```sh
python3 -B scripts/ci/v5_signature_inventory.py
python3 -B scripts/ci/v5_signature_inventory.py --report
python3 -B scripts/ci/v5_signature_inventory_test.py
```

The [checker](../../scripts/ci/v5_signature_inventory.py) compares the original
bytes of the [bundled catalog](../../src/core/syswarden-core/signatures.json)
with SHA-256 `a624070d8502e0601da051140d8ba2449cbb4432e6ddcbca7678a73e1dace97b`.
It then compares the ordered rule metadata with the
[reviewed inventory](../../scripts/ci/v5_signature_inventory.json). Each input
must be a regular file of at most 64 KiB. No download, matcher execution,
firewall access or installed product is required.

A zero exit status means the inventory agrees with the pinned catalog.
The JSON report lists the gaps for each rule and records `ivv` as
`not_assessed`. An input failure or mismatch stops the check without a report.
The regression suite runs this same comparison against the real catalog.

## Read the rows

Catalog `sw-signatures-v1` uses risk model `sw-risk-v1`. Every rule belongs
to exactly one risk category. The metric exclusion for `ha-cluster` leaves
that rule in the inventory and in the evidence count. The service, matcher
type, scope and trusted host capture fields describe configuration. They
cannot establish that a log source is authentic or a rule is reachable.

| Expected action | Rules | Missing action evidence |
| --- | ---: | --- |
| `ban` | 37 | Policy authorization, native enforcement, kernel verification, expiry and removal |
| `track` | 32 | Below threshold, crossing, window boundary and the applicable enforcing path |
| `detect` | 9 | Detection with no firewall mutation |

The [engine defaults](../../src/core/syswarden-core/engine/ahocorasick.go)
supply `ban` when the action is omitted and `record` when the scope is omitted.
All 37 `ban` rows have `default_action` set to true. Four tracking rules set an
event count and a window measured in seconds. The other 28 use runtime
settings. A null threshold or window means the catalog provides no override.
Tracking limits are inapplicable to the other actions.

## Compiled actions and tracking windows

The [action tests](../../src/core/syswarden-core/engine/action_window_test.go)
compare the effective policy of every compiled matcher with the reviewed
78-rule catalog. For each distinct ID in lexical order, join ID, service,
action, effective threshold, window, risk category and lowercase metric
eligibility with single spaces. Terminate each line with LF. With defaults
of five observations and sixty seconds, the expected SHA-256 is
`ebe337a17f0d7c1ed24afdb340798a730f30ab17cc84950bda3ba10e7428a1ec`.
Immediate actions have threshold one and window zero.

For every tracking rule, run an independent IPv4 and IPv6 counter through
the last included second, a trigger, reset and expiry. The test uses a
virtual clock. The cleanup pass now uses the same inclusive window as the
counter. Previously it kept every key for one hour, even when the effective
window was shorter or longer. Long custom windows can hold observations
longer. Measure retention under representative load before rollout.

~~~sh
GOMAXPROCS=2 go test -p=1 -count=1 -race -run '^Test(BundledActionWindows|BundledTrackingIsolation|BundledTrackingSharedKey|ThresholdCleanupUsesEffectiveWindow|ThresholdBurstAndPartialExpiry|ThresholdWindowClockRollback)$' ./src/core/syswarden-core/engine
~~~

`TestBundledTrackingIsolation` shares a tracker across all 32 tracking
rules and four synthetic sources, two per address family. Each of the 128
workers crosses its own threshold twice and leaves one pending event.
Concurrent cleanup must preserve the correct key and effective window
for every remaining event. The test runs on a virtual clock.

These checks cover compiled policy and counter behavior. A positive
matcher test, a trusted source decision and an enforced packet outcome
require separate evidence. The inventory status stays unchanged.

`TestBundledTrackingSharedKey` also puts four concurrent writers on
the same counter for every tracking rule. Two bursts of one event short
of three full thresholds overlap cleanup under a virtual clock. Each burst
must produce two decisions. The remainder triggers at the exact inclusive
boundary and expires one second past it. These are counter tests only.
They measure neither detection quality nor packet handling.

The tracker counts attempts by occupied second for each source and rule.
All attempts in a second contribute to the total. Admission and cleanup
remove expired seconds from the front without rescanning the retained
attempts. As before, moving the wall clock back retains previously observed
attempts until their original expiry, which can extend a pending window.
An out-of-order attempt enters its own second in the ordered history.
Expired attempts cannot reappear.

`TestThresholdBurstAndPartialExpiry` uses a synthetic threshold of 65,536.
After 65,533 attempts in one second and two in the next, only the first
group expires. The second group contributes to the next crossing at the
inclusive limit. `TestThresholdWindowClockRollback` checks ordering and
expiry across a clock correction. Neither test sets a workload budget.
Storing both the second and its count can use more memory for sparse
windows. The number of distinct active source and rule pairs remains
uncapped.

After a burst, a few pending counters can keep a large tracking map alive.
At periodic cleanup, the engine copies live windows into a smaller map if
the peak reached 4,096 keys and at most one eighth remain. It counts keys
retired by threshold crossings as well as expiry. No active window is
evicted to meet a size target. The next peak starts at the live count.

One long custom window can retain storage for expired seconds. The
tracker now counts expired buckets across successive trims of the same
array. Once that array held at least 256 occupied seconds and at most
one eighth remain, it copies the surviving buckets into separate storage.
Admission and periodic cleanup use the same test. Growth into a new array
resets the count, including after a clock correction. The bookkeeping
costs one extra integer per active window. Measure overall memory use
with representative workloads before deployment.

For #242, the [paired notice test](../../src/core/syswarden-core/engine/notice_window_test.go)
alternates the first collector and equivalent address spellings in plain
and JSON records. Each source contributes 256 occupied seconds. Seven
cleanup passes leave 32 seconds per source, including the oldest second
still in range. The test checks that each live window has released the
old array and that only one copy per notice reaches the counter.
`TestThresholdLongWindowReleasesExpiredBuckets` checks the same storage
boundary after one large trim. These synthetic checks leave the catalog,
actions and threshold policy unchanged. Neither measures how quickly the
allocator returns memory to the operating system.

~~~sh
GOMAXPROCS=1 go test -p=1 -count=1 -run '^Test(PairedNoticesPreserveCountersAcrossGradualExpiry|GradualExpiryForgetsReleasedPrefixOnGrowth)$' ./src/core/syswarden-core/engine
~~~

`TestThresholdSparseCleanup` checks that all 512 remaining windows out of
4,096 still trigger at their original inclusive boundary. The synthetic
benchmark times the locked cleanup pass at 4,096 and 65,536 keys with one
eighth still active. Setup is outside the measurement. Allocations during
cleanup cannot establish steady-state memory use or event-to-block latency.

~~~sh
GOMAXPROCS=1 go test -p=1 -count=1 -run '^TestThresholdSparseCleanup$' \
  -bench '^BenchmarkThresholdSparseCleanup$' -benchmem -benchtime=10x ./src/core/syswarden-core/engine
~~~

## Pair notices after a burst

For #242, the engine counts distinct fingerprints separately from the
pending observations in their queues. After a peak of at least 4,096
fingerprints, a delivery that leaves at most one eighth of that peak
rebuilds the index around the live queues. No live observation is
evicted for compaction. Expiry still runs on the next eligible delivery.
The five-second pairing limit remains inclusive.

The [benign notice test](../../src/core/syswarden-core/engine/notice_pairing_test.go)
starts with 4,096 distinct IPv4 and IPv6 records and repeats 512 through
their original collectors. It checks both pairing and expiry of the
older records. The remaining 512 queues still pair repeated observations
in order, and each source crosses its threshold once. This test checks
index replacement and accounting. Measure peak memory and time spent
under the pairing lock separately before rollout.

## Check the source before acting

The [engine](../../src/core/syswarden-core/engine/ahocorasick.go) reserves
source attribution for a leading address or a record beginning with a JSON
object. An excluded leading address or an object without a single valid
source leaves the match unattributed. This includes duplicate keys,
conflicting source fields, malformed objects and trailing text. A trusted
service expression cannot substitute an address from the message body.
An interface zone on an address also prevents attribution to that address.

Use the exact top-level source names `ClientHost`, `ClientAddr`, `client_ip`,
`remoteAddr` or `remote_ip`. A spelling that differs only by case leaves
the source unresolved, even if a correctly spelled field is also present.
Different readers could otherwise select different sources. The bundled
login regression checks both collector paths, including an escaped key.
Nested fields cannot supply or override a top-level source.

Check the collector's record format if a match lacks a host. Preserve
the original record privately and verify the source independently.
The [source tests](../../src/core/syswarden-core/engine/source_authority_test.go)
use a synthetic tracking rule and both collector paths. Rejected records
produce no pairing entry. Valid service captures, mapped IPv4 addresses
and unambiguous JSON sources still work. These checks do not authenticate
the collector, establish proxy trust or demonstrate a firewall action.

A leading IPv4 address with a port or a bracketed IP address reserves
the source field too. The engine leaves the match unattributed, even if
the port is empty or invalid. A service capture later in the record cannot
supply a replacement. A plain IPv6 address still follows the existing
address rules. Use brackets to distinguish an IPv6 endpoint from an address.

For #242, `TestRecordEndpointReservesSourceAttribution` exercises both
collector paths with a synthetic notice, including ordinary service
prefixes. The original observation survives without a pairing entry for
an unsupported endpoint. The bundled catalog stays unchanged.

If two trusted service expressions start at the same earliest position
and capture different hosts, the engine keeps the detection without
choosing a target by rule order. Inspect the service format and the original
record privately before attributing the event. Equivalent address spellings
remain usable. A valid leading address or unambiguous JSON source still
takes precedence. `TestRecordConflictingTrustedCapturesRemainUnattributed`
checks both rule orders and both collector paths with synthetic notices.

## Service attribution baseline

For #242, [`TestBundledServiceNoticeEvidence`](../../src/core/syswarden-core/engine/service_evidence_test.go)
checks synthetic notices for all 35 rules whose catalog service differs
from `http`, plus one detection-only documentation label. Run from the
repository root to see one subtest per rule and address family.

~~~sh
GOMAXPROCS=1 go test -p=1 -count=1 -v -run '^TestBundledServiceNoticeEvidence$' \
  ./src/core/syswarden-core/engine
~~~

The test pins the catalog above and an ordered fixture digest of
`b57e3bc3b35e4733754b297154942b3e5bbb23bb032c20ea9a0721845f1c3ed3`.
All 73 synthetic selections match the intended rule. All 72 ordinary
controls remain unmatched. These counts apply only to the listed examples.

| Source in the synthetic record | Track IDs | Default ban IDs | Detect IDs |
| --- | ---: | ---: | ---: |
| Trusted service capture | 12 | 3 | 0 |
| Leading address required for attribution | 11 | 8 | 1 |
| No usable source in this format | 1 | 0 | 0 |

Both collector orders check the primary examples in IPv4 and IPv6.
An attributed record must preserve the observation, action, risk metadata
and exact source while suppressing the paired delivery. For 23 tracking
IDs the test replays the matched records through expiry, the inclusive
window boundary and threshold crossing. The `nginx-scanner` notice has
no authoritative source and stays outside the counter check. The
detection-only label measures a match on text alone.

### Numeric IPv6 endings and service attribution

The additional single sign-on example starts with an IPv6 address whose
last group is numeric. The Redis endpoint expression can read that group
as a port. A later sign-on field repeats the complete source. In the
candidate, when the first two record matches are tracking rules with
identical thresholds, windows, eligibility and risk category, the second
takes precedence if it independently captures the complete source in the
body and the first relies on splitting the leading IPv6 address. A separate
endpoint match in the body preserves normal order. A sole match remains
visible. Neither expression can replace the source address.

This can change which service counter receives an observation. Verify the
formats with approved producers before rollout. The fixture checks both
collector orders and paired delivery. It does not authenticate a collector,
exercise a firewall or establish production detection rates.

## Benign controls

Run the [ordinary event controls](../../src/core/syswarden-core/engine/benign_catalog_test.go)
and [CMS regression tests](../../src/core/syswarden-core/engine/cms_catalog_test.go)
from the root of the source tree.

~~~sh
GOMAXPROCS=2 go test -p=1 -count=1 -race -run '^Test(BundledBenignControls|CMSDirectoryBoundaries)$' ./src/core/syswarden-core/engine
~~~

Each of 78 catalog entries has one synthetic ordinary topic and two
address families. The full engine must return no match for each of the
156 records. SHA-256 of the ordered rule IDs and records is
b468b4b5b55ce0acd6e41e9a36e8d322617e566a9f503d201191f54d953d3061.
The test hashes each ID, one zero byte, the record and one newline.

Before the correction, the two ordinary documentation slugs for Joomla and
Magento selected a ban rule in both families. The two revised expressions
recognize a directory component with an optional numeric version. They
retain the alternate literals, original case sensitivity, record scope
and configured action. Five literals now compile into two expressions.
The catalog has 191 compiled entries across the same 78 rules. Custom
names with alphabetic suffixes no longer match on that prefix alone.
Review that narrower scope against site-specific naming conventions.

The controls exercise the matcher only. They are separate from the
release inventory. They establish neither complete positive coverage nor a
false-positive rate for a production deployment.

## Evidence still needed

Every row has `evidence` set to `unlinked`. The `gaps` list identifies checks
that still need evidence for that row, including a positive fixture, a benign
control, source attribution, observed detection, policy decisions, audit mode,
protected targets and a GRC record. The inventory does not test pattern
validity, normalization, precedence, reachability, duplicate notifications,
IPv4 or IPv6 behavior, or native effects. A metric count cannot establish any
of those outcomes.

No external corpus, family denominator, performance measurement or
false-positive rate is included. A separate review must pin the corpus
revision, licensing, fixture hashes, observable signals, exclusions and targets
before comparing results. Missing telemetry and application-specific
authorization decisions require explicit limits. Report in-band BunkerWeb
prevention separately from any later host containment.

## Review a catalog change

Review the original byte diff and the ordered metadata diff together. Account
for added, removed and reordered IDs, risk assignments, exclusions and action
changes. Update the digest, affected rows, counts and tests in the same review.
The checker never rewrites the baseline. Preserve previous evidence and bind
new observed results to the exact candidate and artifacts. Required checks
remain incomplete until the reviewed IVV plan has the applicable evidence
and protected acceptance succeeds.

## Compact request lines

In a compact access record, separate the source from the method with
spaces or tabs. Use exactly one ASCII space between method, target and
HTTP version, as in `GET /status HTTP/1.1`. The matcher checks the original
separators before decoding the target. A repeated space, tab or line break
between request fields prevents target selection. The compact parser
stops at the end of the HTTP version field.

After changing a producer, compare an ordinary request and its encoded
form, then check a malformed line separately. The [compact request tests](../../src/core/syswarden-core/engine/request_target_scope_test.go)
include both address families and a long trailer. The control rule only
detects a status path. It provides no evidence of host enforcement.

## Ambiguous request fields

For a JSON access record, the engine accepts only the documented exact
spellings of target and request-line keys at the top level. If an unknown
spelling compares equal to a supported key under Unicode case folding, the
target is ambiguous. A target-scoped rule cannot select either value. This
applies even when both values agree. An independent, unambiguous source
field and unrelated record-scoped detections retain their own meaning.
Nested metadata does not act as a request target.

When a producer supplies several complete request lines at the top level,
compare the entire decoded lines. Different methods or HTTP versions leave
the target ambiguous even when the path agrees. A direct path may accompany
consistent lines. `TestRequestScopeRequiresConsistentRequestLines` checks
this boundary with ordinary status requests in both address families.
The detection-only control keeps the original record and source address.

An unpaired UTF-16 escape makes the entire JSON record unsuitable for
target selection, even if it appears outside the request field. The
[scope tests](../../src/core/syswarden-core/engine/request_target_scope_test.go)
use a detection-only status path to check both direct targets and request
lines. Valid pairs, escaped backslashes and an explicitly encoded replacement
character preserve their decoded values. Retain the original bytes for review.

Check a producer change using ordinary requests with each supported key,
mixed-case duplicates, malformed encoding and a non-ASCII control. Review
the [retained checks](ALERT_RECORD_REVIEW.md) by rule and category. They
do not establish a corpus detection rate.

## Measure concurrent notice pairing

From the repository root, exercise two synthetic collectors with the same
benign IPv4 and IPv6 records in opposite orders.

```sh
go test -p=1 -count=1 -run '^TestNoticeBurst' -bench '^BenchmarkNoticeBurst$' \
  -benchmem -benchtime=5x -cpu=1,2 ./src/core/syswarden-core/engine
```

A burst contains 32, 256 or 2048 distinct notices, each delivered twice.
The check requires one tracked match per original record, its source
address and time, and empty pairing queues at the end of every burst.
The simulated receiver clock advances between bursts.

Each operation includes both producers, result buffers and validation.
Compare elapsed nanoseconds per delivery and allocated bytes per burst
under the same conditions. These measurements do not measure peak memory,
production latency, corpus coverage or an enforcement rate.

### Account for unmatched collector notices

`Engine.IngressAccounting()` reports cumulative counts for one engine
instance. It counts only attributed matches reaching the direct or socket
collector pairing stage. Reading the snapshot neither expires records
nor resets the counters. A new engine starts from zero.

- `Direct` and `Socket` include both deliveries of each matched pair.
- `Paired` counts completed pairs. `Pending` counts unmatched records in
  the queue, including those awaiting the next delivery to trigger cleanup.
- `Expired` counts removals after the pairing window. `Evicted` counts
  removals at the capacity limit. Treat any increase in evictions as a
  gap in the ability to distinguish duplicate deliveries.

Check that `Direct + Socket = 2 * Paired + Pending + Expired + Evicted`.
One snapshot cannot establish source completeness or a detection rate.
The counters contain no client data and do not affect response thresholds.

For #242, use `Engine.CollectorAccounting()` to compare both collectors
in a single snapshot. For each of `Direct` and `Socket`, check
`Delivered = Paired + Pending + Expired + Evicted` using the shared pair
count. Expiry and eviction belong to the collector whose queued record
left, even when the other collector triggered cleanup.

`Degraded` counts newly admitted records marked during the loss of
pairing coverage, including the delivery that displaced an older record.
A later pair leaves this count intact. Keep it separate from queue
departures. A rise warrants checking both collection paths and load.
It cannot establish which producer missed a delivery or how many events
the application generated.

```sh
go test -race -p=1 -count=1 -run '^TestNotice(Burst|Accounting)' ./src/core/syswarden-core/engine
```
