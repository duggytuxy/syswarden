# Optional eBPF observation

**Decision for [WP07](https://github.com/duggytuxy/syswarden/issues/229): defer activation.**
No kernel and package combination is approved for an attached sensor.
Keep native collection running. Do not grant capabilities or alter kernel
settings to satisfy this diagnostic.

The Linux AMD64 [observation package](../../src/core/syswarden-core/observation/assessment_linux_amd64.go)
is a development component. It has no service, CLI switch, program loader,
attachment, policy interface or runtime caller. A compatible artifact,
independent review of its authority and installed measurements are missing.

## Interpret an assessment

`Assess` takes a request and five independent source states. With the default
request it returns `not_requested` without probing the host. Setting `Inspect`
requests a one-time read. Every outcome returns `deferred`, including an
exact match on both checks. Both paths set `ReducedCoverage` because optional
events are absent.

| Check | What the result means |
| --- | --- |
| Calling thread | Compare the effective and permitted sets with exactly `CAP_BPF` and `CAP_PERFMON`. Require an empty inheritable set. Extra permissions take precedence over missing ones. A failed capability read stays unavailable. |
| Kernel metadata | Read only `/sys/kernel/btf/vmlinux` through a verified sysfs descriptor. Reject link traversal and mount crossings below it. An inaccessible path or missing safe open support stays unavailable. |
| Reference | Compare SHA-256 with an independently reviewed value for the intended build. A zero reference means unpinned. Never learn a trusted reference from the bytes being assessed. |

The pair is a proposed tracing profile based on the
[Linux capability definitions](https://github.com/torvalds/linux/blob/master/include/uapi/linux/capability.h).
A snapshot describes one thread at one instant. It cannot certify the
eventual loader, namespace, system policy or verifier result.

The [metadata reader](../../src/core/syswarden-core/observation/btf_linux_amd64.go)
uses 32 KiB chunks and accepts at most 16 MiB, with one extra byte to
detect overflow. It checks a narrow subset of the
[BTF format](https://docs.kernel.org/bpf/btf.html) and
[header definitions](https://github.com/torvalds/linux/blob/master/include/uapi/linux/btf.h).
It recognizes little-endian v1 headers of 24 or 32 bytes, contiguous sections
and null delimiters around the string table. Unknown layouts, truncation,
trailing bytes and read errors prevent a match. A match establishes byte
equality to the supplied reference only. Type semantics, relocations and
attach points still need verification against a specific program.

## Keep native evidence independent

The caller supplies separate states for logs, audit, filesystem notifications,
[reconciliation](INTEGRITY_RECONCILIATION.md) and nftables evidence.
`Native.Incomplete()` stays true if any source is unknown, degraded or
unavailable. Unrecognized states become unknown. The diagnostic neither
collects these inputs nor upgrades them on a match. Preserve each gap in
downstream reports even if every other source is available.

The [synthetic FIFO](../../src/core/syswarden-core/observation/buffer_linux_amd64.go)
accepts a sequence number starting at one and a category only. It retains
256 pending samples and drains at most 32 per call. Callers must bound the
number of streams, retained batches and inspection frequency.

Use `DrainWithStatus` to read samples and their cumulative loss counters in
one critical section. The consumed count includes that batch. The remaining
queue length describes the same instant, even with multiple readers. Do
not add cumulative snapshots across batches. Later losses can still occur.

- A full queue rejects the new sample and advances the valid sequence.
  A duplicate, backward sequence or unknown category increments `Invalid`
  without moving the sequence.
- Report missing positions, producer-reported loss and local refusals
  separately. A producer drop can explain a missing position. Adding
  those counts would overstate loss.
- Loss, invalid input and saturation keep `Degraded` set for that stream.
  Closing clears pending samples, accounts for discards and freezes counters.
  A closed stream cannot provide current coverage.

The optional [fleet coverage page](FLEET_COVERAGE.md) can summarize
authorized assessments without running the diagnostic on a viewer read.
A missing assessment contributes to the missing peer count. It cannot
establish an observed native state or an enabled optional sensor.

## Check coverage during rollback review

For a [private rollback comparison](RESPONSE_INVESTIGATION.md#inspect-an-unresolved-network-rollback),
supply an independently authorized `LocalAssessment` at each inspection.
Use the same node, membership epoch and lookup second. Include verified
file interruptions in `Gaps`. The [coverage check](../../src/core/syswarden-core/observation/coverage_linux_amd64.go)
preserves each native state and applies file warnings before returning
the private result. No diagnostic runs during replay.

Leave the entire input empty when no report exists. This keeps all five
sources unknown and marks coverage missing. A stale report, a different
epoch or a change between lookups withholds the comparison. Even matching
prerequisites leave optional coverage reduced. The [synthetic tests](../../src/core/syswarden-core/observation/coverage_linux_amd64_test.go)
exercise default and deferred assessments. Neither establishes a network
effect or permits a sensor load.

## Apply file monitor warnings

After an [authorized scan audit](INTEGRITY_HISTORY_REVIEW.md#audit-every-scan),
call `history.FileCoverage(assessment)` while the read lease and grants
remain current. Resolve the assessment independently for the same node,
epoch and window. The assessment carries no journal identity. Check the
returned boolean before using either result. An invalid assessment or
a history without a complete audit releases no coverage.

| Recorded warning | Native source to downgrade if observed |
| --- | --- |
| Overflow, invalidation or scan only | Filesystem notifications |
| Stale or incomplete scan | Reconciliation |

The initial stale warning counts even when the file matched. A later
match cannot clear an earlier gap. The [projection tests](../../src/core/syswarden-core/observation/file_gaps_linux_amd64_test.go)
check that unknown, unavailable and degraded sources retain their states.
Logs, audit and filtering stay independent. The result retains
`not_requested` or `deferred` without inspecting the host. It cannot
establish current protection or authorize activation.

For an [approved replacement](INTEGRITY_BASELINES.md#verify-an-approved-replacement),
use `replacementAudit.FileCoverage(assessment)` with an independent
assessment for the same node, epoch and **combined** interval. The reader
combines warnings from both verified publications. An overflow before
replacement keeps observed notifications degraded even if the new
baseline matches. The mandatory startup warnings keep observed
reconciliation degraded for this interval. Changes to the returned
scan lists cannot clear those warnings. An absent review or invalid
assessment returns no coverage. This [synthetic regression](../../src/core/syswarden-core/integrity/replacement_linux_amd64_test.go)
does not enable a sensor or measure installed fallback performance.

### Check one live file scan

For an acknowledged [monitor call](INTEGRITY_RECONCILIATION.md#a-notification-arrives-during-capture),
use [Observation.FileCoverage](../../src/core/syswarden-core/integrity/scan_receipt_linux_amd64.go)
with independently checked start and end journal cursors and the local
assessment for the same node, epoch and recorded second. Use both cursors
even when two scans finished in the same second. The assessment source
and its association with the scan still require independent authentication.
An idle poll or an uncertain append returns no assessment.

The private receipt keeps the warnings from the acknowledged scan.
Editing the displayed fields cannot clear them. The check combines these
warnings with independently observed gaps. An empty assessment keeps
every native source unknown. A [live queue check](../../src/core/syswarden-core/integrity/scan_coverage_linux_amd64_test.go)
exhausts the local drain budget and verifies that replacing watches cannot
hide the gap. This check neither loads eBPF nor measures installed performance.

### Follow coverage through a retry

For a [retained interval](INTEGRITY_RECONCILIATION.md#retain-every-acknowledged-attempt),
call [ScanHistory.FileCoverage](../../src/core/syswarden-core/integrity/scan_assessment_linux_amd64.go)
with one `ScanAssessment` per attempt. Authenticate each start and end
cursor and its local report independently. For a missing report supply
both cursors and a zero `Local` value. A disputed cursor, epoch or time
withholds the entire result, including earlier rows.

Each row applies the file warnings from the beginning of the interval
through that attempt, including independent gaps. A missing row stays
unknown. Its acknowledged warnings still affect later observed sources.
Keep the rows together because log, audit and filtering states apply only
to their respective reports. The [retry test](../../src/core/syswarden-core/integrity/scan_assessment_linux_amd64_test.go)
exhausts the local notification processing budget before a canceled
comparison. A complete retry retains both warnings. This review runs no
probe and eBPF remains deferred.

### Carry warnings into a restarted monitor

After [verifying a signed continuation](INTEGRITY_RECONCILIATION.md#compare-after-a-replacement-restart),
use `RestartScans.FileCoverage` with one independently authenticated
`ScanAssessment` per new attempt. This view starts with the file warnings
from all prior signed publications under the replacement approval. The
first baseline and independent assessments from older intervals remain
separate. Each new assessment still requires its own cursor pair and
inspection second. Supply zero `Local` for a missing report and retain
that row as unknown.

The [restart test](../../src/core/syswarden-core/integrity/scan_restart_linux_amd64_test.go)
exhausts the local notification drain, commits that publication and starts
a new monitor. The new comparison succeeds while observed notifications
remain degraded. Omitting the publication with the warning or supplying
a stale assessment yields no coverage. This check exercises native
fallback without loading a sensor or measuring kernel queue capacity.

### Account for interruptions between monitor runs

After [checking all restart receipts](INTEGRITY_RECONCILIATION.md#compare-after-a-replacement-restart),
use [RestartScans.CoverageAcrossRestarts](../../src/core/syswarden-core/integrity/scan_restart_linux_amd64.go)
to include independently observed file interruptions between runs.
Supply one `RestartInterval` per signed restart, in order. Resolve both
checkpoint anchors independently. Put any known interruption before
that run's first attempt in `Before`. Retain each attempt's separate
`ScanAssessment`, including both cursors for an absent local report.

A later loss cannot change earlier rows. A missing first report remains
unknown and subsequent observed sources still reflect the interruption.
A disputed checkpoint or stale assessment withholds all rows. The
[continuity test](../../src/core/syswarden-core/integrity/scan_series_linux_amd64_test.go)
uses three signed restarts with a missing middle report. The resulting
native coverage remains reduced. No sensor is loaded and absence of an
independent warning cannot prove uninterrupted observation.

### Trace the source of a coverage warning

For a private [restart timeline](INTEGRITY_RECONCILIATION.md#distinguish-recurring-drift-from-a-new-change),
read three fields together. `RecordedGaps` collects signed file warnings
from the replacement generation through this attempt. `IndependentGaps`
collects the separately verified interruptions supplied for these restart
boundaries and local assessments. A warning can appear in both. These
are flags, so they cannot establish a count of lost events.

`Coverage` applies both sets of warnings to the current native report.
For example, an independently observed overflow can precede a signed
interruption during restart. If the local assessment is missing, its
source states stay unknown. Both warnings still affect a later observation.
Logs, audit and filtering retain their own reported states. A later
successful comparison clears neither warning.

The [synthetic timeline](../../src/core/syswarden-core/integrity/scan_timeline_linux_amd64_test.go)
checks this case across three restarts. The review runs offline, never
loads a sensor and confers no enforcement authority. Optional coverage
remains reduced even if no warning appears.

For [replay from committed publications](INTEGRITY_RECONCILIATION.md#recover-a-timeline-from-committed-publications),
recover the independent start and end checkpoints for each restart.
Bind every local report to the exact group cursors, node, epoch and
terminal second. If no report exists, supply an empty `Local` field
with the correct cursors. Keep any independent interruption in the
corresponding `RestartInterval.Before`. Never reconstruct an earlier
native status by inspecting the host today.

The [reopened history test](../../src/core/syswarden-core/integrity/retained_timeline_linux_amd64_test.go)
keeps a scan-only warning for an absent file and a signed overflow
during an interrupted scan. An independently reported invalidation
survives the missing assessment. The later file match still shows
degraded notifications and reconciliation. Changing an input at
custody release withholds the whole timeline.

### Locate a loss within one restart

Read `SinceRestart` beside the cumulative fields on each restart attempt.
It counts attempts and missing native reports from the first group of
this publication through the current group. It includes the independent
interruption immediately before this restart. A missing report counts
once and leaves the native sources unknown for that attempt. These counts
cannot measure how many events the kernel lost.

For example, after a previous queue overflow, a new native report may
show observed notifications for this restart while the generation still
shows degraded notifications. Retain both results. The startup warning
still affects reconciliation. The [interval test](../../src/core/syswarden-core/integrity/restart_coverage_linux_amd64_test.go)
checks that even matching capability and metadata reports leave eBPF
deferred and coverage reduced. This offline comparison performs no probe
or load and confers no enforcement authority.

### Compare coverage by baseline generation

If the native assessment changed across a replacement, use
[`CoverageByGeneration`](../../src/core/syswarden-core/integrity/replacement_linux_amd64.go)
with two independently authenticated `PublicationAssessment` values
in publication order. Bind each assessment to its full start and end
checkpoint anchors. Swapped inputs, a different epoch or a changed
checkpoint digest withhold both rows. The comparison checks the binding.
The caller still verifies the origin of each assessment.

An earlier overflow can degrade observed notifications in the first
row while the second retains its independently observed state. The
stale first scan in each generation degrades observed reconciliation
in both rows. Keep both rows with their respective `not_requested` or
`deferred` disposition. The second row alone cannot describe the whole
interval. No diagnostic runs and no sensor is activated by this review.

For an [incident spanning both approvals](INTEGRITY_HISTORY_REVIEW.md#follow-one-incident-across-a-replacement),
resolve both assessments with every joint grant. An assessment change,
a missing row or a mismatched checkpoint anchor withholds the entire
review. Each `Coverage` row retains reduced coverage, even with matched
capabilities and BTF metadata. An earlier invalidation can degrade only
that generation's notifications. Recheck independent log, audit and
filtering states for each interval. Optional eBPF remains deferred.

### Compare fallback coverage across restarts

After [replaying a replacement and its successors](INTEGRITY_RECONCILIATION.md#compare-after-a-replacement-restart),
use [`CoverageByPublication`](../../src/core/syswarden-core/integrity/replacement_linux_amd64.go)
when the available native sources changed between restarts. Supply one
independently authenticated assessment per publication in order, including
both approval publications. Check the returned boolean before using any
row. An omitted or disputed interval withholds the whole result.

Keep the rows in publication order even when the generation repeats.
The [restart test](../../src/core/syswarden-core/integrity/retained_linux_amd64_test.go)
preserves a simulated overflow, missing logs and degraded filtering in
one interval while a later watch reports observed notifications.
Each startup retains its stale warning. These private results describe
the reviewed intervals only. They establish no installed performance,
sensor isolation or removal evidence.

## Stop input before a final drain

For an orderly shutdown of a synthetic stream, stop the producer, deliver
its last loss report and call `Seal`. A copy of the buffer shares that
cutoff. The seal returns cumulative counters and prevents further offers
and loss reports. Producers still running after this point cannot rely on
these counters to measure late output.

Use a single `DrainInterval` reader until `Current.Pending` reaches zero.
Keep the final interval even for an empty queue. A full stream needs at most
eight batches of 32. Check for other consumers and saturation before using
the totals. Then call `Close`. Closing early still counts all discarded
samples and closing without a seal retains the previous behavior. Neither
operation establishes current sensor coverage.

### Account for a missing final sample

When the stopped producer can supply its last assigned sequence, call
`SealAt` with that inclusive position in place of `Seal`. Position zero
means the producer assigned no sequences. For example, if the last valid
offer was 3 and the producer stopped at 7, the next interval reports four
additional gaps even if there is nothing to drain. `LastSequence` stays 3.
The cutoff appears in `FinalSequence` with `FinalKnown` set. A full queue
refusal already advanced the position. Keep producer drops separate.

Check the returned boolean. A cutoff behind the last valid offer, a
conflicting cutoff, an earlier plain seal or a closed stream returns false
and leaves the stream unchanged. Reconcile the producer's report before
relying on a final count. Repeating the same cutoff before close is safe.
If the producer cannot supply a position, use `Seal` and leave trailing
loss unknown. Neither method authenticates the producer.

### Reconcile the producer's final loss total

If the stopped producer supplies both its last assigned position and its
cumulative drop count for this stream, use `SealWithLoss` instead. It records
both under one lock so a concurrent drain cannot see half of the report.
The count includes earlier `ReportLoss` increments. Keep the two signals
separate even when one can explain the other.

For example, the last interval ended at position 4 with three reported
drops. One further drop was reported before the producer stopped at 9 with
seven drops in total. With no more offers, `SealWithLoss(9, 7)` makes the
next interval show five new missing positions and four new producer drops.
Keep that interval even if the queue is empty.

Check the returned boolean. A decreasing count or position, conflicting
seal, previous sequence-only seal or closed stream leaves all counters
unchanged and returns false. Resolve the discrepancy with the producer.
Repeating the same pair before close cannot double count. `FinalLossKnown`
distinguishes a reported zero from an absent final total. A saturated
counter still gives only a lower bound. If a counter resets, start a
separate stream and leave the old stream's final loss unknown.

## Inspect losses between drains

Use `DrainInterval` for one logical subscription per synthetic stream.
It removes at most 32 samples and reports changes since the previous
interval, starting at stream creation. Copies share the same baseline.
`ConsumedElsewhere` counts samples taken by ordinary drains between
intervals. A second interval consumer would advance the same baseline.

Keep the interval even if it has no samples. It can contain new producer
drops, invalid offers, sequence gaps, full queue drops or the final discard
on close. Reporting time can differ from the affected event time. Never
sum producer drops with sequence gaps. Once counters saturate, differences
are lower bounds. A quiet interval cannot clear cumulative degradation.
Starting a new buffer starts a distinct stream and cannot close a prior gap.
These in-memory diagnostics cannot certify native sensor coverage.

## Monitor loss without taking samples

Use [`buffer.Monitor()`](../../src/core/syswarden-core/observation/monitor_linux_amd64.go)
for each independent observer. Call `Poll()` on that handle for cumulative
status and interval counts. The first call covers the stream since creation,
including an already closed stream. Later calls report changes since that
handle's last poll. Copies share a baseline. Create separate monitors for
readers that poll at different rates. Polling neither removes samples nor
advances the draining subscriber. All drained samples count as
`ConsumedElsewhere`. Drop the handle when finished.

Read `Current.Accounting()` alongside `Current.Degraded`.

| Accounting | Interpretation |
| --- | --- |
| `collecting` | Input remains open. A quiet interval cannot prove complete coverage. |
| `missing_final` | Input stopped without both final totals, or the monitor is unavailable. Check `FinalKnown` and `FinalLossKnown`. |
| `draining` | Both producer totals arrived and samples remain queued. |
| `reported` | Both totals arrived and the queue is empty. Check drops and discards even in this state. |
| `lower_bound` | A counter or sequence saturated. Inspect the final flags separately. |

For example, the producer can report three drops and the monitor can see
three missing positions. Keep both counts separate. A later close with
one pending sample adds a discard. The [monitor tests](../../src/core/syswarden-core/observation/monitor_linux_amd64_test.go)
exercise independent readers and concurrent drains using synthetic input.
No monitor loads a sensor or verifies native fallback.

### Compare queue loss with native fallback

Use `Monitor.PollCoverage` on a dedicated subscription. Independently
authorize the stream, node and epoch, then supply the inspection second
and `LocalAssessment`. The first accepted call binds the subscription
to that identity. A stale report, earlier inspection second, different
epoch or retired subscription returns no result and consumes no interval.
A missing assessment leaves native states unknown.

Use a separate monitor for ordinary polls. The first successful poll
reserves the polling method across all copies and queue replacements.
On an ordinary subscription, `PollCoverage` returns false. On a coverage
subscription, `Poll` returns the unavailable status, with `Closed` and
`Degraded` set and no final totals. This result says nothing about the
producer's actual shutdown. Neither mistake consumes a loss interval.
Return to the original polling method and keep the next report, including
any shutdown discards.

The [fallback test](../../src/core/syswarden-core/observation/coverage_linux_amd64_test.go)
keeps producer drops, sequence gaps and shutdown discards separate
from the native sources at inspection time. Even matching prerequisites
leave optional coverage reduced. The synthetic queue cannot establish
native continuity or authorize an eBPF load.

### Replace a queue without losing the last interval

Stop the old producer, report its final totals when available, drain
pending samples and close the old buffer. Select an independently
authorized replacement. While both buffers are still available in the
same process, call `next.ContinueMonitor(previous)`. Keep the returned
terminal interval with the old stream. Check the success flag before
using either result.

Only a closed source and a distinct open, unsealed target qualify.
A refusal advances no interval. Copies of the previous monitor share
one handoff and stay attached to the closed stream. An independent
monitor retains its own interval. If copies poll concurrently, keep all
their reports because a poll may have collected the last change first.

The new monitor's first poll accounts for activity since creation of the
replacement buffer, including early losses. Neither queue is drained by
the handoff. A subscription previously used for `PollCoverage` retains
its node, epoch and last inspection second across replacements. An older
inspection or a different enrollment cannot consume the first loss report.
Provide fresh native source states at each inspection. For a different
node or epoch, record the old terminal interval separately and start a
new subscription under independent authority.

Keep the two streams separate. Missing final totals, saturated
counters and shutdown discards belong to the old stream even if the
replacement begins with no loss. The [replacement tests](../../src/core/syswarden-core/observation/continuity_linux_amd64_test.go)
exercise all three outcomes. This handoff cannot recover counters after
process loss, authenticate either producer or close a coverage gap.

## Measurements and limits

One native Linux AMD64 development run used Go 1.26.12, two Go workers
and ten 250 ms benchmark samples per mode. The table gives medians.
The metadata run read the local kernel BTF without an enrolled reference.

| Operation | Time per operation | Heap bytes per operation |
| --- | ---: | ---: |
| Default assessment | 24.2 ns | 0 |
| Opt-in metadata assessment | 4.24 ms | 32,901 |
| Offer 32 synthetic samples and drain once | 281 ns | 512 |

Run from the repository root as an ordinary user. A skipped metadata
benchmark means the measurement is unavailable.

```sh
pkg=./src/core/syswarden-core/observation
GOMAXPROCS=2 go test -p=1 -count=1 -race "$pkg"
GOMAXPROCS=2 go test -p=1 -run '^$' -bench '^Benchmark(DisabledAssessment|MetadataAssessment|SyntheticQueue)$' \
  -count=10 -benchtime=250ms -benchmem "$pkg"
```

An isolated VM exercised an unprivileged process without sysfs, an
unprivileged process with read-only sysfs and a process with excess
capabilities. Check an independent file creation notification before and
after each run and compare thread capabilities. With metadata accessible,
exercise a lab comparison digest, a missing reference and a changed digest.
Each run preserved the watch and capabilities. Of 10,000 sequential offers
without draining, 256 arrived in order and 9,744 were refused. Three
separately reported producer drops left the sequence gap count at zero.

These measurements cover the diagnostic and a userspace model only.
Before revisiting activation, bind a reviewed artifact to each claimed
kernel and package profile in the [support matrix](SCOPE_AND_AUTHORITY.md).
Verify restricted and unsupported hosts, denied loads, real event loss,
detach, removal and reboot. Compare latency, CPU, memory and native source
continuity with and without the sensor under the same workload. Verify that
neither the program nor its loader can change policy. Record failures and
excluded cells explicitly under the [validation plan](VALIDATION_PLAN.md).
No installed performance or release acceptance follows from this evaluation.
