# Standalone resource and recovery budgets

WP01 proposal for #223. The 10 percent rule and the event-to-rule exception
come from the [historical contract](../../scripts/ci/performance_contract_v4.10.0.json)
and [gate](../../scripts/ci/performance_gate.py). Other numerical limits here
are engineering targets for review. No measurements or release verdict are
implied. Retain historical decisions on their original inputs.

## Comparison design

Use the qualified v4.10.0 baseline as the entry record. For a current product
comparison pin the [v4.10.4 publication record](../releases/v4.10.4/README.md#exact-identities).
The signed tag points at publication commit
`c4bb1f7fdf48fd80652b6870af5babda0b16ad6e`. Bind the independently verified
signed assets to tested product commit `0e966d409b6b9d19116597edee1feafad0c83688`.
Compare the full package with the matching full candidate.
Measure the new base package separately against absolute budgets. Until it
has an accepted same-identity reference, mark relative evidence unavailable.
A full-to-base diagnostic comparison cannot establish a relative pass.

- Use a standalone Linux AMD64 guest with two vCPUs, 2 GiB memory, no swap
  and local SSD-backed storage. Record the physical CPU, virtual allocation,
  image, filesystem, cache state, clock resolution, contention, kernel,
  policy, fixtures, dependencies and tool digests. No additional spending.
- Use three independent paired campaigns per tested profile and identity,
  alternating which side runs first. Restore the same clean snapshot before
  each side. Keep the same pinned local dependencies, configuration, inputs
  and verification probes. Record missing or incompatible probes as gaps.
  Keep per-campaign observations, extrema, pooled median and nearest-rank
  p95. Do not pool distributions, machines, variants or releases together.
- Follow the [native probe semantics](../../scripts/ci/native_performance_adapter.py).
  Measure install from the start of the native transaction through its
  completion with dependencies staged. Verify activation separately. Measure
  startup until verified readiness. Bind the on-disk core executable and
  compressed package byte sizes to their exact digests.
- For each idle observation settle for 30 seconds, then sample the same
  verified process for 60 seconds with no offered events. Take final RSS.
  For each loaded observation replay 1,000 uniquely tagged synthetic WAAP
  events from a pinned local fixture without pacing. Measure to last confirmed
  admission. The historical batch token checks only the total. Independently
  compare the emitted and admitted sets of unique event identifiers and
  require exactly one match per event. A duplicate cannot replace a missing
  observation. Without this additional check record the gap. Use the change
  in process read plus write bytes divided by admissions. CPU is 100 times
  process CPU seconds divided by elapsed seconds, so one saturated core is
  100 percent. Separately record whole-service and helper peaks.
- Match one source event to one verified rule by unique token on the same
  clock. Time the isolated nftables transaction from application through
  verified commit. Require owned cleanup and intact unrelated controls.
  Run only in an isolated native lab. Refuse ambiguous matches, restarts,
  reused dynamic evidence, missing observations and nonpositive durations.

## Standalone limits

Each row gives observations **per side per campaign**. Three observations
in total make p95 the maximum. Thirty make it the 29th sorted observation.

| Metric | Unit | Samples | Candidate limit |
| --- | --- | --- | --- |
| `idle_cpu_percent` | percent | 10 | p95 <= 5 |
| `loaded_cpu_percent` | percent | 10 | p95 <= 150 |
| `rss_bytes` | bytes | 10 | p95 <= 268435456 |
| `startup_milliseconds` | milliseconds | 10 | p95 <= 5000 |
| `install_milliseconds` | milliseconds | 1 | p95 <= 120000 |
| `event_to_rule_milliseconds` | milliseconds | 10 | median <= 10 and p95 <= 20 |
| `waap_events_per_second` | events_per_second | 10 | median >= 100 |
| `nft_transaction_milliseconds` | milliseconds | 10 | p95 <= 250 |
| `disk_io_bytes_per_event` | bytes | 10 | p95 <= 65536 |
| `binary_bytes` | bytes | 1 | p95 <= 134217728 |
| `package_bytes` | bytes | 1 | p95 <= 268435456 |

The loaded CPU ceiling leaves half a core for other work. Limit peak
whole-service RSS to 512 MiB during the run, including helpers. Account for
the rest of the guest separately. Do not substitute idle RSS for peak usage.
At the throughput floor a 1,000-event batch takes ten seconds. Report maximum
latency and individual slow events even when percentile targets hold.

## Decision rule

1. Flag any absolute limit breach independently. For event-to-rule latency
   only the approved median and p95 decide. Still record its relative change.
2. For every other metric flag a stable regression when the pooled adverse
   median change is **strictly greater than 10 percent** and at least two
   of the three paired campaigns exceed that boundary. Higher throughput is
   better. Compare by cross multiplication without rounding. A positive
   adverse change from zero counts as a regression. Exactly 10 percent does
   not exceed the threshold. This preview uses exact decimal input. For
   example, 1.0 to 1.1 is exactly 10 percent. Binary floating-point rounding
   can give a different historical result. Never rewrite that verdict.
3. Record timer granularity, CPU tick and I/O counter resolution per run.
   For readings within one quantum of zero report the absolute change and
   measurement floor. If varying the observations by one quantum could change
   the verdict, require a repeat with greater precision or record inconclusive
   evidence. Preserve the original result. Do not discard outliers or grant
   automatic waivers. Retain failed runs and their explanation.

## Endurance and recovery

- For TUI and alert viewing run eight hours at 100 admitted events/s using
  synthetic input. Exercise one cached key-to-frame action per second,
  alternate filters and selections, resize every minute, and separately test
  a 60-second double-rate burst and unavailable source. Require p95 <= 50 ms
  in each phase, a viewer RSS peak <= 128 MiB and at most 4,096 pending events
  or 8 MiB per viewer, whichever comes first. Expose gaps and re-query on
  overflow. Record ingestion, external latency and degraded coverage separately.
- For the local [journal](JOURNAL_STORAGE.md) retain the 8 MiB and 1,024-frame
  limits per segment, whichever binds first. Propose 512 MiB total, including
  at most 60 segments (one active), 24 MiB for indexes and checkpoints and
  8 MiB reserved for loss and recovery records. Count allocated bytes and
  temporary copies. Bound the writer queue to 512 frames or 8 MiB. Check both
  limits before enqueueing. Never assume all maximum frames fit.
- Exercise rotation with 100 one-KiB frames/s for 15 minutes, including more
  than one full inventory of segments. Retain the newest 15 minutes **or**
  the capacity bound, whichever is smaller, for disposable observations.
  Publish the actual interval and gaps. Retire only checkpointed, eligible
  segments. If mandatory evidence cannot be archived under its own policy,
  refuse new dependent mutations before commit. Never evict required evidence.
- Inject full storage, torn tails and power interruption before and after
  sync, checkpoint and rotation. Require zero loss of acknowledged mandatory
  records. Detect unacknowledged gaps explicitly. Recover a valid bounded
  journal within 60 seconds of service start and verify independent enforcement
  and administrator access within 600 seconds of reboot. On corruption or
  uncertain lineage retain the bytes, deny dependent writes and report
  incomplete recovery. A safe refusal does not meet a recovery time target.

See [console workload and recovery](FLEET_WORKLOAD.md) for independent fleet,
browser and generator measurements. The [IVV plan](VALIDATION_PLAN.md)
selects actual runs and records exclusions.

## Reproduce the arithmetic

```sh
python3 -B scripts/ci/v5_acceptance.py
python3 -B scripts/ci/v5_acceptance.py --matrix
python3 -B -m unittest discover -s scripts/ci -p 'v5_acceptance_test.py'
```

For an optional arithmetic preview pipe a UTF-8 JSON array of three pairs to
`python3 -B scripts/ci/v5_acceptance.py --samples`. Each pair has exactly
`baseline` and `candidate` objects. Each object maps the eleven names above
to arrays of plain numbers with up to six decimal places. Use integer binary,
package and RSS byte counts. Zero is meaningful only for CPU and disk I/O.
Limit input to 64 KiB. Keep original precision and signed evidence separately.
Exit 0 means no arithmetic flag, 1 requires review and 2 indicates invalid
input or contract drift. The calculator checks table consistency and numeric
limits only. It cannot prove provenance, independence, measurement precision,
whole-service peaks, recovery, capacity or release acceptance.

## Check measurement precision

Use the same three paired campaigns as for `--samples`. In private JSON,
provide exactly two fields. Put the original pairs in `campaigns`. For
`quanta`, supply three objects in the same order, each with a `baseline`
and a `candidate` object. Each side gives one number per metric in the
table above. Use the measured increment in the metric's own unit. When
individual readings have different precision, use their largest increment
for that side of the pair. Keep the underlying calibration separately.

- Use zero only for the two exact file lengths, `binary_bytes` and
  `package_bytes`. Give a positive integral step in bytes for RSS.
- For other metrics use positive plain decimals with at most six fractional
  places. For example, a clock step of one microsecond is `0.001` in a
  milliseconds column. Never round missing precision to zero.
- Keep the entire input within 64 KiB. Preserve the private measurements,
  including failed attempts. This preview cannot verify collection or
  provenance.

```bash
python3 -B scripts/ci/v5_acceptance.py --precision < "${PAIRED_MEASUREMENTS:?}"
```

The preview retains the original failures in `requires_review`. It
repeats the calculations at both ends of a one-increment interval per
reading, bounded below by zero. A lower candidate throughput is adverse.
For every other metric a higher candidate reading is adverse. The baseline
moves in the opposite direction. These extremes bound the median,
nearest-rank percentile and the campaign vote. A change to any reason
appears in `repeat_for_precision`, even if another reason still fails.

For example, medians of 10 and 11 with increments of 0.001 give an exact
10 percent increase for loaded CPU. The observed value alone clears the
relative threshold. The adverse values 9.999 and 11.001 cross it. Repeat
with greater precision or record uncertainty. Do not waive a failure.

Read the minimum, maximum, median, p95 and signed median difference in
native units. Exact rational strings avoid rounding. For each campaign
`near_zero` counts observations at or below its increment. Exit 1 requires
review or a repeat. Exit 2 indicates invalid input. Exit 0 means only that
the supplied numbers cleared this preview.

## Compare WAAP admissions with emitted events

A workload that admits one event twice and drops another can still report
1,000 admissions. Capture identifiers at the producer and at the admission
boundary independently. Keep the two original streams private. Preserve
failures, timing data and the process identity check for each load window.

For the three paired campaigns prepare a private UTF-8 JSON Lines stream.
End every line with LF and limit each line, including LF, to 64 KiB.

1. Write the single-line `--precision` input first. Record the three load
   metrics to six decimal places, rounding ties to even. Never round the
   underlying counters.
2. Run baseline first in campaigns 1 and 3, candidate first in campaign 2.
   Within each side, write iterations 1 through 10 in order. Each iteration
   contributes two lines, the producer record followed by the admission
   record. This gives 121 lines including the measurement document.
3. Both records have a `source` field containing the approved 40-character
   lowercase Git commit ID and a `sample` field such as `1:baseline:1` or
   `2:candidate:10`. The only other producer field is `emitted`. The
   admission record adds `admitted`, `elapsed_ns`, `cpu_ns` and `io_bytes`.
   Use positive monotonic elapsed nanoseconds and nonnegative process CPU
   nanoseconds and combined read and write byte deltas, all integers below
   2 to the power 63. Keep the same process throughout the window.
4. The `emitted` and `admitted` fields are arrays of 1,000 identifiers,
   each encoded as 32 lowercase hexadecimal characters. Give every emitted
   event a fresh identifier across all six runs. Keep arrival order and
   duplicates intact. The comparison allows reordered admissions within a
   sample. Missing, extra, repeated or substituted events invalidate it.

Have a reviewer bind the complete stream digest and the two product commits
to the selected profile, exact packages, probes, machine and campaign
records. Supply those approved values separately from the stream.

```bash
python3 -B scripts/ci/v5_acceptance.py --waap-events \
  "${BASELINE_COMMIT:?}" "${CANDIDATE_COMMIT:?}" "${STREAM_SHA256:?}" \
  < "${PRIVATE_CAMPAIGNS:?}"
```

The preview recalculates events per second, loaded CPU percent and I/O bytes
per admission for each sample. It checks the original rounded observations
and reruns the decision rule with exact counter ratios in `counter_review`.
It also checks the measurement increments against the exact ratios.
The repeat list retains flags from both the original and exact readings.
A disagreement with a supplied reading is invalid input (exit 2). Any
budget flag or precision uncertainty requires review (exit 1). The output
omits individual identifiers. An exit of 0 establishes consistency only.
A matching digest cannot authenticate the collector or detect fabrication.
Use the [IVV plan](VALIDATION_PLAN.md) to review those limitations.
