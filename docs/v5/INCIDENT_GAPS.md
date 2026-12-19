# Reviewing an incident when observations are missing

A collector is reachable. A file matches its approved baseline again.
An operator still has no acknowledgement for a response. These observations
answer different questions. Check each record against its own trusted
inputs before deciding what can be reported.

This Linux AMD64 development procedure uses the local component APIs and
the source-only reader. It adds no network endpoint or response action.
Keep the journal, approval records, access grants and private display pages
with their authorized custodians. Never supply one record as authority for
another. The exercises below are independent synthetic scenarios.

## Can I trust the latest file comparison?

An [interrupted monitoring test](../../src/core/syswarden-core/incident/integrity_signals_linux_amd64_test.go)
starts with a signed approval and an initial match. Repeated renames use
up the monitor's bounded notification drain. The next comparison is
cancelled. The restarted monitor observes a match and then a content change.

| Historical comparison | Changed files | Stale | Overflow | Invalidated | Scan only | Incomplete |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First match after restart | 0 | 2 | 1 | 1 | 1 | 1 |
| Subsequent drift | 1 | 2 | 1 | 1 | 1 | 1 |

The comparison describes one sequence. The signal counts cover the full
authenticated window, including later records and other approval digests.
Several signals can describe the same interruption. Do not add them to
estimate downtime. The test deliberately reaches the local processing
limit. It does not force the kernel to drop notifications.

Follow the [integrity review](INTEGRITY_REVIEW.md) with the original
approval, private file observations, journal anchors and authorized selection.
The verifier reconstructs each native integrity envelope at its original
cursor. Ambiguous source labels, unknown signal codes, noncanonical fields
or unbound references prevent display. A well-formed reference to another
baseline does not authenticate it. Only the selected comparison verifies
the file set against the independent approval. An attribution field alone
cannot identify a trusted package transaction.

## Did the writer finish recording the observation?

Use [incident recovery](RESPONSE_INCIDENT.md#investigate-a-lost-acknowledgement)
if the writer exited after an attempted append. Resolve the last acknowledged
head and its independently signed redacted capsule, the exact proposed
observation, the approved plan, the original authenticated journal and a
current peer selection. An operator cannot reconstruct the proposed
observation by trusting the disputed log itself.

| Diagnostic | What the reader verified | Next step |
| --- | --- | --- |
| `previous_only` | The complete anchored prefix ends at the expected head. The proposal is legal, but there are no following bytes. | Check the external effect independently before making any decision. |
| `proposed_present` | Exactly one following frame matches the independently retained proposal byte for byte. | Reconcile the protected head through the authorized recovery path. |
| No result | The append is partial or conflicting, the inputs are inconsistent, or authorization failed. | Preserve the original material and obtain a fresh independent review. |

All three outcomes leave the ledger untouched. They establish neither
durability after power loss nor whether an action changed the host.
A missing acknowledgement gives no permission to retry, truncate, approve
or roll back an action. The component tests exercise a writer process exit
for block, isolation and quarantine using synthetic records only.

## Which fleet observations remain usable?

[Coverage review](FLEET_COVERAGE.md) distinguishes a missing collector
report from a missing source assessment. Even a current report can carry an
older agent observation. The source contribution requires a present,
synchronized observation timestamp no later than collection and less than
90 seconds old. When one peer fails this check, its assessment becomes
missing. Other eligible peers still count. A change to the authorized
population or grant prevents the whole page from being returned.

The [fleet example](FLEET_TRIAGE.md) has four events in three groups.
Two high-severity receipts belong to the same L4 group. One is stale.
Use the private reader built in the [standalone procedure](FLEET_TRIAGE.md#run-the-standalone-reader)
with an independently supplied v2 grant and a fresh matching page.

```sh
"$build_dir/syswarden-triage" --trusted-fd=3 --coverage \
  --l4-l7 --severity=high --window=5m --stale-only \
  < page.json 3< grant.json
```

On the synthetic example's original clock this selects one event in one
group. Changing the window to `1m` excludes that older receipt. Both views
retain the missing collector report, the source counts and the unfiltered
number of stale receipts. A zero match count says nothing about current
enforcement or the absence of activity.

| Terminal | Standalone option | Meaning |
| --- | --- | --- |
| `t` | `--l4-l7` | Only present L4 or L7 classifications. |
| `s` | `--severity=high` | Cycle through critical, high, medium, low, informational, uncertain and all. |
| `w` | `--window=5m` | Cycle through 1m, 5m, 1h, 24h and all receipt times. |
| `r` | `--stale-only` | Show only entries explicitly marked stale. |
| `x` | Omit all filters | Restore the original selection if it still exists. |

Combine filters by intersection. Use each option once after the grant
descriptor and optional `--coverage` flag. The separate `--integrity`
mode accepts no event filter. Exact severity matches require a present
rating. `--severity=uncertain` includes partial, stale, unavailable, missing,
rejected and inapplicable ratings without promoting any to a confirmed level.

Time windows include the complete assessment second and the preceding
seconds needed to reach the selected duration. They use receipt time
relative to the authorized page cutoff, independent of the viewer clock.
An authorized replacement can move the cutoff. The viewer clock still
controls expiry. Filtering preserves authorized group order and receipt
order within each group. First and last times are recomputed from matching
receipts. If a filter hides the selected event, moving explicitly selects
a visible group. Resetting the filters cannot resurrect a removed event.

## Reproduce the checks

Run from the repository root with the project Go toolchain. The fixtures
use temporary directories and private test grants. They require no live
collector, service or firewall change.

```sh
GOMAXPROCS=2 go test -race -p=1 -count=1 \
  ./src/core/syswarden-core/alertview ./src/core/syswarden-core/incident \
  ./src/core/syswarden-core/integrity ./src/core/syswarden-core/response \
  ./src/core/syswarden-tui/pkg/investigation \
  ./src/core/syswarden-tui/cmd/syswarden-triage
GOMAXPROCS=2 go test -p=1 -run '^$' -bench '^BenchmarkTriageCoverageFilters$' \
  -benchtime=2400x -benchmem ./src/core/syswarden-tui/pkg/investigation
```

The benchmark uses 1,024 cached events in one or many groups at three
terminal sizes. It measures keyboard handling through line construction.
Network acquisition, decoding, terminal drawing and sustained workloads
need separate measurements.

## Remaining acceptance

| Issue | Component result | Outstanding work |
| --- | --- | --- |
| #225 | Verify integrity events at their original positions in the signed journal. | Storage interruption, retention and capacity trials. |
| #226 | Check baseline decision envelopes and keep the original file approval through restart. | Installed approval lifecycle and key rotation. |
| #227 | Retain notification loss, invalidation and incomplete scans through match and drift. | Kernel overflow, installed scan budgets and native package activity. |
| #228 | Bind comparison and response review to their authorized incident inputs. | Correlate live sources and verify installed consumer agreement. |
| #229 | Suppress source counts from stale or uncertain agent observations. | Native sensor capability and loss tests. Optional eBPF remains deferred. |
| #231 | Diagnose interrupted appends for three signed playbooks under current authority. | Prove native effects, preserved access, rollback and power-loss recovery. |
| #233 | Recheck peer membership, pins and inputs after the last lookup. | Live mutual authentication, partitions and key rotation. |
| #234 | Preserve keyboard focus across filtering, resize and authorized refresh. | Installed accessibility and end-to-end latency trials. |
| #255 | Share receipt windows, stale and severity filters across both readers. | Live ingestion, broader taxonomy and eight-hour workload. |
| #315 | Keep missing assessments and collector gaps distinct in the authorized aggregate. | Service, browser, roles and capacity validation. |
