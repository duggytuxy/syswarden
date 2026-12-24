# Which sources were visible when these alerts were reviewed?

A fleet can have a current collector report for a peer without enough
evidence to describe its native sources. An empty alert list cannot
distinguish a quiet peer from a missing observation. The private v2
[triage page](FLEET_TRIAGE.md) shows those distinctions alongside the
same historical events and groups as v1.

This is a Linux AMD64 development reader. It starts no collector, listener,
dashboard service or kernel program. Optional eBPF activation remains
[deferred](OPTIONAL_OBSERVATION.md). No view can authorize a policy change.

## Read the counts

In the [synthetic example](../../src/core/syswarden-core/alertview/testdata/triage-coverage.json)
one of two peers supplied a usable assessment. The other has no selected
collector report. Four distinct events still appear on the page.

```text
Historical coverage by peer | eBPF: reduced coverage | Reporting 1/2
Assessments | Missing 1 | Not requested 0 | Deferred 1
Source           Observed  Degraded  Unavailable  Unknown
Logs                    1         0            0        0
Audit                   0         1            0        0
Notifications           0         0            1        0
Reconciliation          1         0            0        0
Filtering               0         0            0        1
```

| Indicator | Interpretation at delivery |
| --- | --- |
| Peers and Gaps | All selected peers and those without a current collector report. A current report can describe an unreachable peer. |
| Reporting | Peers with a usable assessment divided by all selected peers. Each source row totals the numerator. |
| Missing | Peers without usable assessments, including all collector gaps. Do not add this count to Gaps. |
| Not requested | The optional diagnostic was not requested. Native observations remain independent. |
| Deferred | The optional diagnostic ran without enabling a sensor, even if its prerequisites matched. |
| Unknown | A reporting peer supplied no usable state for this source. With no reporting peers the table contains zeros and the optional status is unknown. |

In this example notifications are unavailable while reconciliation was
observed. Filtering is unknown. The page cannot establish whether a packet
was blocked. Each source counts peers independently. Summing rows would
count the same peer multiple times. Filtering to L4/L7, expanding a group
or selecting an event never changes the population.

## Supply an authorized assessment

1. Obtain the exact selected fleet, ordered peer refresh and approved
   event pins described in [the page procedure](FLEET_TRIAGE.md#produce-a-private-page).
   Resolve a separate disclosure right for the aggregate and the exact
   population. Even a small aggregate can reveal an individual peer's
   state. Do not authorize a selection if that inference is forbidden.
2. The protected resolver supplies a
   [`CoverageGrant`](../../src/core/syswarden-core/alertview/coverage_linux_amd64.go)
   on both sides of the read. Every entry must match the corresponding
   cluster, node and epoch. Supply an explicit missing record containing
   only that identity and `Missing=true` when no assessment is authorized
   for inclusion in the approved aggregate. If the grant itself is denied
   or uncertain, withhold the entire page.
3. For each supplied assessment, independently authenticate its source,
   capture time, expiration and binding to the exact collector selection,
   including the snapshot digest. The collector signature covers the
   selected snapshot. It cannot authenticate a separate assessment by
   itself. Maintain the lease over immutable inputs through delivery.
   Use [the observation result](../../src/core/syswarden-core/observation/coverage_linux_amd64.go)
   from the same authorized window. Never infer a native state from
   optional prerequisites or generate a new inspection on a viewer read.
4. Call `ReadCoverageTriage`. Capture must precede or equal collection.
   Collection must be before assessment expiry and no later than the
   fleet cutoff. An assessment lasts at most 90 seconds. Missing, cached,
   unreachable and expired inputs cannot increase Reporting. Independently
   require a present, synchronized agent observation no later than collection.
   Its own 90-second deadline also bounds disclosure. Count a missing,
   uncertain, future or expired observation under Missing without inventing
   a collector gap. Recheck all mutable inputs after the last peer lookup.
   See the [operator example](INCIDENT_GAPS.md#which-fleet-observations-remain-usable).
   A mismatched
   identity, changed grant, unsupported diagnostic state or ambiguous
   record prevents disclosure. Included deadlines can only shorten the
   page lifetime. A fractional final second is never rounded up.
5. Bind the exact private page digest, scope, selection and revision to
   the intended recipient. Increase the revision on replacement. Recheck
   permissions before each delivery and invalidate immediately on revocation.
   The [wire format](../../src/core/syswarden-core/contracts/v5/triage_coverage.go)
   carries totals only for coverage. It omits per-peer diagnostics,
   capabilities and kernel metadata. Treat the event references, page,
   grant and rendered text as sensitive.

## Use the two readers

The [terminal view](../../src/core/syswarden-tui/pkg/investigation/triage.go)
uses `ReplaceCoverage` for v2. Navigation and expiry checks also apply when
the page is empty or the active filter hides every event.

The [standalone reader](../../src/core/syswarden-tui/cmd/syswarden-triage/main_linux_amd64.go)
requires an explicit coverage flag and a separate v2 grant. Build it and
prepare private descriptors as in [the standalone procedure](FLEET_TRIAGE.md#run-the-standalone-reader).
A trusted launcher must authenticate and authorize each input pair.
Choose one command per delivery.

```sh
"$build_dir/syswarden-triage" --trusted-fd=3 --coverage \
  3<grant-v2.json <page-v2.json
"$build_dir/syswarden-triage" --trusted-fd=3 --coverage --l4-l7 \
  3<grant-v2.json <page-v2.json
```

| Reader mode | Required grant schema | Required page schema |
| --- | --- | --- |
| Original | `syswarden.triage-grant.v1` | `syswarden.fleet-triage.v1` |
| With `--coverage` | `syswarden.triage-grant.v2` | `syswarden.fleet-triage.v2` |

Both use the same ordered grant fields and private descriptor restrictions.
The v2 page appends a mandatory `Coverage` object after `Events`. The two
versions have separate decoders. Do not change a schema label to convert
a page. Regenerate it under the intended authorization. The fixture has
expired and is only suitable for fixed-clock tests.

## Reproduce the checks

Run as an ordinary account using the repository toolchain. The assessment
tests include a read-only prerequisite check. No extra privileges are needed.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race -run '^Test(Triage|Assessment|Buffer)' \
  ./src/core/syswarden-core/observation \
  ./src/core/syswarden-core/contracts/v5 \
  ./src/core/syswarden-core/peerread \
  ./src/core/syswarden-core/alertview \
  ./src/core/syswarden-tui/pkg/investigation \
  ./src/core/syswarden-tui/cmd/syswarden-triage
GOMAXPROCS=2 go test -p=1 -run '^$' -bench '^BenchmarkTriageCoverageNavigation$' \
  -benchtime=4000x ./src/core/syswarden-tui/pkg/investigation
```

The population test selects 500 synthetic peers. Four are reachable with
usable assessments, one has a current unreachable report and 495 lack
reports. Expect 495 collector gaps, 496 missing assessments and four
entries per source. A separate benchmark measures cached navigation from
a key to rendered lines with 1,024 events in one or many groups. It
excludes acquisition, transport, decoding and terminal I/O.

## Remaining acceptance

| Issue | Component checks | Outstanding work |
| --- | --- | --- |
| [#224](https://github.com/duggytuxy/syswarden/issues/224) | Shared example, exact version boundaries, canonical counts and invalid input | Other schema migrations and installed consumer parity |
| [#229](https://github.com/duggytuxy/syswarden/issues/229) | Independent native gaps and reduced optional coverage even on matching prerequisites | Native program review, load, loss, resource and removal evidence before enabling a sensor |
| [#234](https://github.com/duggytuxy/syswarden/issues/234) | Keyboard selection, filters, expiry and 80x24, 120x40 and 180x60 layouts | Accessibility review, installed use and sustained workload |
| [#255](https://github.com/duggytuxy/syswarden/issues/255) | Identical historical source counts and event filters in text and terminal views | Live acquisition, taxonomy, end-to-end delay and eight-hour mixed workload |
| [#315](https://github.com/duggytuxy/syswarden/issues/315) | Independent authorization, revocation, snapshot binding and 500-peer selection | Deployed identity and role checks, service, browser and capacity validation |

These are component results. Release IVV remains open.

## Count receipt ages on a verified page

The [v2 reader](../../src/core/syswarden-core/contracts/v5/receipt_window.go)
accepts one selection bit per receipt in the original event order. It
rejects an absent mask, a length mismatch and malformed records, including
records outside the selection. A valid empty selection returns zero counts.
The page schema, signed bytes and original expiry stay unchanged.

Subtract the receipt UTC second from the assessment UTC second. The five
disjoint bands begin at 0, 60, 300, 3600 and 86400 seconds. The receipt at
exactly 60 seconds belongs to the second band, even if its timestamp
contains a fraction. The first band matches the one-minute filter.
A stale receipt contributes once to the total and once to its stale subset.
Keep the original receipt quality. Age alone cannot establish that an
observation is stale, a source is down or protection has failed.
