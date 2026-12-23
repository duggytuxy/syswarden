# Compare receipt times across fleet groups

Press `i` in [fleet triage](FLEET_TRIAGE.md) to see which observations
arrived between two receipts in the same group. The Linux AMD64 development
reader sorts the visible receipts by UTC time, newest first. Collectors may
deliver events late or together. This order cannot establish when activity
occurred, whether observations are related or whether a control is active.

## Follow a stale receipt

The [synthetic page](../../src/core/syswarden-core/alertview/testdata/triage-coverage.json)
has four receipts, two peers and one collector gap. Its
[expected rows](../../src/core/syswarden-core/alertview/testdata/triage-timeline.json)
show two L4 observations in group 1. Three receipts have the same timestamp.
Their order follows the original authorized page, even across groups.

| # | Received at (UTC) | Receipt | Group | Event | Layer | Severity |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 1 | 2026-01-01T00:00:01Z | present | 1 | 1 | L4 | high |
| 2 | 2026-01-01T00:00:01Z | present | 2 | 1 | L2 | unavailable |
| 3 | 2026-01-01T00:00:01Z | present | 3 | 1 | L7 | partial/critical |
| 4 | 2025-12-31T23:59:02Z | stale | 1 | 2 | L4 | high |

1. Press `i`, then End to select row 4. Enter opens event 2 in group 1.
   The group contains one stale receipt. Both observations have an exact
   high rating. Esc returns to row 4.
2. Press `w` to apply the one-minute window. The selected receipt falls
   in the excluded cutoff second. The selection stays hidden. Press `f`
   to [check exclusions](FLEET_ALERT_SUMMARY.md#explain-an-empty-selection),
   then Esc. The gap and the deferred source assessment remain visible.
3. Press `w` again for five minutes. The same receipt regains focus.
   Press `r` to keep only stale receipts. It is now row 1, group 1,
   event 1. Its receipt time and rating are unchanged.
4. Press `x` to clear the filters. Home selects the newest receipt.
   Down and Up, or `j` and `k`, move between visible receipts. Esc or
   `i` returns to the group list.

Group and event numbers belong to the current filtered view. A refresh
rebuilds the ordering and follows the exact event key when it survives.
Moving while a selection is hidden replaces it. If the event leaves the
page, the reader closes its expanded view. A rejected or expired replacement
clears the page. Invalidate the view immediately on revocation or disconnect.

## Read a private page from the command line

Follow the [private descriptor requirements](FLEET_TRIAGE.md#run-the-standalone-reader).
For a current v2 page with its own grant, use the following command.

```sh
"$build_dir/syswarden-triage" --trusted-fd=3 --coverage --timeline \
  --window=5m --layer=L4 --severity=high --stale-only \
  < "${PRIVATE_PAGE:?}" 3< "${PRIVATE_GRANT:?}"
```

Omit `--coverage` for v1 and use a v1 grant. Both versions show every
matching receipt up to the page limit of 1,024. Only v2 includes source
assessments. The example above selects the last row of the synthetic
table under the fixture clock. The fixture itself has expired. Use the
tests below to replay it without adjusting system time.

## Authorize a private dashboard read

The [timeline reader](../../src/core/syswarden-core/alertview/timeline_linux_amd64.go)
returns individual times and qualified values, including partial ratings.
Require explicit `AllowTimeline` in a `TimelineGrant` alongside the complete
v2 coverage and grouping permissions. Resolve the viewer and exact
[filter query](FLEET_ALERT_SUMMARY.md#authorize-a-filtered-aggregate)
independently under one read lease. Leave `SeverityGaps` false. The empty
query discloses all receipts and needs its own approval. Aggregate grants
alone cannot authorize this detail.

`ReadReceiptTimeline` checks the grant twice and verifies the entire
selection, including excluded observations. The result retains peer gaps,
source coverage and the exclusive page deadline even with no matches.
It omits event and bucket keys, node identifiers and hidden receipt rows.
Keep the result private. Discard it by `Until` or on loss of rights,
whichever comes first. The reader supplies no export, response or
cross-page lookup authority.

## Reproduce the component checks

```sh
GOMAXPROCS=1 go test -mod=readonly -p=1 -count=1 -run '^Test(TriageTimeline|TimelineContext|PinnedContext|PinnedFiltered|AlertPanelFiltered|ReceiptWindow|VisibleReceiptWindow|ReadReceiptContext|ObservationContext|RepeatedGroup)' \
  ./src/core/syswarden-core/contracts/v5 \
  ./src/core/syswarden-core/internal/fleetconsole \
  ./src/core/syswarden-core/alertview \
  ./src/core/syswarden-tui/pkg/investigation \
  ./src/core/syswarden-tui/cmd/syswarden-triage
```

These checks use synthetic inputs and fixed clocks. Live ingestion,
installed terminal accessibility, authenticated dashboard delivery,
revocation across sessions, sustained load and native release IVV remain open.

## Move between stale receipts

In the keyboard timeline press `]` for the next visible stale receipt
and `[` for the previous one. These keys follow display order, newest
receipt first. They leave the filters and visible population unchanged.
They never wrap. A stale rating alone does not qualify.

If a filter hides the current receipt, start from the first or last
visible stale receipt in the chosen direction. With no match the hidden
selection survives until you clear the filter. Enter opens the selected
event. Escape returns without changing its group. An expired or revoked
page loses its entire selection, including cached positions. The separate
[local feed](ALERT_NAVIGATION.md) has no historical navigation.

## Page through the filtered timeline

After rendering the timeline, send `pgdown` or `pgup` to the keyboard
view to move by one screen of complete receipts. A narrow display uses
two lines per receipt. A wide display uses one. At either end the selection
stays within the current page. Paging never requests another fleet snapshot.

A filter change clears the old page size. Redraw before paging. When a
filter hides the previous focus, the first move selects the first or last
visible receipt in that direction. Reaching expiry or receiving a revocation
invalidates both the selection and the stored page size.

## Compare receipts across groups

In the keyboard timeline press Enter, then `b` or `n` to visit the previous
or next matching receipt while keeping its group expanded. The heading
shows the current position in the filtered timeline, newest first. Moving
past either end keeps the current receipt. Equal timestamps preserve the
authorized page order. Up and Down continue to move within a group.
Esc returns to the timeline with the same receipt selected.

A summary or hidden selection cannot be moved with these detail keys.
Expiry removes the page even during navigation. This keyboard behavior
belongs to the view component. The standalone text reader still emits a
single historical report. Neither view changes policy or executes a response.

## Compare a group with nearby arrivals

The terminal compares receipts already disclosed to the authorized reader.
The browser tab has a separate [permission](FLEET_CONSOLE.md#review-observations-in-context).
From a group or the timeline, press Enter, then `c` to open **Observation
and context**. The first and last receipt bound the visible group. Read
the counts of other groups' receipts as follows.

* **Inside** counts arrivals strictly after the first and before the last.
* **Tied** counts arrivals at either boundary. A one-instant group has
  one boundary and no interior. Multiple arrivals at that instant count
  individually. Members of the focused group never count as other arrivals.

In the four-receipt example, group 1 has two boundary ties and no interior
arrivals. Press `4` to select L4 only. Both other groups disappear and
the two counts drop to zero. Page-wide source coverage stays visible.
A hidden selection shows no context. Reset with `x` to follow the same
receipt if it still exists. In timeline context, `b` and `n` move between
visible receipts. Press `c` or Esc to return to detail.

Windows may overlap and their counts cannot be added to measure a fleet.
Equal times provide no order and overlap does not establish a shared cause.

## Follow one group in context

For the example above, start at the newest receipt in group 1 and open
context. Down or `j` moves directly to its stale receipt at 23:59:02 UTC,
skipping the other two groups. Up or `k` returns to the newer one. The
selected time includes fractional seconds when present. Equal times keep
page order. Movement stops at the first and last visible receipts.
Home selects the newest visible receipt in this group. End selects the
oldest. When the times are equal, Home selects the first entry in page
order and End selects the last. Neither key reveals a hidden selection.

**Instants** counts distinct timestamps in the visible group. **Peak**
counts the largest number of receipts sharing any one of those times.
In the sample above group 1 has two distinct times and a peak of one.
These values follow the same [counting rules](FLEET_ALERT_VIEW.md#compare-a-filtered-timeline-under-one-lease)
as the dashboard.

The context view orders each group by receipt time even if its event
numbers run in the opposite direction. Expanded event detail keeps page
order. Use `b` and `n` from timeline context to move across groups.
A filter that hides the selected receipt disables movement in context
until you restore a visible selection. Expiry clears the whole view.
