# Review historical alerts across a fleet

For a [layer and severity summary](FLEET_ALERT_SUMMARY.md#summarize-the-visible-alerts),
press *o* or pass the optional summary flag to the source reader. The
summary counts each visible receipt and leaves peer coverage unchanged.
If fewer observations appear than expected, press `f` or pass
`--explain-filters` to [review exclusions by layer](FLEET_ALERT_SUMMARY.md#explain-an-empty-selection).
The table counts receipts on the authorized page. Collection gaps remain
visible even when every receipt is hidden.

A sensor can send several observations while a collector is unreachable.
A file of alerts alone cannot tell an operator whether protection is working.
This development reader for Linux AMD64 keeps the available observations,
the coverage of collector reports and the limits of the selection visible.
It has no response controls or network client.

The [source coverage view](FLEET_COVERAGE.md) requires its own v2 page
and grant. The v1 example below remains valid without source disclosure.

Press `i` to [compare receipt times across groups](FLEET_RECEIPT_TIMELINE.md).
Enter opens the selected receipt in its group. Esc returns to the timeline.

The standalone reader also supports a [private integrity comparison](INTEGRITY_PAGE.md#run-the-standalone-reader)
with its own input and grant. It cannot combine that mode with a fleet
selection or any event filter.

## Follow one observation

The [synthetic page](../../src/core/syswarden-core/alertview/testdata/triage.json)
contains two peers. One has a signed collector report and the other has no
selected report. A repeated delivery leaves four distinct observations.
The first group contains two L4 observations. The earlier one arrived
second in the authorized order. Its receipt is stale.

```text
Fleet all | Peers 2 | Gaps 1 | All layers
Events 4/4 | Groups 3/3 | Receipt times in UTC | Stale receipts 1

  #    Layer          Severity              Events Stale
>    1 L4             high                       2     1
  First 2025-12-31T23:59:02Z  Last 2026-01-01T00:00:01Z
     2 L2             unavailable                1     0
  First 2026-01-01T00:00:01Z  Last 2026-01-01T00:00:01Z
     3 L7             partial/critical           1     0
  First 2026-01-01T00:00:01Z  Last 2026-01-01T00:00:01Z
```

This excerpt shows receipt times. It gives no event occurrence order,
unique source count, policy verdict, enforcement outcome or current block
count. Gaps count peers without a current collector report at delivery.
A fresh report can itself describe an unreachable node. Zero gaps would
still leave completeness of event history unknown.

In the [terminal model](../../src/core/syswarden-tui/pkg/investigation/triage.go),
press Enter to expand a group. Down selects the second event. Esc returns
to the group and keeps the event selected. Up and Down also accept k and j.
Press t to show only present L4 and L7 classifications. The example changes
to three of four events in two of three groups. The L2 observation requires
no IP address. Its selection is restored on clearing the filter unless the
operator has chosen another event. Stale or partial layer claims appear in
the all-layer view. Filtering never removes a peer from the gap count.

Use [receipt windows and severity filters](INCIDENT_GAPS.md#which-fleet-observations-remain-usable)
to narrow individual events within a group. Press x to reset all filters.
The full page is checked before any filtering takes place.

## Open the alert overview

Press `v` in the historical triage model or select `--overview` in the
standalone or packaged reader. The packaged path uses the same sealed
page and independent grant as the other historical views. For example,
append `--overview --l4-l7` to the authorized reader arguments. The
text readers render once and exit.

The overview shows the latest matching receipt in UTC for each row.
**Other exact** includes L2, L3, L5 and L6. **Uncertain** includes all
layers without an exact classification. **High+** counts exact high and
critical ratings. **Unrated** counts every receipt without an exact
severity, including a partial critical rating. Stale counts can overlap
either group. On the example above, both L4 receipts count toward High+.
One of them is stale. The L7 receipt counts toward Unrated.

In the interactive model, press `]` or `[` to pick a populated row.
Enter opens its newest matching receipt. Ties use the original page
order. Esc from the overview cancels the choice. Filters and page
replacement clear the pending choice. The underlying receipt keeps its
focus while it remains visible and authorized. Gaps and source coverage
describe the full selection even when no events match. Neither a rating
nor a receipt time establishes current enforcement.

## Produce a private page

1. Obtain the exact selected [fleet state](FLEET_STATE.md) and authorized
   [event pins](FLEET_ALERT_VIEW.md). The fleet assessment fixes the
   observation cutoff. Keep the references and ordered pins independent of
   incoming event data. Include only fields the viewer can read.
2. Use one [peer reader](PEER_READS.md) for this viewer and selection.
   Refresh the complete population, including peers without reports.
   The collector scope and fleet scope must agree in both name and digest.
   Membership must agree by cluster, node and epoch, even when the fleet
   manifest sorts peers differently. Pass the original ordered refresh
   to [ReadTriage](../../src/core/syswarden-core/alertview/triage.go).
3. Supply a bounded trusted callback for the current page grant. Authorize
   grouping explicitly. Keep the collector revision separate from the
   delivery revision. Increase the delivery revision for every replacement.
   Both authorities are checked again before delivery. A revoked grant,
   changed page, substituted retry, replaced refresh or conflicting event
   withholds the whole result. Resolve authorization again before retrying.
4. Distribute the exact page bytes privately. Obtain their expected SHA-256,
   scope digest, fleet selection digest and revision through an independent
   trusted channel. Hashes alone cannot authenticate a sender. Do not copy
   authorization values from the input page. Treat the opaque keys as
   sensitive and linkable. They do not authorize any further lookup.

Events group only within a single node epoch, sensor, format, present
observation code, layer and severity, including availability qualifiers.
An unknown code stays separate. A group can contain different subjects.
Neither a group nor a shared severity establishes a common incident.
The first authorized position determines order. Receipt ranges use the
minimum and maximum timestamps across the matching events in each group.

The [wire contract](../../src/core/syswarden-core/contracts/v5/triage.go)
accepts exact compact JSON, up to 512 KiB, 512 peers and 1,024 events.
The [input page](FLEET_ALERT_VIEW.md) also counts duplicates against its
limit. A delivery expires at the earliest applicable grant, assessment,
report or receipt deadline. The review windows are at most 90 seconds.
The deadline rounds down to the whole second and is exclusive. No valid
interval means no page. A report that has already expired counts as a gap.

## Run the standalone reader

The command is available from source. It shares the terminal decoder,
filters and counters. By default it expands every selected group in
plain text and exits. Choose `--timeline` for individual receipts in
newest-first order. Use `--overview` for the latest matching times.
For a table without individual times, choose `--summary`, `--receipt-ages`,
`--severity-gaps` or `--explain-filters`. Select only one display mode.
It is separate from the installed [live viewer](ALERT_NAVIGATION.md).

Use a reviewed checkout, the project Go toolchain, an ordinary user and a
private terminal. A trusted launcher must have already checked current
authorization, revocation and the clock. It supplies two stable, distinct
regular files opened read-only at offset zero, each with a single link,
owned by the reader or root, with mode 0400 or 0600. Keep exclusive control
of the descriptors. The program does not discover a later revocation.

* `page.json` contains the exact private page.
* `grant.json` is at most 1,024 bytes. Its ordered fields are `Schema`
  (`syswarden.triage-grant.v1`), `Scope`, `Selection`, `Revision` and
  `SHA256`. Use a positive integer revision and lowercase hexadecimal
  digests. Both files require compact Go JSON without a trailing newline.

```sh
umask 077
build_dir="$(mktemp -d)" || exit 1
GOMAXPROCS=2 go build -mod=readonly -p=1 -trimpath \
  -o "$build_dir/syswarden-triage" \
  ./src/core/syswarden-tui/cmd/syswarden-triage || exit 1
"$build_dir/syswarden-triage" --trusted-fd=3 3<grant.json <page.json
```

Append `--l4-l7` to restrict the layers. Use a private terminal, a
trusted pipe or a new, empty, single-link file owned by the reader with
mode 0600. Never redirect over either input. Discard output on a nonzero
exit, including a partial write. Already delivered bytes cannot be recalled.
The terminal host must invalidate the view on loss of permission or
connectivity, check expiry even when idle and start a new session if the
scope changes.

## Reproduce the checks

The synthetic page has expired. The tests use a fixed clock and an
independent digest to exercise it without changing system time.

```sh
GOMAXPROCS=2 go test -p=1 -race -count=1 -run '^TestTriage' \
  ./src/core/syswarden-core/contracts/v5 \
  ./src/core/syswarden-core/peerread \
  ./src/core/syswarden-core/alertview \
  ./src/core/syswarden-tui/pkg/investigation \
  ./src/core/syswarden-tui/cmd/syswarden-triage
GOMAXPROCS=2 go test -p=1 -run '^$' -bench '^BenchmarkTriageNavigation$' \
  -benchtime=4000x ./src/core/syswarden-tui/pkg/investigation
```

The benchmark measures cached keyboard input through line construction for
1,024 events. It excludes acquisition, decoding, terminal I/O and display
latency. Evaluate the 50 ms navigation target separately from end-to-end
freshness. These checks do not constitute release IVV.

## Remaining acceptance

| Issue | Exercised here | Still required |
| --- | --- | --- |
| #224 | Canonical page, strict bounds, malformed input, shared synthetic fixture | Other schema migrations and cross-consumer agreement |
| #233 | Exact refresh, signed collector and missing peer, revocation and replay checks | Live authenticated acquisition, enrollment, rotation and partition trials |
| #234 | Group expansion, stable selection, three terminal sizes and cached navigation | Installed integration, accessibility review and sustained workload |
| #255 | Standalone and terminal parity, distinct counts, stale receipts and L4/L7 filter | Live ingestion, broader filters, outcomes, taxonomy and eight-hour soak |
| #315 | Selected membership, field grants and a redacted historical fleet page | Service, browser views, roles, authorization lifecycle and capacity review |

## Inspect receipt ages

Press `m` in the historical view. The distribution uses the assessment
time printed in the header and stays fixed between page replacements.
Press `w` to narrow the window, `r` for stale receipts and `x` to reset
the filters. Press `m` again or Esc to return to the same selection if
still visible. The numeric columns are exact. The bars round to the
nearest character and may hide a small nonzero count.

With the [standalone reader](#run-the-standalone-reader) and a private
v2 page, request a breakdown of matching L4 and L7 receipts.

```sh
"$build_dir/syswarden-triage" --trusted-fd=3 --coverage --receipt-ages \
  --window=5m --l4-l7 3<grant.json <page.json
```

Omit `--coverage` for a v1 page and its v1 grant. Use a single output
mode. The standalone reader requires access to the full input page,
even when it emits only totals. Keep the output private.

## Move from the local dashboard to live alerts

Start the candidate with `syswarden tui`. On the local dashboard, focus the
registry and press `a`. The **Local alerts** screen offers three initial
filters. Use Up, Down or `f` to select **ALL**, **KERNEL** or **WAF**.
The `>` marker shows the choice without color. Press Esc to cancel or
Enter to start the [live alert viewer](ALERT_NAVIGATION.md). For example,
press `a`, `f`, `f`, Enter to follow WAF reports. Both local collectors
run regardless of the initial filter.

To review the next WAF ban while keeping both sources visible, press
`a`, leave **ALL** selected and press Shift+L. Check **List on first WAF
ban ON**. Press `?` for a read-only preview, Esc to return and Enter
to start. **WAIT BAN** opens the [ban list](ALERT_NAVIGATION.md#find-a-waf-ban-report)
on the first new `BANNED` receipt. Press Shift+L in the feed to inspect
the current list immediately. A source change or another pause choice
cancels the watch.

The [local handoff](../../src/core/syswarden-tui/alerts_ban_list_linux_amd64_test.go)
sends only the fixed choice `BANS+ALL` after confirmation. No address,
service or report bytes cross the pipe. Use matching builds. The picker
does not inspect an active control or create an evidence export.

To [wait for a later report](ALERT_NAVIGATION.md#watch-for-activity-after-a-waf-ban-report),
press Right once after Shift+L for **WAF BANNED then ALLOWED** or twice
for **WAF BANNED then DETECTED**. Both reports need the same address
and service. Home restores **First new WAF ban report**. Press `?`
to check the trigger, Esc to return and Enter to start. When the list
opens, press `t` on the highlighted ban to inspect the later receipt.
An allow report alone cannot verify removal.

The [confirmation checks](../../src/core/syswarden-tui/alerts_after_ban_linux_amd64_test.go)
cover both choices and cancellation by a source change. Only the exact
code `ALLOWED` or `DETECTED` can follow `BANS+ALL+` on the local pipe.
Use matching builds. The picker sends no address or receipt.

For a [comparison across sources](ALERT_NAVIGATION.md#compare-the-same-ip-across-sources),
leave **ALL** selected and press Shift+B. Check **Same IP in both
sources ON**. Press `?` to review the choice, Esc to return and Enter
to start. The viewer waits for a new kernel observation and a new WAF
report with the same IP, then opens the two receipts for comparison.
Selecting **KERNEL** or **WAF** turns off this watch. The [picker tests](../../src/core/syswarden-tui/alerts_overlap_linux_amd64_test.go)
check the confirmed local choice and cancellation. The handoff sends
no address or previous receipt.

With the comparison on, use Left and Right to select the **WAF trigger**.
For example, press Right twice to wait for **WAF ban report**. Check
`BANNED` in the review. The feed still shows all report kinds, including
simulations. Home restores **Any known action**. End selects **Compliance
drift**. Only recognized reports with a usable address can complete the
pair. Choosing another pause or source clears the trigger.

With Shift+B enabled, press Tab to change **Receipt order**. The
default accepts either source first. For example, choose **WAF ban
report** and press Tab twice for **WAF then kernel**. Press `?` to
check both choices. Escape returns without starting collection.
Enter in the picker starts the viewer. Once paused, Up and Down
compare earlier matches with the same later receipt.

The [action tests](../../src/core/syswarden-tui/alerts_pair_kind_linux_amd64_test.go)
cover all seven actions. The [order tests](../../src/core/syswarden-tui/alerts_order_linux_amd64_test.go)
cover review and cancellation at 60, 80 and 120 columns. A confirmed
watch sends `BOTH+ALL`, `K2W+ALL` or `W2K+ALL` with an optional exact
action such as `W2K+ALL+BANNED`. Use matching builds. An older viewer
can reject the new order or action.

For a specific **WAF** kind, use Left and Right before pressing Enter.
For example, press `a`, `f`, `f`, Right, Enter to follow detections
from the first live receipt. A ban report, simulation and shadow alert
are separate choices. The first choice includes all WAF reports.
Changing the source resets the kind. Canceling discards both choices.
In the viewer, press [`/` to compare kinds](ALERT_NAVIGATION.md#choose-a-kind-before-a-receipt).

The picker shows the choices one step to the left and right of the
selected kind. Only the marked line sets the filter. Home selects
**All WAF reports**. End selects **WAF JSON error**, which turns off
repeat and group watches. For **Compliance drift**, press End then
Left. Choose Shift+V to inspect firewall structure on the first new drift
report. Verify **COMPLIANCE-DRIFT** in the review before confirming.
The [navigation tests](../../src/core/syswarden-tui/alerts_neighbors_linux_amd64_test.go)
check both ends of the list and the single filter sent to the viewer.

To stop on the first new ban report, press `a`, `f`, `f`, Right,
Right, then Shift+P. Check **WAF ban report** and **Pause on first
match ON** before pressing Enter. The pause applies to the choice
visible at confirmation. Use Shift+P again to turn it off. Esc cancels
the selection and `q` exits without starting a feed. Reopening the
picker starts with **ALL** and automatic pause off.

To compare that first ban report with the current firewall sample,
choose Shift+V. Check **Firewall on first match ON** and press Enter.
The [shared viewer](ALERT_NAVIGATION.md#compare-the-next-receipt-with-the-firewall-check)
pauses on the matching row and shows the latest check without
requesting another probe. Press Esc to return to the row. The
[picker tests](../../src/core/syswarden-tui/alerts_firewall_linux_amd64_test.go)
cover cancellation, review and delivery of a single confirmed choice.

To inspect repeats, choose **WAF detection** and press Shift+R.
Check **Pause on repeat ON**, then press Enter. The viewer waits for
two new detections with the same IP and exact service retained together.
Press Shift+G after the pause to [compare their receipt times](ALERT_NAVIGATION.md#inspect-repeated-reports).
Shift+R and Shift+P replace each other. Selecting **WAF JSON error**
turns off repeat detection because a decoding error has no usable key.
The [picker regression](../../src/core/syswarden-tui/alerts_repeat_linux_amd64_test.go)
checks review, cancellation and the local handoff on a synthetic pipe.

For direct access to the matching receipts, choose Shift+W. Check
**Open group on repeat ON**, then press Enter. The same two new
receipts trigger the pause and open the group. In the group, press
Shift+F to [filter the paused feed](ALERT_NAVIGATION.md#inspect-repeated-reports).
The automatic pause choices replace one another. Press the
active key again to cancel. A decoding error cannot open a group.
The [group handoff test](../../src/core/syswarden-tui/alerts_group_linux_amd64_test.go)
checks the review screen and the exact message after confirmation.

Before starting the feed, press `?` for **Review selection**. Check
the source, exact WAF code when selected and behavior on the first
match. Enter and filter keys have no effect here. Press `?` or Esc to
return to the same selection, then Enter to start or Esc to cancel.
The [keyboard checks](../../src/core/syswarden-tui/alerts_step_linux_amd64_test.go)
verify that previewing a choice sends no request.

The [review guide](../../src/core/syswarden-tui/alerts_evidence_linux_amd64_test.go)
changes with the source and report kind. A kernel selection points to
the structural checks in the viewer. A WAF ban report calls for checking
the owner, current control and expiry separately. A WAF allow report
cannot establish that another control was removed. Decoding errors
point to collection gaps. No live or peer evidence enters this guide.

When the [first match arrives](ALERT_NAVIGATION.md#pause-on-the-next-match),
press Enter for details or `v` for current firewall checks. A WAF report
alone cannot confirm enforcement. While paused, use Shift+N to
[preview the next pending match](ALERT_NAVIGATION.md#advance-one-pending-match)
and Enter to inspect it without resuming the whole stream. The
[confirmation checks](../../src/core/syswarden-tui/alerts_pause_linux_amd64_test.go)
use a simulated terminal and an anonymous pipe.

The dashboard snapshot can contain older observations and control
reports from several layers. None transfers to the live feed. Collection
starts when the viewer opens. Check both source states before interpreting
an empty table. The dashboard shortcut is unavailable on a remote node,
in historical review, on redirected input or output, and when running the
TUI executable alone. Use the local dashboard to start a local feed.

From alert details, Esc returns to the selected row. From the feed, Esc
stops both followers and opens a new local dashboard. Ctrl+C exits.
Returning discards the session window, pending events and filters. A new
session cannot replay events that arrived while the feed was closed.

The launcher accepts one versioned source choice over a dedicated
anonymous pipe only after the dashboard exits successfully. A WAF
choice can include one exact report code. The optional `NEXT+` prefix
requests a single pause on the first match. `FIRE+` opens the firewall
panel on that first match. The alternative `PAIR+`
requests a pause on a repeat. `VIEW+` also opens the group on that
pause. Combining prefixes is invalid.
A malformed choice or extra
input stops the handoff. No address, service label or row number crosses
the pipe. Use matching dashboard and CLI builds. The launcher rechecks
the original approved configuration and terminal before each switch.
An interrupted update, removal, policy change or pending firewall
transaction can prevent a switch. Inspect the reported condition and
resolve it before restarting. Switching screens performs no recovery.

The [picker checks](../../src/core/syswarden-tui/alerts_linux_amd64_test.go)
and [kind checks](../../src/core/syswarden-tui/alerts_kind_linux_amd64_test.go)
cover local selection. The
[viewer checks](../../src/core/syswarden-cli/cmd/alerts_dashboard_linux_amd64_test.go)
use simulated terminals and synthetic sources. Installed handoff,
terminal restoration, accessibility and sustained latency remain open.

## Use the candidate TUI for one sealed review

A trusted launcher can use the candidate `syswarden-tui` executable
directly with the arguments `--v5-triage --trusted-fd=3` followed by
the standalone reader options. The ordinary `syswarden tui` command
still starts the local dashboard. It does not forward review descriptors.
Do not pass extra arguments to the dashboard. Never try the new mode on
an older binary that could ignore the arguments and display a dashboard.
Check the executable and approved package identity before dispatch.

The [TUI route](../../src/core/syswarden-tui/triage_linux_amd64.go)
requires two distinct anonymous memory files, one on stdin and one for
the grant on descriptor 3. Both must be read-only at offset zero, mode
0400, owned by the reader or root and sealed against writing, resizing,
further seal changes and changes to executable mode. Keep both files
private. Use the same exact page and grant bytes as the standalone
reader. A missing seal or an unsupported option refuses the request.
The packaged route does not retry with named files.

Use `--l4-l7` for the two-layer selection, `--coverage` for a v2
coverage page, `--integrity` for an integrity page or `--sealed-block`
for one private block review. Use a private terminal, a launcher-controlled
anonymous pipe or a new, empty, single-link file owned by the reader
with mode 0600. The pipe must be empty and owned by the reader. Supply a
dedicated write end. Pipe output is limited to 4096 bytes in one write.
Use the private file for larger reports. The binary checks wall time
and elapsed time before handoff. The launcher must bound delivery time
and recheck disclosure before displaying a buffered report.
Check the exit status before accepting any bytes. The removal and update
preparation guards still apply. Refusal does not open the dashboard.

The [shared reader](../../src/core/syswarden-tui/pkg/investigation/transport_linux_amd64.go)
renders one historical report. Its inputs require independent authorization
and current disclosure checks by the launcher. The transport does not
create a login, authenticate an issuer, track revocation or verify live
enforcement. Keep the standalone reader available when rehearsing migration.
Compare authorized output and rehearse recovery with the original binary
and its supported transport. Never downgrade a failed sealed request.
