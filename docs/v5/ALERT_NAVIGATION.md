# Review local alerts

The interactive `syswarden alerts` command follows new kernel and WAF records
from the current boundary. It reads no earlier history. This part of
[#255](https://github.com/duggytuxy/syswarden/issues/255) uses the keyboard
conventions of the [investigation view](RESPONSE_INVESTIGATION.md#read-the-terminal-view).
It runs locally and offers no response or policy controls.

The [local dashboard](FLEET_TRIAGE.md#move-from-the-local-dashboard-to-live-alerts)
opens this same interactive viewer with a starting source filter. Only
that entry point displays **Esc Dashboard**. Esc from its feed stops the
followers and starts a fresh local dashboard. Ctrl+C exits either viewer.

The separate [historical fleet reader](FLEET_TRIAGE.md) can expand groups
and switch between all layers and L4/L7 on an authorized page. These keys
and page counts are specific to historical review.

## Read the display

The focused row uses one blue background across all columns. The `>`
marker identifies the same receipt on monochrome terminals. Read the
observation text to distinguish detection from other sensor reports.
The highlight only tracks keyboard focus.

Check both source lines even when the table is empty. Each follower reports
`LIVE CONNECTING`, `LIVE FOLLOWING` or `ERROR`. A `NOTICE` means the follower
reported a diagnostic. `Last` shows the receipt time of the latest accepted
record from that source in this session. The source and row share the same
timestamp, captured before parsing and waiting for the display queue.
Quiet periods alone establish neither host health
nor acquisition failure. A failed source can leave a gap even while the other
one continues.

[NFT STRUCTURE](ENFORCEMENT_HEALTH.md) covers input and ingress.
[NFT FORWARD](FORWARD_OBSERVATION.md) reports the forwarding chain.
One read of the kernel updates both lines on a quiet stream, during pause
and in details. In this example the local check recovered and the
forwarding chain is now missing.

```text
NFT STRUCTURE: matched 12:34:56Z #2 was unknown
NFT FORWARD: missing 12:34:56Z #3 was matched
```

The UTC time marks the start of the latest check. Each count starts at
`#0`. The first tracks changes to local status or either local layer.
The second tracks forwarding changes independently. The counts preserve
transitions even if the screen drew only once. Repeating
the same result advances the time alone. The count stops at `#999+`.
Wider displays show the layers in input/ingress order. `layers changed`
means the layer results changed while the overall status stayed the same.

When a refresh arrives before a delayed expiry notification, the panel
compares its completion time with the prior deadline. If the previous
observation expired, both lines record the gap before showing the new
results. For example, a match followed by another match after a long
suspend shows `#2 was stale`. This indicates a gap in observation.
It does not establish a firewall outage. An expiry already shown counts
only once.

A failed or timed-out check shows `unknown`. An observation becomes `stale`
after 30 seconds even if a reader stalls. Both states hide the previous
layers. A clock rollback clears the observation and shows `--:--:--Z`
until a new check. These changes do not move the selection, advance stream
counters or establish the outcome of an individual alert. The text stream
does not run this structural check.

The `>` marker selects a row. `RCVD UTC` is the local receipt time in UTC.
Details show the full date and the separate WAF event time when available.
The kernel view has no reported event time. The session row number follows
delivery to this viewer. Identical records get distinct numbers. They do
not establish chronological order across sources or a durable event ID.

| Key | Effect |
| --- | --- |
| `k` or Up, `j` or Down | Move to the previous or next row. Selecting an older row pauses the display. |
| Home, End, Page Up, Page Down | Navigate the displayed rows. End keeps a paused view paused. |
| Enter | Pause and inspect the selected row, including its full validated IP and context when available. |
| `h` | Pause the feed and open Health from the feed or details. Press again to go back. |
| `g` | Pause and inspect matching rows and gaps by source. Press again to go back. |
| `o` | Pause and count matching rows by source in the retained and pending windows. |
| `m` | Compare receipt ages of retained and pending matches at each draw. |
| `x` | Choose a report kind, move with Left or Right and inspect a receipt with Enter. |
| `v` | Inspect the current [firewall check](ENFORCEMENT_HEALTH.md#inspect-a-local-sample) without starting another probe. |
| Escape | Return from a summary or help to the previous view, or from details to the selected row. |
| `p` | Pause the display or resume following the newest matching row. |
| Shift+N | From the paused feed, details or firewall panel, preview the first pending receipt matching every filter. |
| Shift+P | While following the feed, pause once on the next match or cancel that request. |
| Shift+V | While following the feed, open the latest firewall check on the next match or cancel that request. |
| Shift+R | While following the feed, wait for a repeat or cancel that request. |
| Shift+W | Wait for a repeat and open its group, or cancel that request. |
| Shift+B | With both sources visible, wait for the same IP in each source. On the paused feed, compare the selected row with the nearest earlier match from the other source. |
| Tab | During **WAIT BOTH**, change the receipt order and start a fresh watch. |
| Shift+L | List visible WAF ban reports without changing the feed filters. |
| Shift+A or Shift+D | With both sources visible, wait for a ban followed by an allow or detection on the same address and service. |
| Shift+G | Pause and inspect the selected group by report kind, IP and exact context. |
| Shift+F | In a group, filter the paused feed to its exact matches and select the highlighted receipt. |
| `f` | Cycle the feed between all sources, kernel only and WAF only. |
| `i` | Toggle the selected address filter. A missing or invalid address cannot start a filter. |
| `s` | Toggle the selected WAF service or kernel context. Open details to inspect the exact filter key. |
| `/` | Choose a report kind even if there are no matching receipts. |
| `r` | On the feed, follow the selected report kind. Press again to clear just this filter. |
| `c` | Clear all filters and show all retained rows. |
| `?` | Open or close keyboard help. |
| Ctrl+C | Exit and stop the followers. |

## Find a WAF ban report

Press Shift+L in the feed to pause and list visible `BANNED` reports.
The list starts at the last report at or before the selection, or the
first visible report if all are later. It shows receipt time in UTC,
service and the selected session row. The address stays hidden here.
A simulation, shadow alert or kernel observation cannot appear as a ban.

- Use Up, Down, Home, End or Page Up and Page Down to move.
- Use `[` and `]` for the preceding or following report with the same
  address. Use `{` and `}` for the same exact service across addresses.
  Missing values cannot match. A failed search leaves the marker in place.
- Press Esc to return to the unchanged, paused feed. Press Enter to
  select the report and review later receipts for its address. If the
  address is unavailable, Enter opens the single receipt instead.
  In ban review, Shift+L reopens the list and Esc opens receipt details.

For example, with **ALL** selected, open a ban report and press `u`
to find a later allow report from the same service for that address.
A later allow cannot establish that a local control was removed.
Check [current control evidence](ENFORCEMENT_HEALTH.md#read-the-block-timeline)
separately. The viewer exports no evidence.

The [list checks](../../src/core/syswarden-cli/cmd/alerts_ban_list_linux_amd64_test.go)
cover active filters and pending overflow. The list excludes pending
receipts and cannot recover lost rows. Press Esc then `c` in the
feed to clear filters, or `p` to resume with the current filters.

## Watch for activity after a WAF ban report

With **ALL** selected, press Shift+A to wait for a new `BANNED`
receipt followed by `ALLOWED`. Shift+D waits for `DETECTED` instead.
You may keep an IP filter. Clear source, service and kind filters first.
The footer shows the required sequence. Press the active key again to
cancel. Changing a filter, selecting another watch or pausing ends it.

Both receipts must arrive after the watch starts. The nearest preceding
ban for that address must have the same exact service. A new ban for
a different service on the same address ends the earlier interval.
Both receipts must still fit in the 128-row window shared by both
sources. Pending rows and evicted reports cannot complete a pair.

The list highlights the earlier ban. Press `t` there to inspect the later
receipt or Enter to review the ban. Esc returns from the list to the
later row in the paused feed. Press `p` to resume. Help stays in front
of an automatic pause. A report kind chooser keeps its focus and leaves
the feed paused.

At 60 columns, **To row** measures local receipt time since the ban.
**Earlier** indicates a reversed clock. Check session gaps and active
filters before interpreting counts. The [watch checks](../../src/core/syswarden-cli/cmd/alerts_after_ban_linux_amd64_test.go)
cover service changes, eviction, pending overflow and terminal resizing.
Receipt order cannot prove a common incident, removal or packet delivery.

## Pause on the next match

From an unfiltered feed, press `b` to show WAF ban reports, then Shift+P.
**PAUSE NEXT** waits for the next new receipt matching every active
filter, including an exact address or service. Existing rows cannot
trigger the pause. A simulation, shadow alert or ambiguous ban report
cannot trigger it under this ban filter.

At **PAUSED**, press Enter to inspect the receipt. The source lines
and [firewall checks](ENFORCEMENT_HEALTH.md) keep updating. Press `v`
to check the latest observation. A report supplies no proof of current
blocking or expiry. Later receipts from both sources enter the pending
window. Check `g` for losses, then press `p` to resume. Resuming leaves
automatic pause off.

Press Shift+P again while waiting to cancel. A filter change or manual
pause also cancels the request. Canceling the kind picker with Esc
preserves it. Shift+P leaves a paused selection in place. The
[synthetic feed checks](../../src/core/syswarden-cli/cmd/alerts_pause_linux_amd64_test.go)
cover pending overflow and a firewall observation that expires during
review. This session provides no durable replay.

### Compare the next receipt with the firewall check

Select the desired source and report kind, then press Shift+V.
**WAIT CHECK** pauses once on the next row that also matches any IP
and context filters. For example, with **WAF BANS** selected, a
simulation cannot trigger this review. Press Shift+V again to cancel.

The [firewall panel](ENFORCEMENT_HEALTH.md#inspect-a-local-sample)
identifies the session row and compares its local receipt with the
latest check start. The check can predate the receipt. A refresh
updates the comparison while the receipt stays selected. No extra
probe runs. Esc returns to the paused feed. Press Enter there for receipt
details. To stay in the firewall panel, press Shift+N before leaving it.

Help stays in front of an automatic review. If the kind chooser was
open, the feed pauses and the chooser keeps focus. Finish or cancel
the choice, then press `v` on the desired row. The [watch tests](../../src/core/syswarden-cli/cmd/alerts_firewall_linux_amd64_test.go)
cover a changing check, expiry and pending overflow.

## Inspect repeated reports

Press Shift+R in the feed. **WAIT REPEAT** stops once when two new
matching receipts with the same source, report kind, normalized IP
and exact context are retained together. For example, two WAF detections
for the same address and service can trigger a pause even with an allow
report between them. A different service, a simulation or a ban report
cannot complete that pair. For kernel reports, the full context key
distinguishes protocols even when the displayed ports match.

Only arrivals after the request qualify. Both must fit in the 128-row
window shared by all sources, including rows hidden by filters. Missing
addresses, incomplete context keys, unknown kinds and decoding errors
cannot form a pair. The JSON error filter disables both repeat choices.

Press Shift+W for **WAIT GROUP** to open the group when the pause
triggers. If you have help open over the feed, close help to see the
group. An open kind chooser keeps focus and leaves the feed paused.
Finish choosing a kind, then use Shift+G on the desired row.
Shift+P, Shift+V, Shift+R, Shift+W and Shift+B each start a new request and replace
any previous one. Press the active key again to cancel. A manual pause
or any filter change also cancels it.

Press Shift+G from the feed or details to inspect the group containing
the selection. This view counts **all retained matches**, including
earlier receipts from before the request. The earliest and latest UTC
times cover those retained matches. Rows stay in delivery order even if
the clock moves back. Pending matches have a separate count. They cannot
change your selection. Use Left and Right or Home and End, then Enter
to open one receipt. Esc cancels the choice. Press `p` to resume.

To keep investigating one group, highlight a receipt and press Shift+F.
The paused feed selects that receipt and applies the exact IP, context
and report kind together. It keeps the current source choice. For example,
a TCP observation on port 443 excludes a UDP observation on the same
port even when their table labels match. Press Shift+N to preview the
next pending match in the group. Press `c` on the feed to clear all
filters. The [group filter tests](../../src/core/syswarden-cli/cmd/alerts_group_filter_linux_amd64_test.go)
cover selection, pending rows and help at narrow widths.

Use `g` to check for losses. Matching fields cannot establish a common
incident, a unique source or an active control. The
[synthetic tests](../../src/core/syswarden-cli/cmd/alerts_group_linux_amd64_test.go)
cover eviction, pending overflow, exact keys and changing terminal sizes.

## Compare the same IP across sources

While following the feed, select **ALL** and press Shift+B. **WAIT BOTH**
looks for a new kernel observation and a new recognized WAF report
with the same normalized IP. Either can arrive first. You can use
`i` to restrict the watch to one address before pressing Shift+B.
Clear any source, context and report kind filters first. Press Shift+B
again to cancel the watch.

To wait specifically for a WAF ban report, press `]` twice during
**WAIT BOTH**. Check **WAF watch BANNED** in the footer. Use `[` to
step back toward **Any known action**. Each change starts the watch
again. Both receipts must arrive after that change. To make the choice
before collection starts, use the [local dashboard](FLEET_TRIAGE.md#move-from-the-local-dashboard-to-live-alerts).

Press Tab during **WAIT BOTH** to cycle between **Either source first**,
**Kernel then WAF** and **WAF then kernel**. The order follows delivery
to the viewer, even if a clock runs backwards. Changing the order starts
a new watch and keeps the selected WAF action. An earlier receipt stays
in the feed but cannot complete the new watch.

Other WAF reports remain in the feed. A simulation between a ban report
and a kernel observation cannot replace that ban report in the automatic
comparison. Inspect the selected pair before leaving it. The next manual
comparison uses the nearest eligible receipt of any recognized kind.
The [watch tests](../../src/core/syswarden-cli/cmd/alerts_pair_kind_linux_amd64_test.go)
exercise both arrival orders, pending reports and a changed trigger.

Both receipts must still be in the 128-row window. An ambiguous report,
a decoding error or an unavailable IP cannot complete the pair.
With **Any known action**, two kernel observations followed by a WAF simulation for
the same IP open a comparison of the second observation and the
simulation. The interval uses local receipt times in delivery order.
`clock reversed` means the second time preceded the first.

The comparison starts at the nearest match. Up and Down browse earlier
receipts from the other source while keeping the later row fixed.
Home selects the oldest eligible match and End selects the newest.
An automatic comparison keeps the watch's start and WAF action.
For example, after two new ban reports for one address and a kernel
observation, press Up to compare the first ban with that observation.
The [ordered comparison tests](../../src/core/syswarden-cli/cmd/alerts_order_linux_amd64_test.go)
cover both source orders, a changed watch and pending overflow.

Use Left or Right to mark one of the receipts. Enter opens its details,
including the address. Esc leaves both the selection and pending window
unchanged. From the paused feed, press Shift+B to repeat this comparison
for any selected row, including rows retained before the watch began.
Use `g` to check for losses. An address match alone cannot establish
a shared incident, identity or block. The [keyboard tests](../../src/core/syswarden-cli/cmd/alerts_overlap_linux_amd64_test.go)
cover both source orders, filtering, eviction and pending overflow.

## Advance one pending match

Press Shift+N from the paused feed, details or firewall panel in either
local viewer.
The preview shows matching and total rows in both windows. It identifies
the first pending match by session number, shows the report kind and
explains what can be inferred. Its address and context stay hidden until
inspection. Check how many retained rows would leave the window. Esc
returns without advancing.

For example, after a pause on a WAF ban report, two unrelated arrivals
precede another ban report. Enter moves all three arrivals into the
retained window and opens the new match. Clear the filters on the feed
to see the intervening rows. Later arrivals stay pending. The display
stays paused. Press Shift+N again to review the next match or return
to the feed and press `p` to resume.

From the firewall panel, compare **Current session row** and **Target
session row**. Enter returns to the firewall panel on the target row.
The latest probe may have changed during the preview. If it expired,
the comparison reads **Check order unavailable**. Press Esc to return
to the new row in the feed or details, depending on where you opened
the panel. The [firewall step tests](../../src/core/syswarden-cli/cmd/alerts_firewall_step_linux_amd64_test.go)
cover a replacement probe, overflow, cancellation and expiry.

An empty preview cannot select a later arrival automatically. If a
new match appears in that case, or pending rows are lost to overflow,
press Shift+N to review again before pressing Enter. Check `g` after
leaving the preview for losses across both sources. A step cannot
restore lost events or verify enforcement. The
[synthetic tests](../../src/core/syswarden-cli/cmd/alerts_step_linux_amd64_test.go)
cover cancellation, exact filters and overflow across both windows.

## Choose a kind before a receipt

From the feed, press `/`. Use Left or Right, Up or Down, Home or End
to highlight a kind. Enter applies it. Esc cancels. **All report kinds**
clears only this filter. The source, address and exact context still
apply. For example, with **WAF** selected, press `/`, Right, Enter to
follow detections. The [local dashboard](FLEET_TRIAGE.md#move-from-the-local-dashboard-to-live-alerts)
can start the viewer with this same choice.

Compare **Retained** and **Pending** before changing the kind. Each
count previews that choice while keeping the other filters. A zero
count is selectable. Unrecognized reports count only under **All report
kinds**. The `x` report table instead uses every active filter, including
the selected kind, and lets you open an individual retained receipt.

Opening the chooser leaves a following feed live. In a paused session,
arrivals stay pending. Close the chooser before pressing `p` to resume.
The [keyboard and pipe tests](../../src/core/syswarden-cli/cmd/alerts_choose_linux_amd64_test.go)
use synthetic data and simulated terminals. They cannot establish
installed handoff behavior or upstream loss.

## Follow a report kind

Select a WAF detection in the feed and press `r`. **WAF+DETECTED**
means both the WAF source and the detection kind are selected.
**ALL+DETECTED** also shows only WAF detections because the kind includes
its source. Shadow alerts, simulations and ban reports stay separate.
A kernel observation can be filtered as a kind. An unrecognized report
cannot start this filter. The `r` key inside IP history still opens the
ban review.

Press `p` to resume while keeping the filter. All sources still consume
space in the two bounded windows. Press `x` to compare matching retained
and pending rows. An empty table after changing the source can mean the
filters no longer overlap. Press `r` to remove the kind even with no
visible selection, or `c` to clear all filters. The
[session tests](../../src/core/syswarden-cli/cmd/alerts_dashboard_linux_amd64_test.go)
exercise the shared viewer with unavailable sources and pending overflow.

## Inspect a report by kind

Press `x` in interactive alerts. Both columns use the current filters.
**Retained** counts receipts you can open. **Pending** counts arrivals
waiting for a step or resume. Press `]` for the next kind with retained rows or
`[` for the previous one. Each new kind starts on its latest retained
match in local receipt order. Left and Right step within that kind.
Home and End jump to its first and last receipts. The cursor stops at
both ends. **Receipt** gives the position within that kind. **Filtered
row** gives its position among all matching kinds in the paused feed.

Enter opens that receipt. Check its session row number, source time and
context. Esc from the report table cancels a pending choice. Esc from
details returns to the selected row. Press `p` to resume with the same
filters.

For example, two WAF detections and one simulation produce three rows.
If another detection arrives during inspection, the pending count rises
to one. Left moves from the second detection to the first, even if both
have identical timestamps and no usable address. A WAF ban report
requires an explicit action and a usable source address. Simulations,
shadow alerts, kernel observations and compliance reports remain separate.
The stream cannot establish active controls, expiry or policy severity.

Malformed WAF input counts under **WAF JSON error**. Ambiguous or
unsupported actions count under **Unknown report**. Neither can supply
a ban report. Check `g` for missed or evicted rows outside both windows.
The [keyboard regression](../../src/core/syswarden-cli/cmd/alerts_guidance_linux_amd64_test.go)
uses synthetic receipts. See [text output](#read-redirected-alerts) for
the corresponding noninteractive labels.

## Compare receipt ages while paused

Press `m` from the feed, details or another health view. Retained matches
and pending arrivals have separate columns. The display stays paused
while the receipt ages update. Check Gaps (`g`) for missed or evicted
rows. The tables cannot reconstruct those records. Press Esc to return
to the paused selection and `p` to follow arrivals again.

The five bands use the same [UTC boundaries](FLEET_COVERAGE.md#count-receipt-ages-on-a-verified-page)
as fleet triage. The reference here is the current draw. The historical
fleet reader uses its fixed snapshot. An invalid or future receipt time
appears under Clock conflict. A source-reported timestamp cannot replace
the local receipt clock.

## Compare matching rows by source

Press `o` for Stats. The top table counts matching rows still available for
review. The lower table counts matching arrivals waiting while paused.
Switch directly between Stats, Gaps (`g`) and Health (`h`). Press the active
key again or Esc to return to the paused selection. Press `p` to resume.

IPv4 and IPv6 count rows, including repeated addresses. No IP includes
missing and unusable addresses. Context counts usable context filter
keys. Reported counts records with a source timestamp. The tables omit
address values and context keys. An eviction removes a row from its
window. Check Gaps before interpreting changes. These counts establish
neither traffic rates nor enforcement.

## Check receipt times and recent changes

Press `h` even if the current filter matches nothing. The status lines and
pending counts keep updating. Escape returns to the same paused view,
selection and filters. Press `p` to follow new arrivals again.

Compare the UTC date and time of the draw with the last accepted kernel
and WAF receipts. Both times cover the whole session, including hidden and
pending rows. A malformed record or follower diagnostic cannot advance a
receipt. The viewer orders status updates separately for each follower,
so a late update with the same receipt time cannot hide a newer notice.
`none` means the source has supplied no accepted record. A receipt
ahead of the display clock shows `clock conflict`. Neither follower supplies
a heartbeat, so a long silence alone cannot establish a collection gap.

The NFT check start is separate from both receipt times. Below it, Health
shows up to three changes per path, newest first. Local pairs use
input/ingress order. A forwarding change cannot displace a local change or
increase its count. The times mark when the viewer noticed each change.
For example, one delayed refresh can reveal both lines at the same time.

```text
Forward
2026-09-09 12:00:30 stale -> missing
2026-09-09 12:00:30 matched -> stale
```

In this synthetic example the previous observation expired before the
viewer learned that the forwarding chain was missing. The two lines cannot
establish when the chain disappeared or how packets were handled. Check
the current status above the history. `earlier changes omitted` marks a
full history that displaced older changes or a clock reset that cleared
them. The test for [bounded history and navigation](../../src/core/syswarden-cli/cmd/alerts_health_linux_test.go)
uses synthetic observations and simulated terminals.

## Follow related activity

Select a row with an address and press `i`. The `+IP` marker means the
feed now matches that exact normalized IPv4 or IPv6 address. Press `f`
to narrow the results to one source. Press `i` again to remove just the
address filter, even if the table has no matches. A shared address does
not prove a common incident or identity.

Press `s` to match the selected context exactly. The `+CTX` marker can
appear alongside `+IP`. A WAF key includes its case-sensitive service
label. A kernel key includes the module and a complete destination port,
protocol or both. For example, `KERNEL DROP PORT: 22 PROTO: TCP` excludes
UDP receipts and rows without a protocol, even if the table shows the
same port. Inspect **Filter key** in details before comparing rows.
A missing service, incomplete kernel field or unavailable key cannot
start a filter.

All active filters must match. Switching to kernel only while filtering
by a WAF service shows no matches. Press `s` again to remove just the
context, including from an empty view. The [filter tests](../../src/core/syswarden-cli/cmd/alerts_filter_test.go)
cover paused selection, pending counts and independent removal.

Change individual filters on the feed. Escape returns from details or help.
Filtering preserves a paused selection by its session row number when
it still matches. If it disappears, the newest match receives focus.
Restoring the filters brings the original paused receipt back into
focus unless you moved to or inspected another receipt or resumed
following. No matches means there is no receipt to inspect. Press `c`
to return to the entire window. Filtering leaves collection, source diagnostics,
the structure check, the text stream and the pending queue unchanged.

## Account for missing rows

`FOLLOWING` keeps up to 128 rows. `PAUSED` freezes those rows while both
followers continue and their status lines keep updating. A separate buffer
retains the latest 128 arrivals. Resume appends these in delivery order and
selects the newest matching row.

- **Pending** counts arrivals still waiting in the buffer.
- **Missed** counts pending rows displaced before they could enter the table.
  This total remains visible after resuming.
- **Evicted** counts rows displaced during live updates, a step or resume.

**Rows** shows matching rows over retained rows. Pending, missed and evicted
counts cover **both** sources even when filtering. A hidden arrival can
evict the oldest visible entry. Narrow displays can shorten these counts
to P, M and E respectively. A filtered empty table proves only that no
retained entry matches.

For example, 130 arrivals during a first pause leave 128 pending and two
missed. On resume the pending count returns to zero and the missed count
stays at two. These session counters include malformed-record notices.
They cannot account for loss upstream of the viewer. Exiting clears the
window and counters.

### Locate a gap

Press `g` in the feed or details. The first table shows filter matches
over total rows for each follower in the retained and pending windows.
The second shows session losses across all filters. Each loss belongs to
the displaced row's source. An arriving kernel observation can therefore
increase the WAF loss count. A JSON error contributes one WAF row even
though it cannot advance the accepted receipt time.

Read **Unique IPs** and **No IP rows** in retained/pending order. Both
counts cover only matching rows. The same address in a kernel row and
a WAF row counts once within that window. It can count again in the
other window. A row without a usable address counts separately, including
a JSON error or a non-IP observation. Neither number counts people,
incidents or active controls. The view shows counts only.

**IPs in both sources** counts matching addresses seen in both the
kernel and WAF rows of the same window. Several rows from one source
alone contribute zero. A retained kernel row and a pending WAF row do
not overlap until both are in the same window. Filtering to one source
always gives zero. An overlap cannot identify a person or establish that
both sources observed the same request.

For example, consider this paused view filtered to one kernel address.

```text
                  KERNEL       WAF
Retained             1/2     0/126
Pending            32/64      0/64
Unique IPs 1/1 | No IP rows 0/0 (retained/pending)
IPs in both sources 0/0 (retained/pending)
Session losses across all filters
                  KERNEL       WAF
Missed                 2         1
Evicted                0         1
```

Only one of two retained kernel rows matches. Resuming will add the 128
pending rows and displace the current window. The three missed rows cannot
be replayed. The viewer keeps only their counts, so it cannot tell whether
they would have matched the address filter. Check the source status lines
separately for failures before collection.

Use `h` and `g` to switch between Health and Gaps. Escape returns to
the original paused selection and filters. Press `p` to resume. These
views make no additional read. The [gap tests](../../src/core/syswarden-cli/cmd/alerts_health_linux_test.go)
use synthetic events and simulated screens. Installed review is still
required.

## Interpret the evidence

The table, the pending preview and redirected output use the same
report labels. Enter opens the source code and a short explanation.
The code remains available for exact filtering. The address history
keeps compact codes to leave room for nearby receipts.

| Feed label | Code | Evidence to check |
| --- | --- | --- |
| Kernel observation | `OBSERVATION` | Check packet outcomes separately, even for a log marker named DROP. |
| WAF detection | `DETECTED` | Look for a separate response. |
| WAF ban report | `BANNED` | Verify the selected owner, control and expiry independently. |
| WAF simulation or WAF shadow alert | `SIMULATED-BAN` or `SHADOW-ALERT` | Neither establishes a live block. |
| WAF allow report | `ALLOWED` | Check policy intent separately. An allow report cannot confirm block removal. |
| Compliance OK or Compliance drift | `COMPLIANCE-OK` or `COMPLIANCE-DRIFT` | Compare the finding with the approved policy. |
| Unknown report | `UNKNOWN` | The report lacks a recognized, unambiguous action or required ban address. |
| WAF JSON error | `JSON ERROR` | Decoding failed. Check collection gaps. This row leaves the last accepted receipt unchanged. |

Live receipt labels do not establish severity, policy intent, enforcement
success or current protection. The [synthetic regression](../../src/core/syswarden-cli/cmd/alerts_evidence_linux_amd64_test.go)
checks each label and its explanation during inspection and a pending step.

### Read redirected alerts

This candidate changes the human-readable text lines for redirected output
and interrupted-removal fallback. Check local consumers before upgrading.
For example, the following synthetic detection omits address and service
information that the follower could not validate.

```text
[2026-01-01T12:00:00Z] [LIVE] [WAF] [WAF detection] [code=DETECTED] unavailable -> unavailable | Reported unavailable | Enforcement unverified
```

The first timestamp is the UTC receipt time. **Reported** gives the
separate WAF event time when present. The kernel follower supplies no
event time. A quiet follower can remain connected without proving health.
Check **NOTICE** and **ERROR** locally if collection appears incomplete.

Both displays omit raw WAF payloads, malformed input, SSH usernames and
follower diagnostic text. They restrict IPs to valid unscoped addresses and
labels to short ASCII identifiers. A kernel record needs exactly one
complete `SRC` field for the view to show its address. A narrow table can
shorten a field. Open details to inspect it. Treat text output as private
because it can still contain addresses and service labels.

The [historical alert reader](ALERT_INVESTIGATION.md) requires a separately
authorized journal and policy decision. This live window has no journal
replay, source reconnection, incident links or remote selection. [Synthetic component tests](../../src/core/syswarden-cli/cmd/alerts_review_test.go)
exercise keyboard navigation, resize, retention and hostile input. They do
not establish the full joint acceptance criteria for #234 and #255.

## Compare consecutive details

Press Enter on a visible row to pause and inspect it. Use `b` for the
previous visible row or `n` for the next one without closing the details.
The first line gives the position in the filtered window. The session row
below it identifies the original receipt. Movement stops at either edge.
Source, address and context filters remain active. New arrivals stay in the pending
buffer, where overflow can still occur.

Esc returns to the selected row. Press `p` to resume following the newest
matching receipt. The [fleet timeline](FLEET_RECEIPT_TIMELINE.md) uses the
same keys in its expanded view. The live feed reads from oldest to newest
and the historical timeline starts with the newest receipt.

## Inspect the declared operator chain

In declared mode press `h` to open Health. Read the `Declared rules`
line alongside input, ingress and forwarding. For example, a rule
mismatch can coexist with a matched input path. An expired sample shows
`stale`. Refresh the observation before acting. The line is omitted in
host discovery mode. No result demonstrates application reachability.

## Open a retained row by age

Press `m` to pause and inspect receipt ages. Use `]` to start at the
youngest band or `[` at the oldest, then Enter to open the last retained
matching session row in the selected band. Movement skips empty bands and
stops at either end. Clock conflicts have a separate row. Press Esc to
cancel without moving the feed selection.

Pending arrivals are counted separately. Return to the paused feed and
[advance one match](#advance-one-pending-match) or resume to inspect them.
If the selected target changes as the clock advances, the next
draw clears the marker. Pick again before opening a row. Local ages follow
the last draw. [Fleet ages](FLEET_ALERT_SUMMARY.md) use the fixed snapshot.
