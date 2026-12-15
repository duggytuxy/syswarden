# Review local alerts

The interactive `syswarden alerts` command follows new kernel and WAF records
from the current boundary. It reads no earlier history. This part of
[#255](https://github.com/duggytuxy/syswarden/issues/255) uses the keyboard
conventions of the [investigation view](RESPONSE_INVESTIGATION.md#read-the-terminal-view).
It runs locally and offers no response or policy controls.

## Read the display

Check both source lines even when the table is empty. Each follower reports
`LIVE CONNECTING`, `LIVE FOLLOWING` or `ERROR`. A `NOTICE` means the follower
reported a diagnostic. `Last` shows the receipt time of the latest accepted
record from that source in this session. The source and row share the same
timestamp, captured before parsing and waiting for the display queue.
Quiet periods alone establish neither host health
nor acquisition failure. A failed source can leave a gap even while the other
one continues.

The [NFT STRUCTURE line](ENFORCEMENT_HEALTH.md) reports a separate
read-only check of the local kernel. It updates on a quiet stream, during
pause and in details. For example, a failed check followed by a fresh match
can leave this line on a narrow display.

```text
NFT STRUCTURE: matched 12:34:56Z #2 was unknown
```

The UTC time marks the start of the latest check. The count starts at
`#0` and tracks changes to the status or either layer in this session.
The example shows two changes even if the screen drew only once. Repeating
the same result advances the time alone. The count stops at `#999+`.
Wider displays show the layers in input/ingress order. `layers changed`
means the layer results changed while the overall status stayed the same.

A failed or timed-out check shows `unknown`. An observation becomes `stale`
after 30 seconds even if a reader stalls. Both states hide the previous
layers. A clock rollback clears the observation and shows `--:--:--Z`
until a new check. These changes do not move the selection, advance stream
counters or establish the outcome of an individual alert. The text stream
keeps its existing format.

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
| Escape | Return from details to the same selection, or close help. |
| `p` | Pause the display or resume following the newest row. |
| `?` | Open or close keyboard help. |
| Ctrl+C | Exit and stop the followers. |

## Account for missing rows

`FOLLOWING` keeps up to 128 rows. `PAUSED` freezes those rows while both
followers continue and their status lines keep updating. A separate buffer
retains the latest 128 arrivals. Resume appends these in delivery order and
selects the newest row.

- **Pending** counts arrivals still waiting in the buffer.
- **Missed** counts pending rows displaced before they could enter the table.
  This total remains visible after resuming.
- **Evicted** counts rows that have aged out of the table, including on resume.

On narrow terminals the status line puts display mode, missed rows and
pending rows first. Widen the terminal to see all totals if they do not fit.

For example, 130 arrivals during a first pause leave 128 pending and two
missed. On resume the pending count returns to zero and the missed count
stays at two. These session counters include malformed-record notices.
They cannot account for loss upstream of the viewer. Exiting clears the
window and counters.

## Interpret the evidence

Kernel entries show `OBSERVATION`. The WAF column displays reported codes,
including `SIMULATED-BAN` and `SHADOW-ALERT`. A missing or unfamiliar code
shows `UNKNOWN`. A decoding failure shows `JSON ERROR` without advancing
the source receipt indicator. These labels do not establish severity, policy
intent, enforcement success or current protection.

The interactive feed and details omit raw WAF payloads, SSH usernames and
diagnostic text. They restrict IPs to valid unscoped addresses and labels to
short ASCII identifiers. A kernel record needs exactly one complete `SRC`
field for the view to show its address. A narrow table can shorten a field. Open details
to inspect it. Redirected output and the incomplete-removal fallback keep
the existing text format and its disclosure behavior.

This local window provides no journal replay, source reconnection, filters,
incident links or remote selection. [Synthetic component tests](../../src/core/syswarden-cli/cmd/alerts_review_test.go)
exercise keyboard navigation, resize, retention and hostile input. They do
not establish the full joint acceptance criteria for #234 and #255.
