# Reviewing local alerts and historical evidence

Use [local alert navigation](ALERT_NAVIGATION.md) to inspect live receipts
without following a moving row. A historical review has a different source
of truth. It starts with an authorized selection of original bytes. The
[inactive fleet view](FLEET_ALERT_VIEW.md) can project the resulting events
under an independent read decision. Neither a displayed label nor a signed
copy establishes that the host enforced an action.

Only the interactive CLI changes installed behavior in this development
slice. There is no automatic conversion, dashboard, new listener, rule
change or v5 release. The v4 baseline and its evidence remain unchanged.

## Stage one historical selection

The [migration API](../../src/core/syswarden-core/alertmigration/prepare.go)
covers the frozen v4 event format in the [event contract](EVENT_ENVELOPE.md).
It does not infer a parser version from a filename or accept arbitrary logs.

1. Preserve the original source and its record boundaries. An independent
   inventory supplies the ordered records, exact SHA-256 of each record,
   event and source IDs, receipt times and the starting journal cursor for
   one node and epoch. Check completeness against that inventory outside the
   converter. An embedded timestamp cannot supply a trusted receipt time.
2. Call `Prepare` before opening a destination. One invalid record rejects
   the selection. Limits are 128 events, 16 KiB per original, 1 MiB of
   originals and 2 MiB of framed output. Repeated event IDs fail. Equal
   observations with distinct IDs retain their separate positions.
3. Review `Plan.Review()` against the independent inventory and expected
   projection. Check both cursors, counts, sizes and full segment digest.
   A changed order changes the proposal. Missing layer, severity, policy
   or control knowledge stays unavailable. `Plan.Events()` is a private
   copy that can still contain addresses. Keep it out of display output.
4. Provision a dedicated empty directory owned by the effective user with
   mode `0700`. Independently approve the destination, the review, its
   derived name, the current checkpoint authority and the expected successor.
   Supply the pinned checkpoint and signature. Do not copy trust from the
   candidate. The caller authenticates and holds the directory descriptor
   throughout the operation and excludes uncooperative writers.
5. [Stage](../../src/core/syswarden-core/alertmigration/stage_linux.go)
   verifies the proposed publication before creating anything. The journal
   checks emptiness under its writer lock, appends frames, compares the
   frozen bytes and publishes the checkpoint. Reopening must reproduce
   the expected redacted receipt. The active anchor never changes.

### After an interruption

Rebuild the plan from the preserved originals and the same trusted inputs.
Use `Recover` on the original staging directory. A complete publication
with the selected successor returns the same historical receipt. This does
not prove a lost sync or authorize activation. A prefix, orphaned checkpoint,
pending file, changed content or different signer requires reconciliation.
Preserve the directory and all bytes. A repeated `Stage` cannot fill a gap
or overwrite an existing destination. Use a newly reviewed empty directory
for a fresh copy. The original installation remains the rollback source.

[Tests](../../src/core/syswarden-core/alertmigration/stage_linux_test.go)
cover the six frozen events, each unsigned prefix including the empty file,
a valid signed reopen, an orphaned checkpoint and altered selections.
These are filesystem and component checks. Native power loss, installed
upgrade, policy and HA migration, rollback and old interface retirement
remain open under #235.

## Check the evidence inventory

The [signature inventory](SIGNATURE_INVENTORY.md) pins 78 rules for #242.
The [offline checker](../../scripts/ci/v5_alert_evidence.py) tracks 1,005
rule checks plus 16 cross-component checks per selected Linux AMD64 package
and profile. It uses the [existing matrix](SCOPE_AND_AUTHORITY.md#native-support-matrix).
The empty template contains 1,021 missing results. This is a count of
required positions in this index, not a count of observed product failures.

Use a private working directory and a trusted checkout. Obtain `SOURCE`
(the full Git commit), `ARTIFACT_SHA256`, `PROFILE` and `PACKAGE` from an
independently reviewed candidate record. Provide `INDEX_SHA256` separately
from the trusted review of the completed private index. The checker reads
up to 512 KiB plus one byte from standard input. It never follows a record
link or downloads anything.

```sh
python3 -B scripts/ci/v5_alert_evidence.py --template \
  --source "$SOURCE" --artifact-sha256 "$ARTIFACT_SHA256" \
  --profile "$PROFILE" --package "$PACKAGE"

python3 -B scripts/ci/v5_alert_evidence.py --index-sha256 "$INDEX_SHA256" \
  --source "$SOURCE" --artifact-sha256 "$ARTIFACT_SHA256" \
  --profile "$PROFILE" --package "$PACKAGE" < "$PRIVATE_INDEX"
```

Keep the template order and field set. Each `passed`, `failed` or `skipped`
entry requires the SHA-256 of a distinct check-specific record. Leave
`missing` entries with a null reference. The checker rejects reused
references and unexpected fields. It prints only counts and the IVV status.

| Review exit | Meaning |
| --- | --- |
| 0 | All slots reference reported passes. The records still require verification. |
| 1 | At least one result is missing, skipped or failed. |
| 2 | Invalid input, mismatched pins or inventory drift. No summary is available. |

A hash binds bytes. It does not authenticate a signer, verify the referenced
records, select the release scope or establish native effects. Even a full
index returns `ivv: not_assessed`. The [validation plan](VALIDATION_PLAN.md)
still requires independent review, real installed evidence, the reviewed
impact decision and protected acceptance under #236. Never publish a private
index, its evidence or operational inputs as CI artifacts.

## Reproduce the component checks

From the repository root on Linux AMD64 with the project toolchain, run
the following checks as an unprivileged user.

```sh
go test -p=1 -race ./src/core/syswarden-core/alertmigration ./src/core/syswarden-core/alertview
go test -p=1 -race -run Alert ./src/core/syswarden-cli/cmd
python3 -B scripts/ci/v5_signature_inventory_test.py
python3 -B scripts/ci/v5_alert_evidence_test.py
```

## Reviewing reported bans

Press `b` in the feed to select explicit WAF ban reports. Press it again
to clear the source filter. IP and context filters stay in effect. Press
`c` to clear all filters. In details, `b` and `n` still move between visible
rows. A kernel observation or a simulation cannot enter the ban filter.

Both interactive and text output require an explicit `BANNED` action and
a usable host address. Ambiguous action, address, jail or timestamp keys
prevent a ban label. The receipt only records what the sensor reported.
Check [current control evidence](ACTION_AND_CONTROL.md) independently.

## Follow one address through visible receipts

In `syswarden alerts`, press Enter on a receipt with a usable address.
Press `[` for the previous visible receipt with the same address or `]`
for the next one. Both keys stop at the edge. The current row number,
reported WAF bans and kernel observations count only matching addresses
in the frozen, filtered table. Press `b` or `n` in details to return to
ordinary row navigation.

A WAF ban filter limits this comparison to reported bans. To include
both sources, press Esc and clear filters with `c` before reopening the
row. Pending and evicted observations never contribute to the comparison.
Ambiguous WAF keys cannot supply a join address. The viewer preserves
receipt order even if source clocks disagree. Two events with the same
IP need not involve the same person or share a cause. No count establishes
that a rule remains active.

## Read the address history

Press Enter on a receipt with a known source IP, then press `a` for the
address history. The panel shows up to seven nearby receipts in arrival
order. The marker follows the selected receipt. Use `[` and `]` to move
within that address. Press `a` or Escape for the selected detail, or `p`
to resume following the feed.

The totals cover all visible receipts for that address, including rows
outside the seven shown. The frozen table and its active filters determine
the population. Pending, missed and evicted receipts and unavailable
addresses do not contribute.

| Counter | Receipts included |
| --- | --- |
| WAF bans | Explicit ban reports |
| Simulated | Simulated bans |
| Shadow | Shadow alerts |
| Other WAF | Other WAF observations, including detections, allowed events and unknown actions with a usable address |
| Kernel | Kernel observations for the same address |

Each receipt contributes to one counter. A simulation, shadow alert or
kernel observation cannot confirm the duration or removal of a WAF ban.

## Compare receipt and event times

Press `t` in address history to switch from context to times. **Reported
UTC** shows the source timestamp when available. **Since prior** compares
local receipt times for consecutive matches in the frozen, filtered
history. The previous match can be above the seven displayed rows.
**First** marks the first match in the view. **Earlier** means the local
receipt time went backward. Keep the receipt order even if clocks disagree.

These intervals cannot establish a ban lifetime. Press `t` again for the
context columns or Esc for the selected detail. Neither changes the filters.

## Read the context for an address

In a paused receipt detail, press `a` to see the service or kernel
context next to each receipt. A validated kernel context can retain
both the port and protocol. Missing or ambiguous context appears as
`unavailable`. The history does not print source lines or WAF payloads.

The filter notice applies to counts and navigation. A session gap warns
that the queue or retained window has dropped receipts. Those gaps cannot
be assigned to the selected address. Pending receipts remain outside the
frozen history. Use `[` and `]` to move and Esc to return to the detail.
A reported ban still needs independent verification of its current state.

## Follow one service for an address

In a receipt detail or its address history, press `{` for the previous
receipt with the same IP and context or `}` for the next. The history
shows the position among those matches when more than one exists.
Other visible receipts stay in place. The feed filters do not change.

The match requires the same source and exact WAF service or kernel
context. For example, TCP and UDP receipts for the same port stay
separate. Missing or ambiguous context disables these jumps. Use
`[` and `]` to compare all visible receipts for the IP again.

## Find reports of a ban without changing the feed

From a detail or its address history, press `<` for the previous WAF
ban report for the same IP or `>` for the next. In history, **Ban report**
shows the selected report's position among those visible for the address.
The surrounding observations stay in receipt order. The keys stop at
the first and last matching report. Active filters still apply.

Only explicit `BANNED` receipts qualify. Simulations, shadow alerts,
ambiguous records, kernel observations and pending arrivals cannot
supply a target. A reported ban does not establish current enforcement.
Up to three nearby receipts appear when long kernel contexts require
extra space. Press Esc to return to the selected detail.

## Review receipts after a WAF ban report

In address history, press `r` to count receipts after the latest visible
ban report at or before the selection. The interval ends just before
the next visible ban report for that IP or at the end of the frozen
view. The counts include receipts later than the selection. A filter
can hide a report and join two intervals. Clear filters to check.

Use `<` and `>` to compare reports or `[` and `]` to inspect receipts.
Press `r` again to restore the previous columns. Pending arrivals stay
outside the review. An allowed observation after a ban report cannot
establish expiry, removal or a failure to block.

On a later receipt, **To selected receipt** measures local receipt
time from the visible ban report to the selection. It ignores source
timestamps. **Clock reversed** means the selected row arrived later
in the stream but has an earlier local timestamp. **Unavailable**
means a required receipt time is missing. Keep the receipt order.
Changing filters can change the starting report and the interval.
If the pending queue overflows during review, the session gap warning
appears without moving the selection or closing help.

For a later WAF receipt, **Selected service** shows which group below
includes that row. A kernel receipt has no WAF service comparison.

**WAF service** compares each later WAF receipt with the service on
the ban report. **Same** requires an exact service match, even when
two short feed labels look alike. **Other** counts a different known
service. **Unknown** means either service is unavailable. Kernel receipts
remain separate. Selecting a later receipt within the interval leaves
the comparison anchored to the report. Filtering can change both the
visible interval and its counts.

In ban review, press `)` for the next receipt counted under **Same**
or `(` for the previous one. **Match** gives its position among the
later receipts for that service and IP. From a receipt for a different
service these keys still use the service on the ban report.
The jumps stop at the ends of the interval. Use `<` to return from a
match to the ban report, or press `r` to inspect the surrounding history
with the match selected. A missing service never supplies a match.
The keys leave the filters and pending receipts unchanged.

### Find later allows and detections for the reported service

In ban review, press `u` for the next **ALLOWED** receipt or `d` for the
next **DETECTED** receipt for the IP and exact service on the visible ban
report. Use `U` or `D` to step back. The counts beside these keys exclude
other services, kernel observations, simulations and shadow reports.
The broader WAF counts above them still cover all visible services.

The keys stop at the edge of the visible report interval. Review active
filters and session gaps before drawing conclusions. A later allowed
receipt alone cannot show whether a ban was installed or removed.
