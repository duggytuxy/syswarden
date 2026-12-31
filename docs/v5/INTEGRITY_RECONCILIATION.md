# Reconciling file integrity changes

[WP05](https://github.com/duggytuxy/syswarden/issues/227) adds an inactive
Linux AMD64 [monitor](../../src/core/syswarden-core/integrity/monitor_linux_amd64.go).
It compares a bounded selection to an [operator-approved baseline](INTEGRITY_BASELINES.md).
It grants no authority to approve files, alter policy or change firewall rules.
There is no installed collector, scheduler, CLI or native transaction witness yet.

## Example

An operator approves a configuration file. A package update replaces it with
an identical copy. Even if the notification is lost, the next full comparison
reports a different inode at the approved path. A separately authenticated
transaction can explain the change. Every later comparison still reports
drift until the operator explicitly approves a replacement or restores the
approved state. A package name or an installation timestamp cannot explain it.

## Monitor contract

For an enrolled name under a trusted parent, use the
[location-bound monitor](INTEGRITY_LOCATION.md#handle-loss-of-coverage).
For several enrolled names, [check the entire path](INTEGRITY_LOCATION.md#enroll-the-full-path).
All modes reject a first scan earlier than the approved proposal.

1. Recover both protected baseline heads, the signed record and its independent
   historical authority. Obtain a trusted root descriptor and exclusive use of
   a recovered [journal](JOURNAL_STORAGE.md) and its next cursor. Keep the
   journal outside the observed selection. Verify current enrollment, privileges,
   revocation and filesystem assumptions independently.
2. Call `NewMonitor` with those inputs. It verifies the record and holds its
   own root descriptor. Serialize policy and head changes with observation.
   Resolve the current protected head separately for each `Poll`. Close the
   monitor on every exit. Copies share its state. The caller retains the journal.
3. Poll immediately on startup, regularly for notifications and no later than
   `NextScan`. Supply a cancellable context and optional independent package
   evidence. Each call performs at most one scan. It can drain one batch
   before deciding to scan and one after capture.
   An idle result has `Scanned=false` and `Complete=false`. It confers no
   freshness. Apply a bounded polling rate and reserve journal capacity.
4. Only use a complete, acknowledged comparison. Store the returned cursor
   under the caller's protected checkpoint policy, including after an
   acknowledged incomplete scan. An empty deadline requests a retry after
   addressing the error. A changed protected head, backward clock or failed
   monitor requires reopening with verified inputs. On `ErrAudit` stop,
   preserve the private history and [reconcile the journal](JOURNAL_RECOVERY.md).
   A partial append may have persisted earlier signals. Never infer coverage
   or retry a write from an uncertain position.

### Interrupted journal handoff

The monitor verifies the [active writer](JOURNAL_STORAGE.md#check-the-live-writer)
when it opens and after draining hints, before an idle return or a new
comparison. This check can read up to one segment of acknowledged data per
poll. Include that cost in the polling budget. Each event append also checks
the expected position and the stored bytes.

If another producer advances the writer during a drain or a comparison,
the monitor stops with `ErrAudit`. Every copy loses access to the cursor,
next deadline and private file rows for that call. Closing or freezing the
writer also invalidates an idle poll. A stopped monitor cannot account for
further notifications. Record the interruption independently, close the
monitor and reestablish the protected position before restarting.
The [handoff tests](../../src/core/syswarden-core/integrity/writer_linux_amd64_test.go)
reject a restart at the old cursor. From the independently known new
position, the first scan records `fim_stale` before reporting file drift.

### Coverage budget

The first poll always scans and reports a stale checkpoint. Restarts do not
reuse pre-restart coverage. Every completed comparison schedules another
scan 60 seconds from its **start**. Earlier hints trigger a fresh comparison.
Either monotonic time or UTC can force the deadline. A late start records
a gap even if the new scan succeeds. A scan consuming its whole interval
is incomplete. Failed scans do not advance coverage. The next poll retries
even without another hint.

After draining notifications and verifying the journal writer, the monitor
checks both clocks again. A dirty hint, overflow, retry or scheduled call
can also start late. If the poll entered a second before the deadline but
the drain ended just after it, expect `fim_stale` even when the comparison
finds all changes. The next deadline runs from the new start time. The
60-second work budget still includes the drain and writer check. If they
consume the full interval, the monitor records incomplete coverage before
file capture. Address the delay and retry, even without another hint.

An idle return saves the last clock sample without renewing coverage. A
clock reversal during the drain or across polls stops the monitor with
stale, incomplete coverage. Keep the recorded loss signals. See the
[drain boundary tests](../../src/core/syswarden-core/integrity/review_inputs_linux_amd64_test.go).

A trusted scheduler can call `Reconcile` for one complete scan before the
deadline even without a hint. For example, reserve five seconds by targeting
`NextScan.Add(-5 * time.Second)`. Set the margin from measured scheduler,
storage and load behavior. A successful early scan schedules its next deadline
from the actual start. A late start still reports a gap. Apply the same rate,
capacity and authorization limits to both methods. No timer runs inside the
monitor.

The budget governs scan starts. Completion and journal synchronization
also cost time. The caller must supervise scheduling delays, blocked I/O,
clock quality and suspend or restart gaps. A missing poll produces no event
until observation resumes. A change that appears and disappears between
comparisons can be missed. These checks do not provide an atomic snapshot.

The [inotify reader](../../src/core/syswarden-core/integrity/notify_linux_amd64.go)
watches the approved root, parents and files. Up to 513 watches share a
private nonblocking queue. Installation temporarily pins all selected
components and can require 517 additional descriptors. Each drain makes at
most eight reads of 4 KiB, at most 64 KiB across both drains. Overflow or
an exhausted budget at entry forces a scan and replacement of the watch
set. Watch setup failure leaves scheduled scans active. Reinstallation
is attempted on the next scan. Kernel queue limits, procfs trust and
operating system resource budgets still apply.

### A notification arrives during capture

A second bounded drain checks for changes before the final location and
clock checks. A selected change, overflow, invalidation or read failure
withholds all rows, attribution and the next deadline. Keep the acknowledged
`fim_incomplete` and any accompanying warnings. A lost watch also records
`fim_scan_only`. After a successful audit and a recoverable interruption,
poll again at the configured retry rate. The retry compares the complete
selection even if the second drain consumed the only notification.
A failed watch close stops the monitor.

The [live queue tests](../../src/core/syswarden-core/integrity/scan_loss_linux_amd64_test.go)
exercise a write, same-content replacement, local drain exhaustion and an
unrelated name. They do not measure installed load or kernel overflow.
A change after the final drain can still arrive on the next poll.

For [later incident review](INTEGRITY_REVIEW.md), retain the owned copy from
`Observation.PrivateFiles()` under the same private custody as the approval.
It is available only for an acknowledged complete scan. This component does
not persist those rows. Do not log them or infer missing rows from the journal.

## Interpret the private journal

| Observation | Meaning and response |
| --- | --- |
| `fim_stale` | No prior coverage, missed deadline, clock anomaly or changed protected head. Investigate the gap. |
| `fim_overflow` | Kernel loss or local drain budget exhausted. Notification history may be incomplete. |
| `fim_invalidated` | Detached or unreliable watch set. Inspect the next scan and notification availability. |
| `fim_scan_only` | No complete watch set. Only scheduled comparisons remain available. |
| `fim_incomplete` | No usable comparison. Investigate scope, access, resource limits, cancellation and timing. |
| `fim_match` | All selected entries matched at comparison time. Any preceding gap remains recorded. |
| `fim_drift` | At least one approved entry differed. Review the indexed changes and independent evidence. |

The result uses zero-based selection indexes. A repeatedly absent path
(`ENOENT`) can represent deletion, a missing parent or a rename. Unsafe
links, mount crossings, unstable reads and unsupported objects invalidate
the entire comparison. An absent path can never enter a baseline.
Replacement compares device and inode. Content compares size and SHA-256.
Metadata covers UID, GID, mode and visible extended attributes. Retain the
[capture limits and assumptions](INTEGRITY_BASELINES.md), including possible
access time updates. Inode reuse can hide a byte-identical replacement.

Gap and incomplete events reference the approved record digest. Completed
events reference the observation digest. No path, package name, raw message,
operator identity, severity or enforcement verdict enters these fields.
The common event still carries the node identity. Keep it private.

## Replay a contiguous scan

Start with the [recorded approval](INTEGRITY_BASELINES.md#replay-a-recorded-approval).
Use [`AuditPosition.VerifyScan`](../../src/core/syswarden-core/integrity/audit_replay_linux_amd64.go)
on one complete group at a time from the same exclusive producer. Retain
the exact frame bytes, the independently authenticated end cursor for
each group and the original signed baseline. Supply the private file
rows for a completed comparison and independent package evidence when
available. For an incomplete observation pass nil for both.

Each group has up to four optional signals in order, followed by one
terminal event. All timestamps must agree within that group. The first
group after approval must report stale coverage. Inspect `Stale`,
`Overflow`, `Invalidated` and `ScanOnly` even when `Complete` is true.
An incomplete group can preserve a clock reversal warning without
lowering the time bound on later comparisons. It has no file verdict.
Use `Next` only after a successful read. Idle polls add no frames.

A missing terminal event, changed protected head, reordered signal or
intervening record stops this review. Preserve all bytes, including any
partial group. Investigate the discontinuity separately and never skip
to the next apparent match. The reader accepts at most two frames for
approval and five per scan, with input budgets of 64 KiB and 160 KiB
respectively. It neither observes live paths nor establishes service
continuity. The [component tests](../../src/core/syswarden-core/integrity/audit_replay_linux_amd64_test.go)
replay an interrupted scan, monitor restart, missed notifications and
package-associated drift under one approved baseline.

## Review a complete scan window

Use [`VerifyAuditWindow`](../../src/core/syswarden-core/integrity/audit_window_linux_amd64.go)
when the entire authenticated window belongs to one producer. Start at
the proposal, followed by its approval and one to 32 scan groups. Cap the
input at 162 frames and 5,184 KiB before reading it. Supply the original
approval and both protected heads as for a single scan. Authenticate both
journal boundaries, the signing key and the producer separately.

For each completed comparison in order, supply an `AuditComparison` with
its independently pinned terminal sequence and retained file rows. A
supplied package witness must verify. Omitting it leaves attribution
unknown. An incomplete scan consumes no private rows. The
[window tests](../../src/core/syswarden-core/integrity/audit_window_linux_amd64_test.go)
cover a canceled scan followed by a restart, drift with and without
package evidence, and another cancellation. All six reports survive,
including the initial match. Each gives the terminal sequence, completion
state and four warning flags. File details stay private.

If any group fails or the window exceeds the limits, discard the review.
Do not treat an omitted comparison, a trailing warning without a terminal
event or extra evidence as an empty interval. An incomplete terminal
event is a valid report of missing coverage. To compare the reports
against signed incident proofs, use the
[private history reader](INTEGRITY_HISTORY_REVIEW.md#audit-every-scan).

### Retain every acknowledged attempt

For a live private investigation, call [CollectScans](../../src/core/syswarden-core/integrity/scan_history_linux_amd64.go)
with the protected head, cursor immediately after approval, final cursor
and one to 32 ordered observations. Keep each acknowledged interruption,
including an incomplete tail. Exclude idle polls. A partial append supplies
no receipt and requires journal recovery. Omitted, reordered or duplicate
attempts cannot span the original cursor pair.

The resulting `ScanHistory` keeps private rows in this process only.
Use `Comparison` with the full native event reference for an owned copy
of one selection. Use `VerifyAudit` with the signed approval and independently
authenticated bytes and cursors for the **whole** window, starting before
the proposal. It checks every group boundary and terminal event and
replays the original rows. The reports disclose warnings and completion.
Verify package witnesses separately before relying on any association.

The [receipt test](../../src/core/syswarden-core/integrity/scan_history_linux_amd64_test.go)
records a match, cancellation, detected change and second cancellation.
Even a valid interval ending at the final cursor cannot replace the complete
window. Follow the [incident review](INTEGRITY_REVIEW.md#audit-the-window-around-a-live-comparison)
to verify the checkpoint and incident together. Preserve original evidence
separately for restart.

### Compare scans across a replacement

After [verifying two consecutive approvals](INTEGRITY_BASELINES.md#verify-an-approved-replacement),
call `Reports()` on the successful audit. Each publication must begin
with its own proposal and approval and include one to 32 scan groups.
Apply the 162 frame and 5,184 KiB limits to each publication separately,
along with any tighter trusted limits. Both first scans must report stale
coverage. Keep the reports private and in generation order.

The [replacement fixture](../../src/core/syswarden-core/integrity/replacement_linux_amd64_test.go)
observes the same changed file twice before a new operator approval.

| Generation | Terminal sequences | Drifts | Attributed | Last result |
| --- | --- | ---: | ---: | --- |
| 1 | 4, 5, 6, 10 | 2 | 1 | Canceled scan after overflow and invalidation, with no active watches |
| 2 | 14 | 0 | 0 | Match with a stale warning |

`Drifts` counts completed comparisons that found a change. `Attributed`
counts the subset with a verified package witness. These counts cannot
establish how many distinct files or transactions changed. In this example
omitting the witness leaves two drifts and zero verified associations.
Supplying a contradictory witness withholds both reports. The later match
cannot remove the earlier [coverage gaps](OPTIONAL_OBSERVATION.md#apply-file-monitor-warnings).

For [replay after restart](INTEGRITY_BASELINES.md#read-a-replacement-after-restart),
supply every completed comparison and its terminal sequence. Retain the
warning frames and the incomplete terminal event for a canceled scan.
Do not invent a file row for that scan. A witness missing from the
outset leaves attribution unknown. Losing a supplied witness during
the read invalidates both reports.

The [reopen fixture](../../src/core/syswarden-core/integrity/retained_linux_amd64_test.go)
suppresses a notification, advances the test clock to the scan deadline
and observes drift. It then simulates overflow and cancellation, rotates
the operator key and reopens the local custody store. The earlier drift
and incomplete scan remain visible beside the later match. These checks
use synthetic timing and package evidence.

To join these reports to a single incident, use the
[replacement review](INTEGRITY_HISTORY_REVIEW.md#follow-one-incident-across-a-replacement).
Join each completed scan to its private explanation by terminal sequence
within its generation. Retain the other scan rows with their warnings.
In the [directory interruption test](../../src/core/syswarden-core/incident/integrity_replacement_linux_amd64_test.go),
an incomplete scan precedes drift at restart. A separate operator approval
then makes the new contents match. Dropping either earlier comparison
withholds both generations even if every remaining proof verifies.

### Compare after a replacement restart

After [restarting the monitor](INTEGRITY_BASELINES.md#restart-monitoring-after-an-approved-replacement),
resolve the head again and call `Poll` immediately. The first call
compares the full selection even without a notification. Retain the
stale warning alongside the result. A clock earlier than the last
verified comparison or later recorded interruption stops the monitor
with incomplete coverage. Approval time alone cannot establish that
boundary. Schedule the next poll by `NextScan` and close the monitor
before freezing its writer.

For private replay, start with `ReplacementAudit.RestartPosition()`
and use `VerifyScan` with independently authenticated frames and end
positions. The [restart tests](../../src/core/syswarden-core/integrity/restart_linux_amd64_test.go)
change a file while monitoring is stopped, suppress a later rename hint
and advance a synthetic clock to the deadline. They verify the signed
successor after commit. They do not measure installed scheduling delays.

To compare **all receipts from one restart** with its signed publication,
retain the preceding `ReplacementAudit` and call `CollectScans` on every
acknowledged attempt in the new writer. Include any final incomplete
attempt. Under a private grant for both histories, call
[ScanHistory.VerifyRestart](../../src/core/syswarden-core/integrity/scan_restart_linux_amd64.go)
with the prior review and the new `AuditPublication`. Resolve its approval,
checkpoint anchors, key authority and limits independently. Leave
`Comparisons` nil. The local receipts supply the private rows.

The review checks the signed continuation, the preceding time floor,
the first stale warning and the remaining generation allowance.
`RestartScans.Reports` returns the new warnings and completion states.
A missing receipt, truncated publication or disputed signature withholds
every row. This check requires the same journal signing key as the last
reviewed publication. Use full retained history review for key rotation,
package attribution or recovery after losing the in-process receipts.
The [signed continuation test](../../src/core/syswarden-core/integrity/scan_restart_linux_amd64_test.go)
covers a scheduled change after a missed hint and a canceled final scan.
Publication custody and restart authorization remain separate.

When the reviewing process still holds **all receipts across several
restarts**, pair each `ScanHistory` with its corresponding signed
`AuditPublication` in a `RestartPublication`. Keep `Comparisons` nil.
Call [VerifyRestartSeries](../../src/core/syswarden-core/integrity/scan_restart_linux_amd64.go)
with the preceding verified history, the ordered series and the latest
independently protected end anchor. Authorize the entire read. The check
preserves the clock floor through interruptions, requires a fresh stale
warning at every restart and counts all groups against the same limit.
A valid prefix cannot satisfy a later end anchor. Reject the entire
result on any error and preserve the original records.

The [three-restart test](../../src/core/syswarden-core/integrity/scan_series_linux_amd64_test.go)
reopens private custody after each publication, keeps a canceled middle
attempt and detects drift after the last restart. It also checks missing,
reordered and repeated publications. The series cannot recover receipts
after process loss or establish installed service timing.

For repeated restarts, retain each signed publication and use
`ReadReplacementHistory` with the [original approvals](INTEGRITY_BASELINES.md#restart-monitoring-after-an-approved-replacement).
Each later publication must start with a stale warning and contain at
least one complete group. A group can end in `fim_incomplete`. Preserve
its time and warnings even when there are no comparison rows. The
replacement generation report includes all these groups. When checking
coverage by generation, use the latest committed end anchor for the
second assessment.

Budget 32 groups across the replacement and its successors, including
failed scans. A restarted monitor subtracts every previously verified
group and charges each newly acknowledged group once. An idle poll
uses no allowance. The last group sets `HistoryFull` and clears
`NextScan`, even when the comparison ended in `fim_incomplete`.
Check that flag alongside any scan error. Save the final observation,
close the monitor and preserve the signed publication for review.
All copies stop polling and the next restart refuses a new writer.

The [limit test](../../src/core/syswarden-core/integrity/successor_linux_amd64_test.go)
replays the final drift or interruption after two restarts and checks
that another call records no extra frame. Standalone monitors still
require the scheduler to track the review budget.

Before rotation, the restarted monitor checks that the new writer could
at least hold the stale warning and a minimal match. Budget extra space
for warnings, timestamps and package attribution. Before each append
group the monitor checks the exact encoded size against both remaining
limits. If either is insufficient, it stops without writing part of the
group. Record the coverage gap separately. No append attempt or scan
result exists for that group. Preserve the earlier complete groups and
reconcile before resuming.

Check `JournalFull` on each acknowledged restart group. When even a
minimal match cannot fit, the monitor clears `NextScan` and stops all
copies. Save the final observation and close the monitor. If `HistoryFull`
is clear, a separate authorized publication, commit and restart can
continue the same generation. The first new scan still reports stale
coverage. A clear `JournalFull` flag cannot guarantee space for another
group with warnings or attribution.

The [capacity tests](../../src/core/syswarden-core/integrity/successor_linux_amd64_test.go)
reopen the signed prefix after refusals one frame or one byte short.
With exact capacity, the overflow and incomplete scan survive reopening.
Physical storage failures can still interrupt a write. Standalone
monitors retain their existing per-frame checks.

The [repeated restart fixture](../../src/core/syswarden-core/integrity/successor_linux_amd64_test.go)
reopens private custody after each commit. It verifies two observations
of drift, one synthetic package association, a canceled scan after a
simulated overflow and a backward clock step. A later comparison still
reports drift without inheriting the earlier package association.

### Distinguish recurring drift from a new change

After `VerifyRestartSeries`, obtain permission to compare the private
selections across the entire series. Call
[`RestartScans.Timeline`](../../src/core/syswarden-core/integrity/scan_timeline_linux_amd64.go)
with the independently resolved replacement approval, one `ScanAssessment`
per attempt and one `RestartInterval` per publication. Verify all boundaries
and [native reports](OPTIONAL_OBSERVATION.md#trace-the-source-of-a-coverage-warning)
independently. A disputed input withholds the entire timeline.

Read `Report.Complete` first. Only complete rows compare files.
`Drift` compares the current selection with the signed approval.
`PreviousSequence` points to the preceding complete comparison within
this series. Zero means no earlier comparison is available for this row.
`ChangedIndexes` lists the selection indexes whose exact file records
differ between those two observations. Keep the restart markers and
intervening incomplete attempts with each result.

| Observed state | Drift against approval | Change since previous comparison |
| --- | --- | --- |
| First match | None | No earlier comparison |
| Missing file | Missing | File changed |
| Interrupted scan | Unknown | Unknown |
| Still missing | Missing | No difference between observations |
| Original file restored | None | File changed |

The [synthetic test](../../src/core/syswarden-core/integrity/scan_timeline_linux_amd64_test.go)
recovers these five rows from a signed publication. Matching endpoints
cannot establish continuous coverage, identify a package transaction
or determine what happened between comparisons.

### Recover a timeline from committed publications

If the reviewing process lost its local receipts, use
[`LocationPolicy.ReadRestartTimeline`](../../src/core/syswarden-core/integrity/retained_timeline_linux_amd64.go).
It reads the committed history without opening a new writer. Obtain
permission to compare all private selections, package witnesses and
native reports for the same interval. Keep the inputs and authority
stable until the call returns.

1. Supply the trusted parent, journal directory and custody backend used
   for [retained review](INTEGRITY_BASELINES.md#read-a-replacement-after-restart).
   Recover the adjacent previous and replacement approvals and all
   subsequent committed restart publications in order.
2. Supply the retained `AuditComparison` for every complete comparison,
   including the original private file rows and any independent package
   witness. An interrupted group takes no comparison. Preserve the
   32-group limit across the replacement and all restarts.
3. For the successors only, supply one `ScanAssessment` per attempt and
   one `RestartInterval` per publication. Keep the two cursor pins even
   for a [missing assessment](OPTIONAL_OBSERVATION.md#trace-the-source-of-a-coverage-warning).
4. Read the returned attempts in order. `Manager` names a package manager
   only when its witness verifies against that comparison. Complete rows
   without a verified witness say `unknown`. An interrupted row has no
   manager. A disputed witness or a missing comparison withholds the
   entire result. Preserve the inputs for review.

The [recovery test](../../src/core/syswarden-core/integrity/retained_timeline_linux_amd64_test.go)
reopens custody after each of three publications. A file stays absent
through two comparisons, only one of which has a synthetic DEB witness.
A canceled scan separates those observations from the restored file.
The signed approval stays unchanged. This replay cannot recover lost
private comparisons, account for uncommitted attempts or establish
installed recovery after process loss.

### Reconstruct a missed scan deadline

For either restart timeline, retain the UTC `Observation.Started` time
of each complete comparison independently with its two group cursors.
Authorize review of those times and set `ScanAssessment.CompletedStart`
on the corresponding rows. Leave it zero for an interrupted attempt or
an unknown start. The journal signs the terminal instant. Only a local
receipt can also check an exact start against the running monitor.

Read `Timing` on each attempt. A zero value means unknown timing.
`Due` is the preceding complete start plus 60 seconds within this
restart. An interruption leaves that deadline in effect. A restart
or a complete comparison with an unknown start leaves the next deadline
unknown. When `Due` is known, `LateBy` measures wall time beyond it.
Keep every signed warning, even at zero delay. The monitor also checks
its monotonic clock and charges the initial drain to its work budget.

The [timing test](../../src/core/syswarden-core/integrity/scan_schedule_linux_amd64_test.go)
finds a missed change one nanosecond past the deadline after a canceled
scan. Both the local and reopened timelines preserve the delay. A late
start without a stale warning, a start before a previous decision or a
comparison consuming its whole interval withholds the timeline. Check
the independent scheduler history before retrying. This synthetic clock
exercise leaves installed scheduling and recovery times unmeasured.

## Authenticated package evidence

An independently authorized witness must verify the native transaction and
its exact relationship to the observed selection. Resolve its trusted scope,
manager (`deb`, `rpm` or `apk`), key and validity window separately. Pin the
authenticated transaction digest independently. Never derive either trust
input from the submitted statement. Use distinct validated keys for the
operator, package witness and journal. Preserve the native evidence privately.

- Hash the ASCII domain `syswarden/integrity/observation/v1`, one zero byte,
  the 64 lowercase ASCII hex characters of the approved record digest and
  the compact Go JSON array of all current `File` records in approved order.
  Use SHA-256. An absent record keeps its path with every other field empty.
- Set `change_sha256` to that digest. The canonical
  [package statement](../../src/core/syswarden-core/integrity/attribution_linux_amd64.go)
  also binds node membership, scope, generation, signed record, transaction,
  manager, key ID and SHA-256 of the signer public key. Use compact struct-order
  JSON, at most 4096 bytes, canonical decimal generation and UTC RFC3339Nano
  timestamps. The interval includes issue time and excludes expiry. It must
  fit the authority window and last at most five minutes.
- After verification, the witness signs `PackageSigningMessage` with Ed25519.
  It covers `syswarden/integrity/package/v1`, one zero byte and the exact
  statement. Supply that evidence on a subsequent comparison of the same
  selection. The monitor evaluates freshness at scan completion.
- Only a matching drift can carry `manager.transaction_digest` in
  `context.attribution`. All other cases remain unavailable. A verified
  association cannot prove exclusive causation or distinguish a replay of
  identical bytes within the window. Require independent transaction freshness
  and retain the original observations.

## Verification

Run the component tests with the pinned Go toolchain on Linux AMD64.

```sh
go test -p=1 -count=1 -v -run '^Test(Monitor|Notifications|IntegrityPackage|RetainedTimeline|RetainedReview)' ./src/core/syswarden-core/integrity
go test -p=1 -count=1 -race ./src/core/syswarden-core/integrity
```

Tests use temporary files, a private journal, actual inotify pressure,
simulated loss and time, and synthetic transaction signatures. Installed
validation still needs real package witnesses, service scheduling and restart,
protected checkpoint recovery, resource measurements, kernel loss under
load and native package activity on every claimed platform. No release IVV
or unattended activation follows from these component tests.
