# Review consecutive file comparisons

This Linux AMD64 development API answers a narrow historical question.
Which comparisons did the journal record, and which monitor signals fell
between them? It has no installed command, network endpoint or host action.

## Read the interval

The [restart fixture](../../src/core/syswarden-core/incident/integrity_signals_linux_amd64_test.go)
uses a temporary file and an independently signed approval. It exhausts
the local notification processing budget, cancels a scan and reopens the
monitor. The journal contains three consecutive file comparisons.

| Sequence | Comparison | Signals since the preceding comparison in this selection |
| --- | --- | --- |
| 4 | Match | No preceding selection |
| 10 | Match | One overflow, one invalidation, one scan-only signal, one incomplete scan and one stale signal |
| 11 | One content change | None recorded |

A canceled reconciliation at sequence 12 contributes a second incomplete
scan to the whole window. The ordinary history leaves the two outer
intervals undisclosed. To distinguish an unobserved tail from a reported
gap, obtain independent permission to set `AllowEdges` on every resolution.
A change in either direction invalidates the entire operation.

With that permission, `Edges.Before` counts signals strictly before the first
selection and `Edges.After` counts those strictly after the last selection.
For 4, 10 and 11, one stale signal precedes the selection and one incomplete
scan follows it. For 10 and 11, all five signals formerly between 4 and 10
move into the leading count. Other comparisons may exist outside the
selection. These totals do not disclose their contents. An absent `Edges`
value means the counts were withheld. An empty count only describes what
this authenticated window recorded.

The first two matches cannot establish what the file contained during
the interruption. The absence of a signal between 10 and 11 cannot prove
continuous coverage either. Each review retains the same whole-window
counts, including a second stale signal before sequence 4. Count those
totals once. Several signals can describe the same interruption.

## Check signal order and baseline references

When investigating a particular interval, request independent permission
for `AllowTimeline` on every resolution. This discloses journal positions,
signal codes and whether each signal names the selected approval. The
permission covers only the intervals between selected comparisons.
`AllowEdges` remains independent and covers outer counts only. Changing
either permission during the operation discards the entire review.

Read `Timeline[i]` alongside `Between[i]`. Its `After` and `Before` values
are the two comparison sequences, both excluded. In the restart fixture
the first interval has `After = 4`, `Before = 10` and `Omitted = 0`.

| Sequence | Code | ReferencesBaseline |
| --- | --- | --- |
| 5 | `fim_overflow` | true |
| 6 | `fim_invalidated` | true |
| 7 | `fim_scan_only` | true |
| 8 | `fim_incomplete` | true |
| 9 | `fim_stale` | true |

Use the journal sequence for order. Other records such as approval
decisions can separate signals. A jump in sequence alone cannot establish
loss. A true `ReferencesBaseline` means the signal's reported digest
equals the verified approval record digest shared by both comparisons.
A false value leaves that reference unverified. Keep the report in the
interval totals and avoid attributing it to the selected files. Neither
value establishes a cause, a duration or continuous monitoring.

Check `Omitted` before using the last visible signal. Each interval shows
the first 32 signals at most. With 34 reports the timeline shows 32 and
counts two later reports as omitted. `Between[i]` still counts all 34.
Replay verifies the entire signed window even when details are limited.
A missing `Timeline` means permission was withheld. An empty `Signals` list
with zero omissions means the interval recorded no signals. Keep ordered
details private under the same deadline as the reviews. No signal timeline
is included in the display frame, proof or export.

## Authorize one history

1. Hold a stable private read lease over the publication, evidence and
   authorization state. Obtain an independent [display grant](INTEGRITY_PAGE.md)
   and the original [proof inputs](INTEGRITY_PROOF.md) for each comparison.
   Verify the exact required native source set. Two different sets can
   produce identical missing-source counts.
2. Supply two to four `IntegrityPoint` values in increasing journal sequence
   order to [ReviewIntegrityHistory](../../src/core/syswarden-core/incident/integrity_history_linux_amd64.go).
   Its resolver must explicitly authorize the history and each disclosure
   together, using one trusted time per call. Check current enrollment,
   authority, revocation and audience each time. The limit bounds the
   independent copies and replays performed under one lease.
3. Require the same signed window, node epoch, incident, baseline and
   audience throughout. Every intervening native file comparison needs
   its own authorized proof. An intervening comparison from another
   baseline prevents this history. A repeated native integrity event
   cannot verify at a different journal position, even with identical bytes.
4. Keep the entire result private. `Between[i]` counts the reported signals
   strictly between `Reviews[i]` and `Reviews[i+1]`. These include signals
   from other approvals in the interval. Discard all results on revocation
   or at the earliest exclusive deadline. On failure preserve the original
   evidence and resolve the complete selection again.

A [pair review](FLEET_ALERT_SUMMARY.md#compare-signed-observations) can
still compare two nonconsecutive selections with the same required source
set. It provides only the two reviews and their common deadline. A pair
grant alone cannot authorize interval details.

## Audit every scan

To check which warnings accompanied each result, request `AllowScanAudit`
along with `AllowHistory`, `AllowEdges` and `AllowTimeline`. This extra
permission covers all groups, including the outer intervals and warnings
outside the ordered prefix. Supply proofs for **every** comparison in a
[dedicated window](INTEGRITY_RECONCILIATION.md#review-a-complete-scan-window).
The history still requires two to four comparisons. A second approval,
an omitted comparison, an incomplete group or a changed grant withholds
the entire result. The reader reuses the authenticated journal bytes and
checks the joint grant again after replay. A successful ordinary history
without this permission leaves `Scans` absent.

In the restart fixture, read `Scans` in terminal sequence order.

| Sequence | Result | Warnings in this group |
| --- | --- | --- |
| 4 | Match | Stale |
| 8 | Incomplete | Overflow, invalidated, scan only |
| 10 | Match | Stale |
| 11 | Content drift | None recorded |
| 12 | Incomplete | None recorded |

Join a completed scan to `Reviews` by sequence for the file verdict and
incident explanation. The cancellation at 12 leaves the last comparison
at 11 and a gap after it. The [authorization tests](../../src/core/syswarden-core/incident/integrity_scan_linux_amd64_test.go)
also exercise a missing file across a restart and final revocation. Keep
the reports under the same deadline. No scan details enter the display
frame, proof or export. Use [`FileCoverage`](OPTIONAL_OBSERVATION.md#apply-file-monitor-warnings)
to retain the warnings in a private native source assessment.

## Follow one incident across a replacement

Use [`ReviewIntegrityReplacement`](../../src/core/syswarden-core/incident/integrity_replacement_linux_amd64.go)
when the same incident spans two adjacent, dedicated approval windows.
A later match can reflect an operator approving changed contents. Check
the generation before interpreting that match as a restoration.

1. Obtain private read permission for the [enrolled directories](INTEGRITY_BASELINES.md#verify-an-approved-replacement),
   both publications and all original evidence. Keep these records under
   one stable lease. Resolve both protected heads and checkpoint anchors
   independently. This historical comparison cannot establish that the
   selected publication is the latest one.
2. Supply two to four `IntegrityPoint` values in total. Include one proof
   for every completed comparison, at least one per window. Use journal
   order. Keep the node epoch, incident, audience and required source set
   fixed. Use the same approval and journal trust for each page within a
   window. Apply [key separation](INTEGRITY_PROOF.md#keep-the-original-journal-pair-stable)
   across all pages.
3. At each lookup resolve `IntegrityReplacementGrant` with
   `AllowReplacement`, the ordered page grants and the two independent
   [native assessments](OPTIONAL_OBSERVATION.md#compare-coverage-by-baseline-generation).
   Check current authority, revocation and one trusted time. This grant
   covers both full scan audits, their relationship and the coverage
   rows. Ordinary history and pair grants stay within one approval.
4. Read `Previous` and `Replacement` separately. Each contains
   `Report.Scans`, the authorized `Reviews` and the generation's
   `Coverage`. Count the window totals once per generation. Discard both
   results on revocation or at the earliest exclusive `Until`. If any
   input changes, preserve both originals and obtain fresh authorization.

The [synthetic test](../../src/core/syswarden-core/incident/integrity_replacement_linux_amd64_test.go)
uses a temporary directory, independent signers and these scan results.

| Generation | Sequence | Result | Incident evidence |
| --- | --- | --- | --- |
| 1 | 4 | Match | Contradictory claims and an absent source remain visible |
| 1 | 7 | Incomplete after an ancestor moved | No comparison or incident page for this scan |
| 1 | 9 | Content drift after restart | Package attribution unknown |
| 2 | 13 | Match under the new approval | The previous interruption and drift remain in generation 1 |

Every completed review reproduces the private frame from its individual
proof. A separately valid page for a different incident invalidates the
joint review. This comparison creates no new proof and supplies no restart,
publication or enforcement authority. Installed consumer agreement and
protected key custody still require independent verification.

## Protect the original evidence

Take private read custody of each supplied journal directory before the
first grant lookup. Two comparisons may use separate authorized copies
of one signed window. Preserve both throughout the call. The history and
pair readers check the original directory, segment and checkpoint metadata
for every selection after every lookup, including the final joint grant.
The page reader also checks its own pair. Proof authentication still
precedes opening the journal for replay.

For example, the last page can still be valid when the first page's
checkpoint is replaced with an identical copy. The
[continuity tests](../../src/core/syswarden-core/incident/integrity_continuity_linux_amd64_test.go)
show why the reader withholds the entire selection, including authorized
edge counts and ordered signals. Preserve both copies privately and
resolve the complete selection again. The same refusal can occur after
an unrelated write to the directory. Metadata cannot establish continuous
custody between checks.

Signing and private proof verification check the supplied buffers after
each authorization callback. The [response reader](RESPONSE_INCIDENT.md)
also checks the original inputs after each incident grant and peer lookup.
A visible change stops the operation before a later lookup can restore
the bytes. A changed approval prevents recording a new incident intent.
A rejected review returns neither a display nor an acknowledgement state.

Keep all inputs immutable throughout the operation. These checks cannot
detect changes made and reversed inside one callback or replace the
caller's lease. The historical review confers no permission to execute,
retry or undo a host action.

## Reproduce the component checks

Run from the repository root with the project Go toolchain.

```sh
GOMAXPROCS=2 go test -p=1 -count=1 -race \
  -run '^Test(IntegrityHistoryTimelineLimits|PublishedIntegrityReviewAfterOverflow|PublishedIntegrityReviewRequiresBoundSignals|IntegrityProofBorrowedInputs|IncidentIntentRejectsTemporarySubstitution|IncidentReviewStopsAtChangedInput|ReviewEvidenceRejectsTemporarySubstitution)$' \
  ./src/core/syswarden-core/incident ./src/core/syswarden-core/response
GOMAXPROCS=2 go test -p=1 -count=1 \
  -run '^Test(AuditWindowBindsApprovalAndBoundaries|AuditWindowPreservesEveryScan|IntegrityHistoryScanAudit|FileGapsOnlyLowerObservedCoverage)$' \
  ./src/core/syswarden-core/integrity ./src/core/syswarden-core/incident ./src/core/syswarden-core/observation
```

Run the replacement checks separately on a supported local filesystem.

```sh
GOMAXPROCS=1 go test -p=1 -count=1 \
  -run '^TestIntegrityReplacement(Location|Reconciliation|Incident|Coverage|Disclosure)$' \
  ./src/core/syswarden-core/incident
```

## Remaining acceptance

| Issue | Component coverage | Still required |
| --- | --- | --- |
| #225 | Reject reused positions and skipped comparisons. Preserve signal counts at and beyond the ordered detail limit. | Installed retention, storage failure and sustained load tests. |
| #226 | Verify each original approval, reject changed evidence and distinguish signals naming a different record. | Installed renewal, revocation and key rotation. |
| #227 | Locate ordered loss, canceled scan and restart reports between comparisons. | Kernel loss, scan budgets and native package activity. |
| #228 | Bind each interval to consecutive reviews while preserving contradictory and missing evidence. | Live source correlation and independent consumer agreement. |
| #229 | Check the exact native source inventory across selections. | Native capability and loss measurements. Optional eBPF remains deferred. |
| #230 | Stop an intent on the first changed approval and preserve the ledger during rejected recovery. | Real write interruption, durable leases and power-loss recovery. |
| #231 | Check incident review and recovery boundaries for block, isolation and quarantine. | Native effects, expiry, access preservation and authorized rollback. |
| #232 | Check proof, signing key and trust buffers at authorization boundaries. | Operational key custody, export privacy and installed verification. |

These synthetic checks contribute component evidence only. Release IVV
requires separate acceptance for the exact candidate.
