# Reviewing file changes in a signed incident window

This development component joins a retained comparison to one incident on
Linux AMD64. It does not activate a reader, monitor, CLI command, terminal
screen, signing service or new network endpoint. It grants no action,
baseline approval or release acceptance.

The [private display procedure](INTEGRITY_PAGE.md) binds the same
historical review to a short-lived audience grant after proof verification.
It includes the standalone reader and keyboard component.

## A file changed during an observation gap

The [integration test](../../src/core/syswarden-core/incident/integrity_linux_amd64_test.go)
creates a baseline, records a match, closes the monitor and changes a file.
After the monitor reopens, the next scan detects the change. The first
scan of each monitor also reports a stale checkpoint. Both signals remain
in the result. The test seals the journal, closes the writer and reads the
publication again. It supplies two opposing claims and leaves a third absent.

The [sample review](../../src/core/syswarden-core/incident/testdata/integrity-review.txt)
shows one changed file, two startup gaps, conflicting assessments, a missing
claim and a missing source. The change is observable. Neither the moment of
the change nor its cause is established. The two signals are counts, not an
estimate of time without coverage.

For a [notification gap followed by a match and drift](INCIDENT_GAPS.md#can-i-trust-the-latest-file-comparison),
check the native producer fields, evidence reference and original cursor
of each integrity record in the window. An ambiguous native integrity
signal prevents review. Other baseline records carry no new approval.

## Prepare independent inputs

After a [directory move](INTEGRITY_LOCATION.md#handle-loss-of-coverage),
select a complete comparison and retain the intervening coverage signals.
A later match cannot establish what happened during the gap.

1. Authorize the reader for the complete private journal window, its evidence
   and the nine displayed lines. Resolve the current node membership, journal
   signer, exact start and expected successor from protected state. Enforce
   the current key and revocation policies independently. Use different keys
   for the operator, journal signer and optional transaction witness.
2. Recover the [signed approval](INTEGRITY_BASELINES.md), its authority and
   both protected heads. Retain the full selection from
   [an acknowledged scan](INTEGRITY_RECONCILIATION.md) privately. A missing
   file is represented by its path alone. The comparison digest covers
   unchanged entries too. Do not reconstruct records from displayed flags.
3. Build an `incident.IntegrityPlan` using an independently pinned event
   reference, expected baseline digest, required native sources including
   `syswarden.integrity`, and the approved [relationship pins](INCIDENT_REPLAY.md)
   for a single incident. Never derive the expected plan from claims under
   review. Authenticate the sources and any supplemental records separately.
4. The authorized issuer calls `SelectionSHA256`. It binds the node identity,
   checkpoint, journal signing key, comparison reference, approved record
   digest, ordered source IDs and relationship pins. Resolve
   `IntegrityAccess` again on each read. A digest alone grants no permission.
   Enforce access expiration and revocation before redisplay or disclosure.

## Match an in-process scan to the signed window

Call `Observation.ComparisonReference()` on a complete acknowledged
comparison to identify the native event for an incident claim. Keep the
observation private. The reference comes from the exact terminal event
written by the monitor. An idle poll, interrupted comparison or failed
append supplies no comparison reference. Resolve the incident plan and
trust boundaries independently before reading the publication.

For an authorized read, call [IntegrityPublication.ReviewScan](../../src/core/syswarden-core/incident/integrity_linux_amd64.go)
with the access decision and the original observation. Leave
`Evidence.Files` nil. The reader uses the scan's private selection and
requires its approval, event and ending cursor to match the signed replay.
The chosen event can precede later comparisons in the same window.
A [live notification test](../../src/core/syswarden-core/incident/monitor_scan_linux_amd64_test.go)
observes a write, then repeats the comparison without another change.
Even identical file digests cannot substitute the second event for the
first. The resulting frame matches private replay and proof verification.

After process exit, use the retained rows and the procedure below.
The in-memory reference grants no read authority and cannot establish
a new checkpoint or imply a causal link.

### Audit the window around a live comparison

Suppose a canceled scan precedes a content change and another scan stops
after the change. To review both interruptions with the incident, retain
[all acknowledged attempts](INTEGRITY_RECONCILIATION.md#retain-every-acknowledged-attempt)
from one approval window. Resolve `IntegrityScanAccess.Review` for the
selected comparison and require separate `AllowScanAudit` permission for
every group. Keep `Evidence.Files` nil and the read lease active.

[IntegrityPublication.ReviewScanHistory](../../src/core/syswarden-core/incident/scan_history_linux_amd64.go)
checks the selected event and cursor and replays all groups against the
same signed journal bytes. The [incident test](../../src/core/syswarden-core/incident/scan_history_linux_amd64_test.go)
reproduces the ordinary private frame, including conflicting evidence and
missing inputs. The separate scan rows preserve both interruptions. A
missing first attempt blocks both outputs even when the selected event and
ending cursor match. Keep the rows private. A successful review cannot
explain changes during an interruption.

## Read and verify

Call [ReviewPublishedIntegrity](../../src/core/syswarden-core/incident/integrity_linux_amd64.go)
with the protected directory descriptor, segment name, access, plan and
evidence. The [journal reader](../../src/core/syswarden-core/journal/export_linux.go)
checks the signed publication under the directory lock. Replay authenticates
the owned bytes and resolves the exact typed endpoints. At least one pinned
claim must reference the comparison. The [comparison verifier](../../src/core/syswarden-core/integrity/comparison_linux_amd64.go)
checks the approval and reconstructs the complete event at its journal
position. An invalid signature, a changed selection or an incomplete window
returns no frame. Preserve the originals on failure.

The private `syswarden.integrity-review.v1` frame contains nine ASCII lines.
The incident digest is stable for the scoped incident ID. The selection
digest identifies the authorized plan. Neither digest anonymizes the reader
or the incident. Counts of missing, replaced, content and metadata changes
can overlap for an entry except when the entry is missing. Package association
requires a matching verified witness. An unknown association leaves drift
visible. Scope-wide signals include all reported gaps in the selected window.
Claim counts cover the entire incident and include stale and partial reports.
An unresolved link can still carry a contrary assessment. A causal hypothesis
does not establish causality.

Verify a saved frame with `VerifyIntegrityReview` and independently recovered
inputs. The verifier regenerates the whole frame without trusting any selector
in the saved bytes. The [CLI adapter](../../src/core/syswarden-cli/pkg/incidentreview/text.go)
and [TUI adapter](../../src/core/syswarden-tui/pkg/investigation/integrity.go)
require the independently trusted SHA-256 of those exact bytes. Do not derive
that expected digest from incoming data. It differs from the selection
digest. Both adapters reject unknown schemas, extra or reordered fields,
invalid text and alternate encodings. Do not display a prior result after
a failed read. The [digest-only journal receipt](JOURNAL_EXPORT.md) remains
a separate format.

The [integrity proof](INTEGRITY_PROOF.md) binds this frame to the same
locked journal read and an independently authorized input set. Its offline
verifier reports authenticity and redaction without disclosing these lines.

## Reproduce the component checks

Run from the repository root with the pinned Go toolchain on Linux AMD64.

```bash
go test -count=1 -p=1 ./src/core/syswarden-core/{contracts/v5,journal,integrity,incident}
go test -count=1 -p=1 ./src/core/syswarden-cli/pkg/incidentreview ./src/core/syswarden-tui/pkg/investigation
```

Repeat with `-race`. The journal is limited to 8 MiB and 1,024 frames. The
existing replay budgets apply. One comparison covers at most 32 entries.
The frame is bounded to 2,048 bytes with at most 96 characters per line.
The shared fixtures test adapter agreement without installing software.

## Remaining acceptance

| Issue | Component evidence | Remaining work |
| --- | --- | --- |
| #224 | Common version, bounded rendering and refusal of malformed frames | Cross-version validation of the full schema inventory |
| #225 | Reopen a signed publication under lock with both anchors | Installed restart, storage pressure and retention campaigns |
| #226 | Reverify approval, scope, predecessor and every comparison row | Native root boundary and ownership validation |
| #227 | Detect drift after monitor restart and preserve gaps and unknown attribution | Installed scheduling, notification overflow and native package activity |
| #228 | Compare one incident across the core, private export and terminal adapters | Installed readers, access integration and broader incident agreement |
