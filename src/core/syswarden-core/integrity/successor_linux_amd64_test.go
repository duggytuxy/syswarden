package integrity

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// Publish the restarted monitor's journal, then close and reopen the
// independent custody backend. No cached review supplies the next head.
func (f *retainedFixture) commitRestart(t *testing.T, plan *MonitorRestart, run *monitorFixture, end contracts.JournalCursor, inputs ...AuditComparison) AuditPublication {
	t.Helper()
	source := plan.History[len(plan.History)-1].Trust
	trust := contracts.JournalCheckpointContext{Authority: source.Source.Authority, Anchor: source.ExpectedNext}
	pub := publishAuditWithTrust(t, run, trust, end, inputs, replacementKey(0x41))
	if err := run.log.Close(); err != nil {
		t.Fatal(err)
	}
	head, err := journal.CommitCustodiedPublication(f.custody.Custody, f.custody.AnchorDirectory, f.directory, plan.Name, plan.Limits)
	if err != nil || head != pub.Trust.ExpectedNext {
		t.Fatal("restart publication did not commit", err)
	}
	if err = f.custody.Custody.(*journal.LocalCustody).Close(); err != nil {
		t.Fatal(err)
	}
	f.custody.Custody = f.open()
	entry := journal.RetainedSegment{Name: plan.Name, Trust: pub.Trust}
	plan.History = append(plan.History, entry)
	plan.Successors = append(plan.Successors, RetainedAudit{Segment: entry, Approval: run.record, Comparisons: inputs})
	plan.Name = fmt.Sprintf("segment-%032x.swj", len(plan.History))
	return pub
}

func (f retainedFixture) readHistory(t *testing.T, p MonitorRestart) ReplacementAudit {
	t.Helper()
	got, err := f.policy.ReadReplacementHistory(f.parent, f.directory, f.custody, p.Previous, p.Replacement, p.Successors)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func (f retainedFixture) refuseRestart(t *testing.T, p MonitorRestart, count int, want error) {
	t.Helper()
	m, writer, err := f.policy.RestartMonitor(t.Context(), f.parent, f.directory, f.custody, p)
	if m.state != nil || writer != nil || !errors.Is(err, want) {
		t.Fatal("unreviewed successor started a monitor or returned the wrong failure", err)
	}
	capacity, err := journal.InspectRotationCapacity(f.directory, p.Limits)
	if err != nil || capacity.Segments != count || capacity.RecoveryRequired {
		t.Fatal("failed replay created an extra writer", err)
	}
}

func retainedComparison(o Observation, proof *PackageEvidence) AuditComparison {
	return AuditComparison{Sequence: o.Cursor.NextSequence - 1, Files: o.PrivateFiles(), Package: proof}
}

func TestSuccessorRestartRequiresUnchangedApproval(t *testing.T) {
	f := retainedReplacementUntil(t, 5, time.Minute)
	plan := f.restartPlan()
	at := f.review(t).RestartPosition().notBefore.Add(ScanInterval)
	run := f.restartWithPlan(t, plan)
	run.now = at
	match := run.scan(t, nil)
	f.commitRestart(t, &plan, run, match.Cursor, retainedComparison(match, nil))
	original := f.readHistory(t, plan)

	bad := plan
	bad.Successors = nil
	f.refuseRestart(t, bad, 3, ErrHistory)
	bad = plan
	bad.Successors = slices.Clone(plan.Successors)
	bad.Successors[0].Approval = plan.Previous.Approval
	f.refuseRestart(t, bad, 3, ErrAudit)
	bad = plan
	bad.Successors = slices.Clone(plan.Successors)
	bad.Successors[0].Comparisons = nil
	f.refuseRestart(t, bad, 3, ErrAudit)
	bad = plan
	bad.History = slices.Clone(plan.History)
	bad.History[2].Trust.MaxFrames++
	f.refuseRestart(t, bad, 3, ErrHistory)

	// A fresh read must also withhold both reports if the successor
	// borrows the previous operator key for the journal role.
	bad = plan
	bad.Successors = slices.Clone(plan.Successors)
	bad.Successors[0].Segment.Trust.Source.Authority.PublicKey = plan.Previous.Approval.Authority.PublicKey
	if _, err := snapshotHistory(bad.Previous, bad.Replacement, bad.Successors); !errors.Is(err, ErrAudit) {
		t.Fatal("historical operator key crossed roles", err)
	}
	if got := f.readHistory(t, plan); !reflect.DeepEqual(got, original) {
		t.Fatal("failed reviews changed the approved history")
	}

	// Change only the third publication's copy during the rotation lease.
	closes := 0
	f.custody.Custody = afterCustody{f.custody.Custody, func() {
		closes++
		if closes == 2 {
			plan.Successors[0].Approval = plan.Previous.Approval
		}
	}}
	m, writer, err := f.policy.RestartMonitor(t.Context(), f.parent, f.directory, f.custody, plan)
	if closes != 2 || m.state != nil || writer != nil || !errors.Is(err, journal.ErrCommitUncertain) || !errors.Is(err, ErrAudit) {
		t.Fatal("approval changed after rotation", err)
	}
	capacity, err := journal.InspectRotationCapacity(f.directory, plan.Limits)
	if err != nil || capacity.Segments != 4 || !capacity.RecoveryRequired {
		t.Fatal("missing uncertain successor", err)
	}
}

func TestSuccessorHistoryRestoresLatestVerifiedObservation(t *testing.T) {
	f := retainedReplacementUntil(t, 6, time.Minute)
	plan := f.restartPlan()
	firstTime := f.review(t).RestartPosition().notBefore.Add(ScanInterval)
	captureWrite(t, f.files, "group/settings/approved/example.conf", []byte("offline update"))
	run := f.restartWithPlan(t, plan)
	run.now = firstTime
	drift := run.scan(t, nil)
	proof := packageFixture(t, run.record.Authority.Scope, drift.Head, drift.ObservationSHA256, run.now, "apk")
	run.hints(t, Hints{Dirty: true}, nil)
	again := run.scan(t, proof)
	if !drift.Stale || again.Stale || again.Manager != "apk" {
		t.Fatal("initial drift or package evidence missing")
	}
	f.commitRestart(t, &plan, run, again.Cursor, retainedComparison(drift, nil), retainedComparison(again, proof))

	// A second restart begins with an overflow and a canceled comparison.
	// Keep its later time and warnings even without any private file rows.
	run = f.restartWithPlan(t, plan)
	run.now = firstTime.Add(ScanInterval)
	run.hints(t, Hints{Overflow: true, Invalidated: true}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := run.m.Reconcile(ctx, plan.Current, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete || !gap.Stale || !gap.ScanOnly {
		t.Fatal("lost interrupted scan", err)
	}
	f.commitRestart(t, &plan, run, gap.Cursor)
	review := f.readHistory(t, plan)
	old, current := review.Reports()
	position := review.RestartPosition()
	if old.Generation != 1 || current.Generation != 2 || current.Drifts != 2 || current.Attributed != 1 ||
		len(current.Scans) != 4 || current.Scans[3] != (ScanReport{Sequence: gap.Cursor.NextSequence - 1,
		Stale: true, ScanOnly: true, Overflow: true, Invalidated: true}) || !position.first ||
		position.cursor != gap.Cursor || !position.notBefore.Equal(run.now) || position.head != plan.Current ||
		review.boundaries[2] != plan.History[3].Trust.ExpectedNext {
		t.Fatal("reopened review lost history, interval or time")
	}
	withdrawn := f
	withdrawn.custody.Custody = afterCustody{f.custody.Custody, func() { plan.Successors[0].Comparisons[1].Package = nil }}
	got, err := withdrawn.policy.ReadReplacementHistory(f.parent, f.directory, withdrawn.custody, plan.Previous, plan.Replacement, plan.Successors)
	if !errors.Is(err, ErrAudit) || !reflect.DeepEqual(got, ReplacementAudit{}) {
		t.Fatal("withdrawn witness released a partial report", err)
	}
	plan.Successors[0].Comparisons[1].Package = proof
	run = f.restartWithPlan(t, plan)
	run.now = firstTime.Add(time.Second)
	reversal, err := run.m.Reconcile(t.Context(), plan.Current, nil)
	if !errors.Is(err, ErrStale) || reversal.Complete || !reversal.Stale {
		t.Fatal("clock reversal crossed the incomplete scan", err)
	}
	f.commitRestart(t, &plan, run, reversal.Cursor)
	if p := f.readHistory(t, plan).RestartPosition(); p.notBefore != position.notBefore || p.cursor != reversal.Cursor || !p.first {
		t.Fatal("clock reversal weakened the next restart")
	}
	run = f.restartWithPlan(t, plan)
	run.now = position.notBefore.Add(ScanInterval)
	next := run.scan(t, nil)
	if !next.Stale || next.Manager != "unknown" || !slices.Equal(next.Changes, drift.Changes) {
		t.Fatal("restart learned drift or reused earlier attribution")
	}
}

func TestSuccessorHistoryRequiresStaleAndBoundedGroups(t *testing.T) {
	for _, scenario := range []string{"missing stale", "partial", "full", "excess"} {
		t.Run(scenario, func(t *testing.T) {
			f := retainedReplacementUntil(t, 4, time.Second)
			plan := f.restartPlan()
			plan.Limits.MaxFrames = 2 * MaxAuditScans
			position := f.review(t).RestartPosition()
			run := f.restartWithPlan(t, plan)
			run.now = position.notBefore.Add(time.Second)
			cursor := position.cursor
			emit := func(code string) {
				t.Helper()
				var err error
				cursor, err = appendIntegrityEvent(run.log, cursor, run.now, code, plan.Current.RecordSHA256, contracts.Field{State: contracts.Unavailable})
				if err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "missing stale":
				emit("fim_incomplete")
			case "partial":
				emit("fim_stale")
			default:
				count := MaxAuditScans - 1
				if scenario == "excess" {
					count++
				}
				for range count {
					emit("fim_stale")
					emit("fim_incomplete")
				}
			}
			f.commitRestart(t, &plan, run, cursor)
			if scenario == "full" {
				_, got := f.readHistory(t, plan).Reports()
				if len(got.Scans) != MaxAuditScans {
					t.Fatal("lost final in-budget group")
				}
				f.refuseRestart(t, plan, 3, ErrHistory)
				return
			}
			f.refuseRestart(t, plan, 3, ErrAudit)
		})
	}
}

func TestRestartMonitorStopsAtLastReplayableScan(t *testing.T) {
	for _, terminal := range []string{"drift", "interrupted"} {
		t.Run(terminal, func(t *testing.T) {
			f := retainedReplacementUntil(t, 5, time.Minute)
			plan := f.restartPlan()
			plan.Limits.MaxFrames = maxAuditFrames
			at := f.review(t).RestartPosition().notBefore.Add(ScanInterval)
			run := f.restartWithPlan(t, plan)
			run.now = at
			var inputs []AuditComparison
			var end contracts.JournalCursor
			// The replacement already contains one group. Leave two
			// available after reopening the next signed publication.
			for range MaxAuditScans - 3 {
				o := run.scan(t, nil)
				if o.HistoryFull {
					t.Fatal("restart stopped before the replay limit")
				}
				inputs = append(inputs, retainedComparison(o, nil))
				run.now, end = o.NextScan, o.Cursor
			}
			f.commitRestart(t, &plan, run, end, inputs...)
			at = run.now
			run = f.restartWithPlan(t, plan)
			run.now = at
			first := run.scan(t, nil)
			inputs = []AuditComparison{retainedComparison(first, nil)}
			run.hints(t, Hints{}, nil)
			copyMonitor := run.m
			if idle, err := copyMonitor.Poll(t.Context(), plan.Current, nil); err != nil || idle.Scanned || idle.HistoryFull {
				t.Fatal("idle poll consumed the final group", err)
			}
			run.now = first.NextScan
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if terminal == "interrupted" {
				run.hints(t, Hints{Overflow: true, Invalidated: true}, nil)
				cancel()
			} else {
				captureWrite(t, f.files, "group/settings/approved/example.conf", []byte("last change"))
			}
			last, err := run.m.Reconcile(ctx, plan.Current, nil)
			if !last.HistoryFull || !last.NextScan.IsZero() || last.Cursor == first.Cursor {
				t.Fatal("missing terminal coverage boundary", err)
			}
			if terminal == "interrupted" {
				if !errors.Is(err, context.Canceled) || last.Complete || !last.Hints.Overflow {
					t.Fatal("lost the final interruption", err)
				}
			} else {
				if err != nil || !last.Complete || !slices.Equal(last.Changes, []Change{{Content: true}}) {
					t.Fatal("lost the final drift", err)
				}
				inputs = append(inputs, retainedComparison(last, nil))
			}
			before := run.log.AppendAccounting()
			for _, poll := range []func(context.Context, Head, *PackageEvidence) (Observation, error){run.m.Reconcile, copyMonitor.Poll} {
				if got, err := poll(t.Context(), plan.Current, nil); !errors.Is(err, ErrMonitor) ||
					!reflect.DeepEqual(got, Observation{}) || run.log.AppendAccounting() != before {
					t.Fatal("monitor copy exceeded the verified history", err)
				}
			}
			f.commitRestart(t, &plan, run, last.Cursor, inputs...)
			_, current := f.readHistory(t, plan).Reports()
			if len(current.Scans) != MaxAuditScans || current.Scans[MaxAuditScans-1].Complete != last.Complete ||
				current.Scans[MaxAuditScans-1].Overflow != last.Hints.Overflow {
				t.Fatal("last acknowledged group did not replay")
			}
			f.refuseRestart(t, plan, 4, ErrHistory)
		})
	}
}

// Size two groups independently with the persisted codec. Digest values
// have fixed width, including the match reference.
func restartAuditBytes(t *testing.T, plan MonitorRestart, at time.Time, second ...string) int {
	t.Helper()
	cursor := plan.Replacement.Segment.Trust.ExpectedNext.Cursor
	size := 0
	for i, code := range append([]string{"fim_stale", "fim_match"}, second...) {
		when := at
		if i >= 2 {
			when = at.Add(ScanInterval)
		}
		data, err := encodeIntegrityEvent(cursor, when, code, plan.Current.RecordSHA256, contracts.Field{State: contracts.Unavailable})
		if err != nil {
			t.Fatal(err)
		}
		frame, next, err := contracts.EncodeEventJournalFrame(data, cursor)
		if err != nil {
			t.Fatal(err)
		}
		size += len(frame)
		cursor = next
	}
	return size
}

func TestRestartReportsExhaustedWriterBeforeNextScan(t *testing.T) {
	for _, limit := range []string{"frames", "bytes", "one more match"} {
		t.Run(limit, func(t *testing.T) {
			f := retainedReplacementUntil(t, 5, time.Minute)
			plan := f.restartPlan()
			at := f.review(t).RestartPosition().notBefore.Add(ScanInterval).Truncate(time.Second)
			size := restartAuditBytes(t, plan, at, "fim_match")
			plan.Limits = journal.Limits{MaxFrames: 3, MaxBytes: size}
			switch limit {
			case "frames":
				plan.Limits.MaxFrames--
			case "bytes":
				plan.Limits.MaxBytes--
			}
			run := f.restartWithPlan(t, plan)
			run.now = at
			run.hints(t, Hints{}, nil)
			alias := run.m
			out, err := run.m.Poll(t.Context(), plan.Current, nil)
			if err != nil || !out.Complete || !out.Stale || out.HistoryFull {
				t.Fatal("lost the first acknowledged group", err)
			}
			inputs := []AuditComparison{retainedComparison(out, nil)}
			if limit == "one more match" {
				if out.JournalFull || out.NextScan != at.Add(ScanInterval) {
					t.Fatal("stopped with space for one more match")
				}
				run.now = out.NextScan
				out, err = alias.Reconcile(t.Context(), plan.Current, nil)
				if err != nil || !out.Complete || out.Stale || out.HistoryFull {
					t.Fatal("lost the exact final match", err)
				}
				inputs = append(inputs, retainedComparison(out, nil))
			}
			if !out.JournalFull || !out.NextScan.IsZero() {
				t.Fatal("exhausted writer advertised a future scan")
			}
			before := run.log.AppendAccounting()
			if _, err := alias.Poll(t.Context(), plan.Current, nil); !errors.Is(err, ErrMonitor) || run.log.AppendAccounting() != before {
				t.Fatal("a copy polled the exhausted writer", err)
			}
			f.commitRestart(t, &plan, run, out.Cursor, inputs...)
			_, current := f.readHistory(t, plan).Reports()
			if len(current.Scans) != len(inputs)+1 || !current.Scans[len(inputs)].Complete {
				t.Fatal("committed final match did not replay")
			}
			plan.Limits = f.restartPlan().Limits
			fresh := f.restartWithPlan(t, plan)
			fresh.now = run.now.Add(ScanInterval)
			if next := fresh.scan(t, nil); !next.Stale || next.JournalFull {
				t.Fatal("writer exhaustion changed the generation or carried coverage forward")
			}
		})
	}
}

func TestRestartKeepsWholeGroupsUnderJournalPressure(t *testing.T) {
	for _, boundary := range []string{"one frame short", "one byte short", "exact"} {
		t.Run(boundary, func(t *testing.T) {
			f := retainedReplacementUntil(t, 5, time.Minute)
			plan := f.restartPlan()
			at := f.review(t).RestartPosition().notBefore.Add(ScanInterval).Truncate(time.Second)
			size := restartAuditBytes(t, plan, at, "fim_overflow", "fim_invalidated", "fim_scan_only", "fim_incomplete")
			// An impossible first comparison must not consume the name.
			plan.Limits = journal.Limits{MaxFrames: 1, MaxBytes: size}
			f.refuseRestart(t, plan, 2, journal.ErrFull)
			plan.Limits = journal.Limits{MaxFrames: 6, MaxBytes: 1}
			f.refuseRestart(t, plan, 2, journal.ErrFull)
			plan.Limits.MaxBytes = size
			switch boundary {
			case "one frame short":
				plan.Limits.MaxFrames--
			case "one byte short":
				plan.Limits.MaxBytes--
			}
			run := f.restartWithPlan(t, plan)
			run.now = at
			run.hints(t, Hints{}, nil)
			first := run.scan(t, nil)
			before, err := run.log.Snapshot()
			if err != nil || before.Frames != 2 || !first.Stale {
				t.Fatal("first group was not acknowledged", err)
			}
			counts := run.log.AppendAccounting()
			run.hints(t, Hints{Overflow: true, Invalidated: true}, nil)
			run.now = first.NextScan
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			copyMonitor := run.m
			gap, err := run.m.Reconcile(ctx, plan.Current, nil)
			if !errors.Is(err, context.Canceled) {
				t.Fatal("lost the original interruption", err)
			}
			end, groups := first.Cursor, 2
			if boundary == "exact" {
				if errors.Is(err, ErrAudit) || !gap.Hints.Overflow || !gap.Hints.Invalidated || gap.Complete {
					t.Fatal("the last permitted interruption was lost", err)
				}
				after, err := run.log.Snapshot()
				if err != nil || after.Bytes != size || after.Frames != 6 {
					t.Fatal("unexpected persisted size", err)
				}
				end, groups = gap.Cursor, 3
			} else {
				if !errors.Is(err, journal.ErrFull) || !errors.Is(err, ErrAudit) || !reflect.DeepEqual(gap, Observation{}) {
					t.Fatal("capacity refusal released an observation", err)
				}
				if _, err := copyMonitor.Poll(t.Context(), plan.Current, nil); !errors.Is(err, ErrMonitor) {
					t.Fatal("a copy continued past the capacity refusal", err)
				}
				after, err := run.log.Snapshot()
				if err != nil || !reflect.DeepEqual(after, before) || counts != run.log.AppendAccounting() {
					t.Fatal("capacity pressure left a partial group", err)
				}
			}
			f.commitRestart(t, &plan, run, end, retainedComparison(first, nil))
			_, current := f.readHistory(t, plan).Reports()
			if len(current.Scans) != groups || current.Scans[groups-1].Overflow != (boundary == "exact") {
				t.Fatal("reopen lost the last complete group")
			}
		})
	}
}
