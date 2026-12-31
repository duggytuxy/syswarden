package integrity

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"syswarden-core/observation"
)

func TestRestartTimelineDistinguishesRestorationFromRecurringDrift(t *testing.T) {
	f := retainedReplacementUntil(t, 3, time.Minute)
	before := f.review(t)
	plan := f.restartPlan()
	start := plan.Replacement.Segment.Trust.ExpectedNext.Cursor
	run := f.restartWithPlan(t, plan)
	run.now = before.RestartPosition().notBefore.Add(time.Second)
	match := run.scan(t, nil)
	run.hints(t, Hints{}, nil)
	const name = "group/settings/approved/example.conf"
	if err := f.files.Rename(name, "held"); err != nil {
		t.Fatal(err)
	}
	run.now = match.NextScan
	missing := run.scan(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := run.m.Reconcile(ctx, plan.Current, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete {
		t.Fatal("expected an interrupted attempt", err)
	}
	repeated := run.scan(t, nil)
	if err := f.files.Rename("held", name); err != nil {
		t.Fatal(err)
	}
	run.now = repeated.NextScan
	restored := run.scan(t, nil)
	attempts := []Observation{match, missing, gap, repeated, restored}
	history, err := CollectScans(plan.Current, start, restored.Cursor, attempts)
	if err != nil {
		t.Fatal(err)
	}
	next := signedRestart(t, run, plan, restored.Cursor)
	review, err := history.VerifyRestart(before, next)
	if err != nil {
		t.Fatal(err)
	}
	intervals := []RestartInterval{{Start: next.Trust.Source.Anchor, End: next.Trust.ExpectedNext}}
	var inputs []ScanAssessment
	for _, attempt := range attempts {
		inputs = append(inputs, ScanAssessment{Start: start, End: attempt.Cursor})
		start = attempt.Cursor
	}
	rows, err := review.Timeline(next.Approval, inputs, intervals)
	if err != nil || len(rows) != len(attempts) {
		t.Fatal("timeline unavailable", err)
	}
	for i, row := range rows {
		if row.Report.Sequence != attempts[i].Cursor.NextSequence-1 || row.Restart != (i == 0) ||
			row.Report.Complete != (i != 2) || !slices.Equal(row.Drift, attempts[i].Changes) {
			t.Fatal("signed comparison or restart boundary lost")
		}
	}
	if rows[0].PreviousSequence != 0 || rows[0].ChangedIndexes != nil ||
		rows[1].PreviousSequence != rows[0].Report.Sequence || !slices.Equal(rows[1].ChangedIndexes, []int{0}) ||
		rows[2].PreviousSequence != 0 || rows[2].ChangedIndexes != nil ||
		rows[3].PreviousSequence != rows[1].Report.Sequence || rows[3].ChangedIndexes != nil ||
		!slices.Equal(rows[3].Drift, []Change{{Missing: true}}) || rows[4].Drift != nil ||
		rows[4].PreviousSequence != rows[3].Report.Sequence || !slices.Equal(rows[4].ChangedIndexes, []int{0}) {
		t.Fatal("interruption, recurring absence or restoration lost")
	}
	if raw, err := json.Marshal(rows[1]); err != nil || string(raw) != "{}" {
		t.Fatal("serialized a private comparison", err)
	}
	rows[1].Drift[0] = Change{}
	rows[4].ChangedIndexes[0] = 9
	again, err := review.Timeline(next.Approval, inputs, intervals)
	if err != nil || !again[1].Drift[0].Missing || again[4].ChangedIndexes[0] != 0 {
		t.Fatal("caller edits changed a later review", err)
	}
	bad := next.Approval
	bad.Signature = nil
	for _, approval := range []BaselineRecord{bad, plan.Previous.Approval} {
		if got, err := review.Timeline(approval, inputs, intervals); err == nil || got != nil {
			t.Fatal("disputed approval released a prefix")
		}
	}
}

func TestRestartTimelineSeparatesNativeAndRecordedLoss(t *testing.T) {
	previous, series, inputs := receiptSeries(t, true)
	review, err := VerifyRestartSeries(previous, series, series[2].Publication.Trust.ExpectedNext)
	if err != nil {
		t.Fatal(err)
	}
	record := series[0].Publication.Approval
	var intervals []RestartInterval
	for _, pub := range series {
		trust := pub.Publication.Trust
		intervals = append(intervals, RestartInterval{Start: trust.Source.Anchor, End: trust.ExpectedNext})
	}
	inputs[1].Local = observation.LocalAssessment{}
	intervals[1].Before.Overflow = true
	inputs[2].Local.Gaps.Invalidated = true
	assessment := &inputs[2].Local.Assessment
	assessment.Disposition = observation.Deferred
	assessment.Capabilities = observation.CapabilitiesMissing
	assessment.Metadata = observation.BTFUnavailable
	rows, err := review.Timeline(record, inputs, intervals)
	if err != nil || len(rows) != 3 {
		t.Fatal("native history unavailable", err)
	}
	first := observation.FileGaps{Stale: true}
	recorded := observation.FileGaps{Stale: true, ScanOnly: true, Incomplete: true}
	if rows[0].RecordedGaps != first || rows[0].IndependentGaps != (observation.FileGaps{}) ||
		rows[0].Coverage.Native.Notifications != observation.NativeObserved ||
		rows[1].RecordedGaps != recorded || rows[1].IndependentGaps != (observation.FileGaps{Overflow: true}) ||
		rows[1].Coverage != (observation.LocalCoverage{Missing: true, ReducedCoverage: true}) {
		t.Fatal("confused an independent interruption with a recorded warning or filled a gap")
	}
	last := rows[2]
	if !last.Restart || !last.Report.Complete || last.PreviousSequence != rows[0].Report.Sequence ||
		last.RecordedGaps != recorded || last.IndependentGaps != (observation.FileGaps{Overflow: true, Invalidated: true}) ||
		!last.Coverage.ReducedCoverage || last.Coverage.Disposition != observation.Deferred ||
		last.Coverage.Native.Notifications != observation.NativeDegraded || last.Coverage.Native.Reconciliation != observation.NativeDegraded ||
		last.Coverage.Native.Audit != observation.NativeUnavailable || last.Coverage.Native.Logs != observation.NativeObserved {
		t.Fatal("a completed retry erased an earlier gap or enabled the optional sensor")
	}
	intervals[2].End.NextSequence++
	if got, err := review.Timeline(record, inputs, intervals); err == nil || got != nil {
		t.Fatal("released findings after a disputed checkpoint")
	}
	intervals[2].End.NextSequence--
	inputs[2].Local.ObservedAt--
	if got, err := review.Timeline(record, inputs, intervals); err == nil || got != nil {
		t.Fatal("released findings after a disputed assessment")
	}
}
