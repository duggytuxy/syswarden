package integrity

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestRestartSchedulePreservesDeadlineAcrossInterruptedScan(t *testing.T) {
	f := timelineFixture{retainedFixture: retainedReplacementUntil(t, 3, time.Minute)}
	previous := f.review(t)
	f.plan = f.restartPlan()
	run := f.restartWithPlan(t, f.plan)
	run.now = previous.RestartPosition().notBefore.Add(time.Second)
	calls := 0
	run.m.state.now = func() time.Time {
		calls++
		if calls == 3 {
			return run.now.Add(2 * time.Second)
		}
		return run.now
	}
	first := run.scan(t, nil)
	run.now = first.Finished.Add(time.Second)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := run.m.Reconcile(ctx, f.plan.Current, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete {
		t.Fatal("expected an interruption", err)
	}
	captureWrite(t, f.files, "group/settings/approved/example.conf", []byte("changed"))
	run.hints(t, Hints{}, nil)
	run.now = first.NextScan.Add(time.Nanosecond)
	late := run.scan(t, nil)
	run.now = late.NextScan
	last := run.scan(t, nil)
	if !late.Stale || !slices.Equal(late.Changes, []Change{{Content: true}}) || last.Stale {
		t.Fatal("expected a late comparison followed by an on-time scan")
	}
	start := f.last.Segment.Trust.ExpectedNext.Cursor
	cursor := start
	attempts := []Observation{first, gap, late, last}
	var comparisons []AuditComparison
	for _, out := range attempts {
		input := ScanAssessment{Start: cursor, End: out.Cursor}
		if out.Complete {
			input.CompletedStart = out.Started
			comparisons = append(comparisons, retainedComparison(out, nil))
		}
		f.inputs = append(f.inputs, input)
		cursor = out.Cursor
	}
	// Changing a displayed start cannot change the local receipt.
	attempts[0].Started = first.Finished
	history, err := CollectScans(f.plan.Current, start, cursor, attempts)
	if err != nil {
		t.Fatal(err)
	}
	pub := f.commitRestart(t, &f.plan, run, cursor, comparisons...)
	f.intervals = []RestartInterval{{Start: pub.Trust.Source.Anchor, End: pub.Trust.ExpectedNext}}
	pub.Comparisons = nil
	verified, err := history.VerifyRestart(previous, pub)
	if err != nil {
		t.Fatal(err)
	}
	local, err := verified.Timeline(pub.Approval, f.inputs, f.intervals)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := f.read()
	if err != nil || len(rows) != 4 || !reflect.DeepEqual(local, rows) {
		t.Fatal("reopened schedule differed from authenticated receipts", err)
	}
	if rows[0].Timing != (ReconciliationTiming{Started: first.Started, Finished: first.Finished}) ||
		rows[1].Timing != (ReconciliationTiming{}) || rows[2].Timing.Due != first.NextScan ||
		rows[2].Timing.LateBy != time.Nanosecond || rows[3].Timing.Due != late.NextScan || rows[3].Timing.LateBy != 0 {
		t.Fatal("lost start-based timing or renewed a deadline after cancellation")
	}
	// Independent starts must fit the signed interval and all warnings.
	for i, start := range []time.Time{first.Started.Add(-2 * time.Second), gap.Started,
		late.Started.Add(-time.Nanosecond), last.Finished.Add(time.Nanosecond)} {
		bad := f
		bad.inputs = slices.Clone(f.inputs)
		bad.inputs[i].CompletedStart = start
		bad.deny(t)
		if got, err := verified.Timeline(pub.Approval, bad.inputs, f.intervals); err == nil || got != nil {
			t.Fatal("disputed start released part of the schedule")
		}
	}
	f.inputs[2].CompletedStart = time.Time{}
	rows, err = f.read()
	if err != nil || rows[2].Timing != (ReconciliationTiming{}) || !rows[3].Timing.Due.IsZero() {
		t.Fatal("inferred a missing scan start", err)
	}
}

func TestRetainedScheduleStartsFreshAfterRestart(t *testing.T) {
	f := committedTimeline(t)
	for _, i := range []int{0, 1, 3} {
		f.inputs[i].CompletedStart = time.Unix(f.inputs[i].Local.ObservedAt, 0).UTC()
	}
	rows, err := f.read()
	if err != nil || len(rows) != 4 || rows[1].Timing.Due != f.inputs[0].CompletedStart.Add(ScanInterval) ||
		rows[3].Timing.Started != f.inputs[3].CompletedStart || !rows[3].Timing.Due.IsZero() {
		t.Fatal("carried a deadline across restarts", err)
	}
	at := f.inputs[3].CompletedStart
	f.inputs[3].CompletedStart = at.Add(-ScanInterval)
	f.deny(t)
	f.inputs[3].CompletedStart = at.Add(-ScanInterval + time.Nanosecond)
	if _, err := f.read(); err != nil {
		t.Fatal("refused an independently timed scan inside the work limit", err)
	}
	f.custody.Custody = afterCustody{f.custody.Custody, func() {
		f.inputs[3].CompletedStart = at
	}}
	f.deny(t)
}
