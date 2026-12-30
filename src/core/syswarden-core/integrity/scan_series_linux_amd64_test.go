package integrity

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/observation"
)

// Close and reopen real custody between publications. Hold only local
// receipts for the separate series review, with no supplied comparisons.
func receiptSeries(t *testing.T, cancelMiddle bool) (ReplacementAudit, []RestartPublication, []ScanAssessment) {
	t.Helper()
	f := retainedReplacementUntil(t, 6, time.Minute)
	plan := f.restartPlan()
	previous := f.review(t)
	at := previous.RestartPosition().notBefore
	var series []RestartPublication
	var inputs []ScanAssessment
	for i := range 3 {
		start := plan.History[len(plan.History)-1].Trust.ExpectedNext.Cursor
		if i == 2 {
			captureWrite(t, f.files, "group/settings/approved/example.conf", []byte("offline change"))
		}
		run := f.restartWithPlan(t, plan)
		at = at.Add(time.Second)
		run.now = at
		var attempt Observation
		var comparisons []AuditComparison
		if cancelMiddle && i == 1 {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var err error
			attempt, err = run.m.Reconcile(ctx, plan.Current, nil)
			if !errors.Is(err, context.Canceled) || attempt.Complete || !attempt.Stale {
				t.Fatal("lost the middle interruption", err)
			}
		} else {
			attempt = run.scan(t, nil)
			comparisons = append(comparisons, retainedComparison(attempt, nil))
			if i == 2 && !slices.Equal(attempt.Changes, []Change{{Content: true}}) {
				t.Fatal("missed offline drift after the last restart")
			}
		}
		pub := f.commitRestart(t, &plan, run, attempt.Cursor, comparisons...)
		history, err := CollectScans(plan.Current, start, attempt.Cursor, []Observation{attempt})
		if err != nil {
			t.Fatal(err)
		}
		pub.Comparisons = nil
		series = append(series, RestartPublication{History: history, Publication: pub})
		inputs = append(inputs, ScanAssessment{Start: start, End: attempt.Cursor, Local: observation.LocalAssessment{
			Identity: start.Identity, ObservedAt: at.Unix(),
			Assessment: observation.Assess(observation.Request{}, observation.NativeSources{
				Logs: observation.NativeObserved, Audit: observation.NativeUnavailable, Filtering: observation.NativeObserved,
				Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
			}),
		}})
	}
	return previous, series, inputs
}

func TestRestartSeriesRequiresCompleteSignedInterval(t *testing.T) {
	previous, series, inputs := receiptSeries(t, true)
	end := series[2].Publication.Trust.ExpectedNext
	want := []ScanReport{
		{Sequence: inputs[0].End.NextSequence - 1, Complete: true, Stale: true},
		{Sequence: inputs[1].End.NextSequence - 1, Stale: true, ScanOnly: true},
		{Sequence: inputs[2].End.NextSequence - 1, Complete: true, Stale: true},
	}
	got, err := VerifyRestartSeries(previous, series, end)
	if err != nil || !slices.Equal(got.Reports(), want) {
		t.Fatal("lost a restart boundary or incomplete publication", err)
	}
	deny := func(prior ReplacementAudit, pubs []RestartPublication, anchor v5.JournalCheckpointAnchor) {
		t.Helper()
		review, err := VerifyRestartSeries(prior, pubs, anchor)
		if err == nil || review.Reports() != nil || review.history.scans != nil || review.anchors != nil {
			t.Fatal("released a partial series")
		}
	}
	deny(previous, nil, end)
	deny(previous, series[:2], end)
	deny(previous, series[1:], end)
	deny(previous, []RestartPublication{series[0], series[2]}, end)
	deny(previous, []RestartPublication{series[0], series[0], series[2]}, end)
	deny(previous, []RestartPublication{series[1], series[0], series[2]}, end)
	changed := end
	changed.PreviousSHA256 = series[1].Publication.Trust.ExpectedNext.PreviousSHA256
	deny(previous, series, changed)
	full := previous
	full.replacement.Scans = make([]ScanReport, MaxAuditScans-2)
	deny(full, series, end)
	for i := range series {
		bad := slices.Clone(series)
		bad[i].History = series[(i+1)%len(series)].History
		deny(previous, bad, end)
		bad = slices.Clone(series)
		bad[i].Publication.Window.Signature = nil
		deny(previous, bad, end)
	}
	clear(series)
	if !slices.Equal(got.Reports(), want) {
		t.Fatal("reused publication buffer changed the completed review")
	}
}

func TestNativeInterruptionsApplyOnlyFromBoundRestart(t *testing.T) {
	previous, series, inputs := receiptSeries(t, false)
	got, err := VerifyRestartSeries(previous, series, series[2].Publication.Trust.ExpectedNext)
	if err != nil {
		t.Fatal(err)
	}
	var intervals []RestartInterval
	for _, pub := range series {
		trust := pub.Publication.Trust
		intervals = append(intervals, RestartInterval{Start: trust.Source.Anchor, End: trust.ExpectedNext})
	}
	inputs[1].Local = observation.LocalAssessment{}
	without, ok := got.CoverageAcrossRestarts(inputs, intervals)
	if !ok || without[2].Native.Notifications != observation.NativeObserved {
		t.Fatal("invented a notification interruption")
	}
	intervals[1].Before.Invalidated = true
	rows, ok := got.CoverageAcrossRestarts(inputs, intervals)
	if !ok || len(rows) != 3 || rows[0] != without[0] || rows[0].Native.Notifications != observation.NativeObserved ||
		rows[1] != (observation.LocalCoverage{Missing: true, ReducedCoverage: true}) {
		t.Fatal("outage changed earlier native observations or filled a missing report")
	}
	want := without[2]
	want.Native.Notifications = observation.NativeDegraded
	if rows[2] != want || !rows[2].ReducedCoverage || rows[2].Disposition != observation.NotRequested ||
		rows[2].Native.Reconciliation != observation.NativeDegraded || rows[2].Native.Audit != observation.NativeUnavailable {
		t.Fatal("lost the outage or changed an independent native source")
	}
	deny := func(in []RestartInterval) {
		t.Helper()
		if rows, ok := got.CoverageAcrossRestarts(inputs, in); ok || rows != nil {
			t.Fatal("misbound native interval returned partial coverage")
		}
	}
	deny(nil)
	deny(intervals[:2])
	bad := slices.Clone(intervals)
	bad[1].Start.PreviousSHA256 = intervals[2].Start.PreviousSHA256
	deny(bad)
	bad = slices.Clone(intervals)
	bad[2].End.NextSequence++
	deny(bad)
	inputs[2].Local.ObservedAt--
	deny(intervals)
}
