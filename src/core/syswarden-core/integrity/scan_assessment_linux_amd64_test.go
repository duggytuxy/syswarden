package integrity

import (
	"context"
	"errors"
	"slices"
	"testing"

	"syswarden-core/observation"
)

func TestScanHistoryRetainsFallbackGapsAcrossRetries(t *testing.T) {
	f := newMonitorFixture(t, 24)
	first := f.scan(t, nil)
	reconcile := func() Observation {
		t.Helper()
		o, err := f.m.Reconcile(t.Context(), first.Head, nil)
		if err != nil || !o.Complete || o.ScanOnly {
			t.Fatal("expected a complete reconciliation", err)
		}
		return o
	}
	clean := reconcile()
	// An exhausted notification budget forces watch replacement. Keep
	// the interruption even with no independent report at that position.
	captureWrite(t, f.files, "other", []byte("noise"))
	for range 300 {
		if f.files.Rename("other", "noise") != nil || f.files.Rename("noise", "other") != nil {
			t.Fatal("could not exercise the bounded drain")
		}
	}
	loss := f.scan(t, nil)
	if !loss.Hints.Overflow || loss.ScanOnly {
		t.Fatal("expected a fresh notification queue after loss")
	}
	loss.Hints = Hints{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := f.m.Reconcile(ctx, first.Head, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete {
		t.Fatal("missing interruption", err)
	}
	last := reconcile()
	h, err := CollectScans(first.Head, first.Cursor, last.Cursor, []Observation{clean, loss, gap, last})
	if err != nil {
		t.Fatal(err)
	}
	native := observation.NativeSources{
		Logs: observation.NativeObserved, Audit: observation.NativeUnavailable, Filtering: observation.NativeObserved,
		Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
	}
	local := observation.LocalAssessment{Identity: first.Cursor.Identity, ObservedAt: f.now.Unix(),
		Assessment: observation.Assess(observation.Request{}, native)}
	deferred := local
	deferred.Assessment.Disposition = observation.Deferred
	deferred.Assessment.Capabilities = observation.CapabilitiesMissing
	deferred.Assessment.Metadata = observation.BTFUnavailable
	deferred.Assessment.Native.Logs = observation.NativeUnknown
	reports := []ScanAssessment{
		{Start: first.Cursor, End: clean.Cursor, Local: local},
		{Start: clean.Cursor, End: loss.Cursor},
		{Start: loss.Cursor, End: gap.Cursor, Local: local},
		{Start: gap.Cursor, End: last.Cursor, Local: deferred},
	}
	degraded := native
	degraded.Notifications, degraded.Reconciliation = observation.NativeDegraded, observation.NativeDegraded
	final := degraded
	final.Logs = observation.NativeUnknown
	expected := []observation.LocalCoverage{
		{ReducedCoverage: true, Disposition: observation.NotRequested, Native: native},
		{ReducedCoverage: true, Missing: true},
		{ReducedCoverage: true, Disposition: observation.NotRequested, Native: degraded},
		{ReducedCoverage: true, Disposition: observation.Deferred, Native: final},
	}
	if got, ok := h.FileCoverage(reports); !ok || !slices.Equal(got, expected) {
		t.Fatal("retry cleared loss or changed unrelated native states")
	}
	reports[0].Local.Gaps.Incomplete = true
	expected[0].Native.Reconciliation = observation.NativeDegraded
	if got, ok := h.FileCoverage(reports); !ok || !slices.Equal(got, expected) {
		t.Fatal("lost the independent warning")
	}
	deny := func(in []ScanAssessment) {
		t.Helper()
		if got, ok := h.FileCoverage(in); ok || got != nil {
			t.Fatal("released coverage for a disputed interval")
		}
	}
	deny(reports[:3])
	deny([]ScanAssessment{reports[0], reports[1], reports[3], reports[2]})
	for _, alter := range []func(*ScanAssessment){
		func(a *ScanAssessment) { a.Start = clean.Cursor },
		func(a *ScanAssessment) { a.End.PreviousSHA256 = first.Cursor.PreviousSHA256 },
		func(a *ScanAssessment) { a.Local.ObservedAt++ },
		func(a *ScanAssessment) { a.Local.Identity.Epoch = "other" },
		func(a *ScanAssessment) { a.Local.Assessment.ReducedCoverage = false },
	} {
		in := slices.Clone(reports)
		alter(&in[3])
		deny(in)
	}
}
