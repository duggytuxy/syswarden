package integrity

import (
	"context"
	"errors"
	"testing"

	"syswarden-core/observation"
)

func TestLiveQueueLossDowngradesNativeCoverage(t *testing.T) {
	f := newMonitorFixture(t, 24)
	first := f.scan(t, nil)
	native := observation.NativeSources{
		Logs: observation.NativeObserved, Audit: observation.NativeUnavailable, Filtering: observation.NativeObserved,
		Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
	}
	local := observation.LocalAssessment{
		Identity: f.start.Identity, ObservedAt: f.now.Unix(),
		Assessment: observation.Assess(observation.Request{}, native),
	}
	if got, ok := first.FileCoverage(f.start, first.Cursor, local); !ok || !got.ReducedCoverage ||
		got.Native.Notifications != observation.NativeObserved || got.Native.Reconciliation != observation.NativeDegraded {
		t.Fatal("startup gap was lost")
	}
	captureWrite(t, f.files, "other", []byte("noise"))
	for range 300 {
		if f.files.Rename("other", "noise") != nil || f.files.Rename("noise", "other") != nil {
			t.Fatal("could not exercise the bounded drain")
		}
	}
	loss := f.scan(t, nil)
	if !loss.Hints.Overflow || loss.ScanOnly {
		t.Fatal("queue pressure did not force watch replacement")
	}
	// Neither clearing display flags nor later successful replacement of
	// the watches can restore observations lost from the prior queue.
	loss.Hints = Hints{}
	want := native
	want.Notifications = observation.NativeDegraded
	got, ok := loss.FileCoverage(first.Cursor, loss.Cursor, local)
	if !ok || got.Native != want || got.Disposition != observation.NotRequested || !got.ReducedCoverage || got.Missing {
		t.Fatal("real queue loss altered unrelated native coverage")
	}
	local.Gaps.Incomplete = true
	want.Reconciliation = observation.NativeDegraded
	if got, ok := loss.FileCoverage(first.Cursor, loss.Cursor, local); !ok || got.Native != want {
		t.Fatal("lost the independent interruption")
	}
	if got, ok := loss.FileCoverage(first.Cursor, loss.Cursor, observation.LocalAssessment{}); !ok || !got.Missing ||
		!got.ReducedCoverage || got.Native != (observation.NativeSources{}) {
		t.Fatal("queue hints created an absent assessment")
	}
	if _, ok := loss.FileCoverage(f.start, loss.Cursor, local); ok {
		t.Fatal("accepted a different group beginning in the same second")
	}
	if _, ok := loss.FileCoverage(first.Cursor, first.Cursor, local); ok {
		t.Fatal("accepted a different terminal position")
	}
	local.Identity.Epoch = "unrelated"
	if _, ok := loss.FileCoverage(first.Cursor, loss.Cursor, local); ok {
		t.Fatal("accepted a different node epoch")
	}
	local.Identity = first.Cursor.Identity
	idle, err := f.m.Poll(t.Context(), first.Head, nil)
	if err != nil || idle.Scanned {
		t.Fatal("expected an idle poll", err)
	}
	if _, ok := idle.FileCoverage(first.Cursor, loss.Cursor, local); ok {
		t.Fatal("idle poll manufactured a coverage report")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := f.m.Reconcile(ctx, first.Head, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete {
		t.Fatal("expected an acknowledged interruption", err)
	}
	gap.Complete = true
	if _, err := gap.ComparisonReference(); !errors.Is(err, ErrComparison) {
		t.Fatal("edited display created a native comparison")
	}
	local.Gaps = observation.FileGaps{}
	want.Notifications = observation.NativeObserved
	if got, ok := gap.FileCoverage(loss.Cursor, gap.Cursor, local); !ok || got.Native != want {
		t.Fatal("interruption lost after editing the display")
	}
	local.ObservedAt++
	if _, ok := gap.FileCoverage(loss.Cursor, gap.Cursor, local); ok {
		t.Fatal("accepted a later assessment")
	}

	full := newMonitorFixture(t, 3)
	out, err := full.m.Poll(t.Context(), full.record.Expected, nil)
	if !errors.Is(err, ErrAudit) {
		t.Fatal("expected a partial append", err)
	}
	local.ObservedAt--
	if _, ok := out.FileCoverage(full.start, out.Cursor, local); ok {
		t.Fatal("partial append manufactured a coverage report")
	}
	if _, err := out.ComparisonReference(); !errors.Is(err, ErrComparison) {
		t.Fatal("partial append manufactured a comparison")
	}
}
