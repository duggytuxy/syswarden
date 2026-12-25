package observation

import "testing"

func TestFileGapMergeKeepsIndependentWarnings(t *testing.T) {
	first := FileGaps{Overflow: true, Incomplete: true}
	next := FileGaps{Invalidated: true, Stale: true}
	want := FileGaps{Overflow: true, Incomplete: true, Invalidated: true, Stale: true}
	if first.Merge(next) != want || next.Merge(first) != want || first.Merge(first) != first {
		t.Fatal("combining windows lost or invented a reported warning")
	}
	last := FileGaps{ScanOnly: true}
	want.ScanOnly = true
	if first.Merge(next).Merge(last).Merge(FileGaps{}) != want {
		t.Fatal("a clean tail cleared a reported warning")
	}
}

func TestFileGapsOnlyLowerObservedCoverage(t *testing.T) {
	for _, initial := range []NativeState{NativeUnknown, NativeObserved, NativeDegraded, NativeUnavailable} {
		sources := NativeSources{
			Logs: NativeDegraded, Audit: NativeUnavailable, Filtering: NativeObserved,
			Notifications: initial, Reconciliation: initial,
		}
		lower := initial
		if lower == NativeObserved {
			lower = NativeDegraded
		}
		for _, test := range []struct {
			gaps                          FileGaps
			notifications, reconciliation NativeState
		}{
			{FileGaps{}, initial, initial},
			{FileGaps{Overflow: true}, lower, initial},
			{FileGaps{Invalidated: true}, lower, initial},
			{FileGaps{ScanOnly: true}, lower, initial},
			{FileGaps{Incomplete: true}, initial, lower},
			{FileGaps{Stale: true}, initial, lower},
			{FileGaps{Overflow: true, Incomplete: true}, lower, lower},
		} {
			want := sources
			want.Notifications, want.Reconciliation = test.notifications, test.reconciliation
			for _, a := range []Assessment{
				Assess(Request{}, sources),
				{Native: sources, Disposition: Deferred, Capabilities: CapabilitiesMatched, Metadata: BTFMatched, ReducedCoverage: true},
			} {
				d, n, ok := a.CoverageWithFileGaps(test.gaps)
				if !ok || d != a.Disposition || n != want || a.Native != sources || !a.ReducedCoverage {
					t.Fatal("reported file gaps changed unrelated or optional coverage")
				}
			}
		}
	}
	invalid := Assessment{Disposition: NotRequested, ReducedCoverage: true, Native: NativeSources{Notifications: 255}}
	if d, n, ok := invalid.CoverageWithFileGaps(FileGaps{ScanOnly: true}); ok || n != (NativeSources{}) || d != "" {
		t.Fatal("a file signal masked an invalid assessment")
	}
}
