package observation

import "testing"

func TestAssessmentCoverageWithoutAuthority(t *testing.T) {
	sources := NativeSources{Logs: NativeObserved, Audit: NativeUnavailable, Notifications: NativeDegraded, Reconciliation: NativeObserved}
	check := func(t *testing.T, a Assessment, expected Disposition) {
		t.Helper()
		d, n, ok := a.Coverage()
		if !ok || d != expected || n != sources || !n.Incomplete() {
			t.Fatal("native source or optional gap changed")
		}
	}
	check(t, Assess(Request{}, sources), NotRequested)
	for _, caps := range []CapabilityState{CapabilitiesUnavailable, CapabilitiesMissing, CapabilitiesExcess, CapabilitiesMatched} {
		for _, meta := range []BTFState{BTFUnavailable, BTFInvalid, BTFTooLarge, BTFUnpinned, BTFMismatch, BTFMatched} {
			a := assess(Request{Inspect: true}, sources, func() CapabilityState { return caps }, func([32]byte) BTFState { return meta })
			check(t, a, Deferred)
		}
	}
	for _, bad := range []Assessment{
		{}, {Disposition: NotRequested}, {Disposition: NotRequested, ReducedCoverage: true, Capabilities: CapabilitiesMatched},
		{Disposition: NotRequested, ReducedCoverage: true, Metadata: BTFMatched},
		{Disposition: Deferred, ReducedCoverage: true, Capabilities: CapabilitiesMatched, Metadata: "unknown-profile"},
		{Disposition: Deferred, ReducedCoverage: true, Capabilities: "unreviewed", Metadata: BTFMatched},
		{Disposition: Deferred, ReducedCoverage: true, Capabilities: CapabilitiesMatched, Metadata: BTFUnknown},
		{Disposition: Deferred, ReducedCoverage: true, Capabilities: CapabilitiesUnknown, Metadata: BTFMatched},
		{Disposition: "enabled", ReducedCoverage: true},
		{Disposition: NotRequested, ReducedCoverage: true, Native: NativeSources{Logs: 255}},
	} {
		if d, n, ok := bad.Coverage(); ok || d != "" || n != (NativeSources{}) {
			t.Fatal("invalid diagnostic released coverage")
		}
	}
	unrecognized := sources
	unrecognized.Filtering = 255
	check(t, Assess(Request{}, unrecognized), NotRequested)
}
