package observation

import (
	"encoding/json"
	"testing"

	v5 "syswarden-core/contracts/v5"
)

func TestLocalCoverageRequiresCurrentEpochAndTime(t *testing.T) {
	id := v5.NodeIdentity{ClusterID: "test", NodeID: "node", Epoch: "one"}
	const now = 1234
	a := LocalAssessment{}
	if got, ok := a.At(id, now); !ok || !got.Missing || !got.ReducedCoverage || got.Native != (NativeSources{}) {
		t.Fatal("missing report implied native coverage")
	}
	sources := NativeSources{Logs: NativeObserved, Audit: NativeUnavailable, Notifications: NativeObserved,
		Reconciliation: NativeObserved, Filtering: NativeDegraded}
	a = LocalAssessment{Identity: id, ObservedAt: now, Assessment: Assess(Request{}, sources),
		Gaps: FileGaps{Overflow: true, Incomplete: true}}
	want := sources
	want.Notifications, want.Reconciliation = NativeDegraded, NativeDegraded
	for _, disposition := range []Disposition{NotRequested, Deferred} {
		if disposition == Deferred {
			a.Assessment = Assessment{Disposition: Deferred, ReducedCoverage: true, Native: sources,
				Metadata: BTFMatched, Capabilities: CapabilitiesMatched}
		}
		got, ok := a.At(id, now)
		if !ok || got.Missing || !got.ReducedCoverage || got.Disposition != disposition || got.Native != want {
			t.Fatal("diagnostics changed fallback coverage")
		}
		for _, private := range []any{a, got} {
			if raw, err := json.Marshal(private); err != nil || string(raw) != "{}" {
				t.Fatal("local coverage was disclosed")
			}
		}
	}
	for _, change := range []func(*LocalAssessment){
		func(a *LocalAssessment) { a.Identity.Epoch = "two" },
		func(a *LocalAssessment) { a.ObservedAt-- },
		func(a *LocalAssessment) { a.ObservedAt++ },
		func(a *LocalAssessment) { a.Assessment.ReducedCoverage = false },
		func(a *LocalAssessment) { a.Assessment = Assessment{} },
	} {
		bad := a
		change(&bad)
		if got, ok := bad.At(id, now); ok || got != (LocalCoverage{}) {
			t.Fatal("unbound source status reached the review")
		}
	}
}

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
