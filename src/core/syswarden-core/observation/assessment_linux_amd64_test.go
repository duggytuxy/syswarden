package observation

import (
	"crypto/sha256"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAssessmentDefaultDoesNoInspection(t *testing.T) {
	neverCaps := func() CapabilityState { t.Fatal("unexpected capability inspection"); return CapabilitiesUnknown }
	neverBTF := func([32]byte) BTFState { t.Fatal("unexpected kernel read"); return BTFUnknown }
	got := assess(Request{ExpectedBTF: sha256.Sum256([]byte("synthetic"))}, NativeSources{}, neverCaps, neverBTF)
	want := Assessment{Disposition: NotRequested, ReducedCoverage: true}
	if got != want || !got.Native.Incomplete() || Assess(Request{}, NativeSources{}) != want {
		t.Fatal("optional input enabled observation or supplied missing native evidence")
	}
}

func TestAssessmentRemainsDeferred(t *testing.T) {
	native := NativeSources{Logs: NativeObserved, Audit: NativeObserved, Notifications: NativeObserved, Reconciliation: NativeObserved, Filtering: NativeObserved}
	pin := sha256.Sum256([]byte("synthetic kernel metadata"))
	for _, access := range []CapabilityState{CapabilitiesUnavailable, CapabilitiesMissing, CapabilitiesExcess, CapabilitiesMatched} {
		for _, metadata := range []BTFState{BTFUnavailable, BTFInvalid, BTFTooLarge, BTFUnpinned, BTFMismatch, BTFMatched} {
			capsCalls, btfCalls := 0, 0
			result := assess(Request{Inspect: true, ExpectedBTF: pin}, native,
				func() CapabilityState { capsCalls++; return access },
				func(expected [32]byte) BTFState {
					btfCalls++
					if expected != pin {
						t.Fatal("metadata reference changed")
					}
					return metadata
				})
			if capsCalls != 1 || btfCalls != 1 || result != (Assessment{Disposition: Deferred, ReducedCoverage: true,
				Capabilities: access, Metadata: metadata, Native: native}) || result.Native.Incomplete() {
				t.Fatal("diagnostics activated a sensor or changed native evidence")
			}
		}
	}
}

func TestAssessmentNativeGapsRemainIndependent(t *testing.T) {
	complete := NativeSources{NativeObserved, NativeObserved, NativeObserved, NativeObserved, NativeObserved}
	for i := range 5 {
		for _, state := range []NativeState{NativeUnknown, NativeDegraded, NativeUnavailable, 255} {
			native := complete
			fields := []*NativeState{&native.Logs, &native.Audit, &native.Notifications, &native.Reconciliation, &native.Filtering}
			*fields[i] = state
			got := assess(Request{Inspect: true}, native, func() CapabilityState { return CapabilitiesMatched }, func([32]byte) BTFState { return BTFMatched })
			if state == 255 {
				*fields[i] = NativeUnknown
			}
			if got.Native != native || !got.Native.Incomplete() || !got.ReducedCoverage || got.Disposition != Deferred {
				t.Fatal("optional observation filled a native gap", i, state)
			}
		}
	}
}

func TestAssessmentNarrowCapabilities(t *testing.T) {
	const (
		trace    uint64 = 1 << unix.CAP_BPF
		perf     uint64 = 1 << unix.CAP_PERFMON
		expected        = trace | perf
		admin    uint64 = 1 << unix.CAP_SYS_ADMIN
		network  uint64 = 1 << unix.CAP_NET_ADMIN
	)
	for _, tc := range []struct {
		effective, permitted, inherited uint64
		want                            CapabilityState
	}{
		{0, 0, 0, CapabilitiesMissing}, {perf, expected, 0, CapabilitiesMissing}, {trace, expected, 0, CapabilitiesMissing},
		{expected, trace, 0, CapabilitiesMissing}, {expected, expected, 0, CapabilitiesMatched},
		{admin, admin, 0, CapabilitiesExcess}, {expected | network, expected | network, 0, CapabilitiesExcess},
		{expected, expected | admin, 0, CapabilitiesExcess}, {expected, expected, trace, CapabilitiesExcess},
		{expected | 1<<63, expected, 0, CapabilitiesExcess},
	} {
		if got := classifyCapabilities(tc.effective, tc.permitted, tc.inherited); got != tc.want {
			t.Fatal("unexpected capability classification", got)
		}
	}
}

func TestAssessmentRejectsOrdinaryDirectory(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	if inspectSysfs(int(dir.Fd()), [32]byte{}) != BTFUnavailable || inspectSysfs(-1, [32]byte{}) != BTFUnavailable {
		t.Fatal("ordinary or invalid descriptor appeared to be kernel metadata")
	}
}

func TestAssessmentLocalReadOnly(t *testing.T) {
	// Missing sysfs, insufficient access and unavailable kernel metadata are
	// legitimate deployment cases. None can count as a successful attachment.
	native := NativeSources{Logs: NativeObserved, Reconciliation: NativeDegraded}
	got := Assess(Request{Inspect: true}, native)
	if got.Disposition != Deferred || !got.ReducedCoverage || got.Native != native ||
		got.Metadata == BTFMatched || got.Metadata == BTFUnknown || got.Capabilities == CapabilitiesUnknown {
		t.Fatal("unexpected opt-in assessment")
	}
}

func BenchmarkDisabledAssessment(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if !Assess(Request{}, NativeSources{}).ReducedCoverage {
			b.Fatal("unexpected activation")
		}
	}
}

func BenchmarkMetadataAssessment(b *testing.B) {
	if Assess(Request{Inspect: true}, NativeSources{}).Metadata != BTFUnpinned {
		b.Skip("no supported BTF envelope available for measurement")
	}
	b.ReportAllocs()
	for b.Loop() {
		if Assess(Request{Inspect: true}, NativeSources{}).Metadata != BTFUnpinned {
			b.Fatal("BTF availability changed during measurement")
		}
	}
}

func BenchmarkSyntheticQueue(b *testing.B) {
	q := NewBuffer()
	var seq uint64
	b.ReportAllocs()
	for b.Loop() {
		for range DrainLimit {
			seq++
			if !q.Offer(Sample{Sequence: seq, Kind: Process}) {
				b.Fatal("unexpected drop")
			}
		}
		if len(q.Drain()) != DrainLimit {
			b.Fatal("missing samples")
		}
	}
	q.Close()
}
