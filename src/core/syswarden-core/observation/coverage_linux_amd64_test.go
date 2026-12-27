package observation

import (
	"encoding/json"
	"sync"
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

func TestMonitorReservesLossIntervalsAcrossPollModes(t *testing.T) {
	id := v5.NodeIdentity{ClusterID: "test", NodeID: "node", Epoch: "one"}
	buffer := NewBuffer()
	coverage, ordinary := buffer.Monitor(), buffer.Monitor()
	if _, ok := coverage.PollCoverage(id, 1, LocalAssessment{}); !ok {
		t.Fatal("initial coverage unavailable")
	}
	ordinary.Poll()
	for _, now := range []int64{2, 3} {
		buffer.ReportLoss(3)
		if !buffer.Offer(Sample{Sequence: 4, Kind: File}) {
			t.Fatal("missing sample")
		}
		before := buffer.Status()
		copyCoverage, copyOrdinary := coverage, ordinary
		if got := copyCoverage.Poll(); got != (Monitor{}).Poll() {
			t.Fatal("an ordinary poll took the coverage interval")
		}
		if got, ok := copyOrdinary.PollCoverage(id, now, LocalAssessment{}); ok || got != (CoverageInterval{}) {
			t.Fatal("coverage took the ordinary interval")
		}
		want := Interval{Current: before, ProducerDrops: 3, SequenceGaps: 3}
		got, ok := coverage.PollCoverage(id, now, LocalAssessment{})
		if !ok || !got.Fallback.Missing || got.Queue != want || ordinary.Poll() != want || buffer.Status() != before {
			t.Fatal("cross-mode calls lost drops or changed the independent queue")
		}
		buffer.Close()
		if copyCoverage.Poll() != (Monitor{}).Poll() {
			t.Fatal("an ordinary poll took the terminal coverage interval")
		}
		next := NewBuffer()
		var final Interval
		coverage, final, ok = next.ContinueMonitor(coverage)
		if !ok || final.DiscardedOnClose != 1 || final.ProducerDrops != 0 {
			t.Fatal("lost the terminal discard or repeated an earlier loss")
		}
		ordinary, final, ok = next.ContinueMonitor(ordinary)
		if !ok || final.DiscardedOnClose != 1 || final.ProducerDrops != 0 {
			t.Fatal("independent terminal interval changed")
		}
		buffer = next
	}

	// Whichever mode wins the first poll, only one receives the loss.
	buffer.ReportLoss(5)
	reader := buffer.Monitor()
	var plain Interval
	var enrolled CoverageInterval
	var ok bool
	var readers sync.WaitGroup
	readers.Go(func() { plain = reader.Poll() })
	readers.Go(func() { enrolled, ok = reader.PollCoverage(id, 4, LocalAssessment{}) })
	readers.Wait()
	want := Interval{Current: buffer.Status(), ProducerDrops: 5}
	if ok {
		if enrolled.Queue != want || plain != (Monitor{}).Poll() {
			t.Fatal("ordinary poll interfered with enrollment")
		}
	} else if plain != want || enrolled != (CoverageInterval{}) {
		t.Fatal("enrollment interfered with ordinary polling")
	}
}

func TestCoverageHandoffKeepsEnrollmentAndInspectionTime(t *testing.T) {
	id := v5.NodeIdentity{ClusterID: "test", NodeID: "node", Epoch: "one"}
	buffer := NewBuffer()
	reader := buffer.Monitor()
	report := LocalAssessment{Identity: id, ObservedAt: 100, Assessment: Assess(Request{}, NativeSources{Logs: NativeObserved})}
	if _, ok := reader.PollCoverage(id, 100, report); !ok {
		t.Fatal("initial coverage unavailable")
	}
	for _, now := range []int64{100, 103, 104} {
		buffer.ReportLoss(3)
		buffer.Close()
		next := NewBuffer()
		next.ReportLoss(1)
		if !next.Offer(Sample{Sequence: 2, Kind: File}) {
			t.Fatal("new stream refused a sample")
		}
		replacement, final, ok := next.ContinueMonitor(reader)
		if !ok || final.ProducerDrops != 3 || final.Current.Accounting() != MissingFinal {
			t.Fatal("old losses did not stay with their stream")
		}
		alias := replacement
		other := id
		other.Epoch = "two"
		if got, ok := alias.PollCoverage(other, now, LocalAssessment{}); ok || got != (CoverageInterval{}) {
			t.Fatal("missing report allowed a changed epoch")
		}
		earlier := report.ObservedAt - 1
		if got, ok := alias.PollCoverage(id, earlier, LocalAssessment{}); ok || got != (CoverageInterval{}) {
			t.Fatal("replacement accepted a clock rollback")
		}
		report.ObservedAt = now
		got, ok := replacement.PollCoverage(id, now, LocalAssessment{})
		if !ok || !got.Fallback.Missing || !got.Fallback.ReducedCoverage || got.Fallback.Native != (NativeSources{}) ||
			got.Queue.ProducerDrops != 1 || got.Queue.SequenceGaps != 1 || got.Queue.Current.Pending != 1 {
			t.Fatal("handoff inherited native coverage or lost early queue activity")
		}
		if got, ok := alias.PollCoverage(id, now, report); !ok || got.Queue.ProducerDrops != 0 ||
			got.Fallback.Native.Logs != NativeObserved || !got.Fallback.ReducedCoverage {
			t.Fatal("fresh fallback assessment repeated loss or enabled observation")
		}
		reader, buffer = replacement, next
	}
}

func TestMonitorKeepsLossSeparateFromNativeFallback(t *testing.T) {
	id := v5.NodeIdentity{ClusterID: "test", NodeID: "node", Epoch: "one"}
	buffer := NewBuffer()
	reader := buffer.Monitor()
	other := reader
	sources := NativeSources{Logs: NativeObserved, Audit: NativeUnavailable, Notifications: NativeObserved,
		Reconciliation: NativeObserved, Filtering: NativeDegraded}
	report := LocalAssessment{Identity: id, ObservedAt: 100, Assessment: Assess(Request{}, sources)}
	if !buffer.Offer(Sample{Sequence: 1, Kind: File}) {
		t.Fatal("first sample rejected")
	}
	first, ok := reader.PollCoverage(id, 100, report)
	if !ok || first.Queue.Current.Pending != 1 || first.Queue.Current.Degraded ||
		first.Fallback.Native != sources || first.Fallback.Disposition != NotRequested || !first.Fallback.ReducedCoverage {
		t.Fatal("default diagnostic changed the queued sample or native fallback")
	}
	buffer.ReportLoss(3)
	if !buffer.Offer(Sample{Sequence: 5, Kind: Process}) {
		t.Fatal("sample after loss rejected")
	}
	wrong := id
	wrong.Epoch = "two"
	for _, bad := range []LocalAssessment{
		{Identity: wrong, ObservedAt: 101, Assessment: report.Assessment},
		{Identity: id, ObservedAt: 99, Assessment: report.Assessment},
		{Identity: id, ObservedAt: 101, Assessment: Assessment{Disposition: "enabled"}},
	} {
		if got, ok := other.PollCoverage(bad.Identity, bad.ObservedAt, bad); ok || got != (CoverageInterval{}) {
			t.Fatal("invalid inspection advanced the subscription")
		}
	}
	if got, ok := other.PollCoverage(id, 101, report); ok || got != (CoverageInterval{}) {
		t.Fatal("stale report consumed a loss interval")
	}
	report.ObservedAt = 101
	report.Assessment = Assessment{Disposition: Deferred, ReducedCoverage: true,
		Capabilities: CapabilitiesMatched, Metadata: BTFMatched, Native: sources}
	report.Gaps = FileGaps{Overflow: true}
	next, ok := reader.PollCoverage(id, 101, report)
	sources.Notifications = NativeDegraded
	if !ok || next.Queue.Current.Pending != 2 || next.Queue.ProducerDrops != 3 || next.Queue.SequenceGaps != 3 ||
		!next.Queue.Current.Degraded || next.Fallback.Disposition != Deferred || !next.Fallback.ReducedCoverage ||
		next.Fallback.Native != sources {
		t.Fatal("loss signals changed fallback or disappeared after a refused read")
	}
	if raw, err := json.Marshal(next); err != nil || string(raw) != "{}" {
		t.Fatal("private assessment or counters reached JSON")
	}
	buffer.Close()
	final, ok := other.PollCoverage(id, 102, LocalAssessment{})
	if !ok || !final.Fallback.Missing || final.Fallback.Native != (NativeSources{}) || !final.Fallback.ReducedCoverage ||
		final.Queue.ProducerDrops != 0 || final.Queue.DiscardedOnClose != 2 || final.Queue.Current.Accounting() != MissingFinal {
		t.Fatal("closure without a report concealed discards or invented native coverage")
	}
	if _, _, ok := NewBuffer().ContinueMonitor(reader); !ok {
		t.Fatal("handoff failed")
	}
	if got, ok := other.PollCoverage(id, 103, LocalAssessment{}); ok || got != (CoverageInterval{}) {
		t.Fatal("a retired subscription accepted a new inspection")
	}
}
