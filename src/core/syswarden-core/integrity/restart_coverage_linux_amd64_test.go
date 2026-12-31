package integrity

import (
	"encoding/json"
	"testing"

	"syswarden-core/observation"
)

func TestRestartCoverageKeepsEarlierLossSeparateFromCurrentFallback(t *testing.T) {
	f := committedTimeline(t)
	f.intervals[0].Before.Invalidated = true
	f.inputs[0].Local = observation.LocalAssessment{}
	f.inputs[1].Local.Gaps.Overflow = true
	f.inputs[2].Local = observation.LocalAssessment{}
	f.intervals[1].Before.ScanOnly = true
	last := &f.inputs[3].Local.Assessment
	last.Disposition = observation.Deferred
	last.Capabilities = observation.CapabilitiesMatched
	last.Metadata = observation.BTFMatched
	rows, err := f.read()
	if err != nil || len(rows) != 4 {
		t.Fatal("could not recover fallback intervals", err)
	}
	for i, row := range rows {
		r := row.SinceRestart
		if r.Attempts != []int{1, 2, 1, 1}[i] || r.MissingReports != []int{1, 1, 1, 0}[i] ||
			r.Coverage.Missing != (i == 0 || i == 2) || !r.Coverage.ReducedCoverage {
			t.Fatal("lost a missing native report or a restart boundary")
		}
		if b, err := json.Marshal(r); err != nil || string(b) != "{}" {
			t.Fatal("serialized a private interval", err)
		}
	}
	first, next, interrupted, restored := rows[0].SinceRestart, rows[1].SinceRestart, rows[2].SinceRestart, rows[3].SinceRestart
	if first.IndependentGaps != (observation.FileGaps{Invalidated: true}) ||
		next.IndependentGaps != (observation.FileGaps{Invalidated: true, Overflow: true}) ||
		interrupted.IndependentGaps != (observation.FileGaps{ScanOnly: true}) ||
		!interrupted.RecordedGaps.Overflow || !interrupted.RecordedGaps.Incomplete ||
		restored.IndependentGaps != (observation.FileGaps{}) || restored.RecordedGaps != (observation.FileGaps{Stale: true}) {
		t.Fatal("mixed independent and signed losses between restarts")
	}
	if restored.Coverage.Disposition != observation.Deferred || restored.Coverage.Native.Notifications != observation.NativeObserved ||
		restored.Coverage.Native.Reconciliation != observation.NativeDegraded || restored.Coverage.Native.Audit != observation.NativeUnavailable ||
		rows[3].Coverage.Native.Notifications != observation.NativeDegraded || !rows[3].RecordedGaps.Incomplete ||
		!rows[3].IndependentGaps.Invalidated || !rows[3].IndependentGaps.Overflow || !rows[3].IndependentGaps.ScanOnly {
		t.Fatal("fresh native report erased a prior warning or enabled a sensor")
	}
	last.ReducedCoverage = false
	f.deny(t)
}
