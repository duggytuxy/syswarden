package integrity

import "syswarden-core/observation"

// RestartCoverage keeps the file warnings and missing report count for
// this restart through the current attempt. Coverage uses the current
// native assessment only. Preserve the generation totals alongside it.
type RestartCoverage struct {
	Attempts, MissingReports      int                       `json:"-"`
	RecordedGaps, IndependentGaps observation.FileGaps      `json:"-"`
	Coverage                      observation.LocalCoverage `json:"-"`
}

func (r *RestartCoverage) add(input ScanAssessment, at int64, gaps observation.FileGaps) bool {
	r.RecordedGaps = r.RecordedGaps.Merge(gaps)
	r.IndependentGaps = r.IndependentGaps.Merge(input.Local.Gaps)
	local, ok := input.Local.AtScan(input.End.Identity, at, r.RecordedGaps.Merge(r.IndependentGaps))
	if !ok {
		return false
	}
	r.Coverage = local
	r.Attempts++
	if local.Missing {
		r.MissingReports++
	}
	return true
}
