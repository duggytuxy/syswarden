package integrity

import (
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/observation"
)

// ScanAssessment binds a separately authenticated native report to one
// acknowledged attempt. Keep both cursors even if the report is missing.
type ScanAssessment struct {
	Start, End v5.JournalCursor            `json:"-"`
	Local      observation.LocalAssessment `json:"-"`
}

// FileCoverage applies all recorded file interruptions through each attempt
// in order. Other native states remain specific to that assessment. Resolve
// the reports, their cursor bindings and read authority independently.
func (h ScanHistory) FileCoverage(inputs []ScanAssessment) ([]observation.LocalCoverage, bool) {
	return h.fileCoverage(inputs, observation.FileGaps{}, nil)
}

func (h ScanHistory) fileCoverage(inputs []ScanAssessment, gaps observation.FileGaps, interruptions map[v5.JournalCursor]observation.FileGaps) ([]observation.LocalCoverage, bool) {
	if len(h.scans) == 0 || len(inputs) != len(h.scans) {
		return nil, false
	}
	out := make([]observation.LocalCoverage, len(inputs))
	for i, input := range inputs {
		r := h.scans[i].receipt
		if input.Start != r.start || input.End != r.end {
			return nil, false
		}
		gaps = gaps.Merge(interruptions[r.start]).Merge(r.gaps)
		coverage, ok := input.Local.AtScan(r.end.Identity, r.at, gaps)
		if !ok {
			return nil, false
		}
		out[i] = coverage
		gaps = gaps.Merge(input.Local.Gaps)
	}
	return out, true
}
