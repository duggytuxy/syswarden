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

func (h ScanHistory) fileCoverage(inputs []ScanAssessment, prior observation.FileGaps, interruptions map[v5.JournalCursor]observation.FileGaps) ([]observation.LocalCoverage, bool) {
	return coverageRows(h.coverageHistory(inputs, prior, interruptions))
}

// Keep the origins separate even when both sources report the same gap.
// Only their union determines the native assessment at this attempt.
type scanCoverage struct {
	local                 observation.LocalCoverage
	recorded, independent observation.FileGaps
	restart               bool
}

// Apply an independent report at the authenticated terminal instant.
// The caller checks both cursors and merges any restart interruption first.
func (s *scanCoverage) apply(input ScanAssessment, at int64, gaps observation.FileGaps, restart bool) bool {
	s.recorded = s.recorded.Merge(gaps)
	s.independent = s.independent.Merge(input.Local.Gaps)
	s.restart = restart
	var ok bool
	s.local, ok = input.Local.AtScan(input.End.Identity, at, s.recorded.Merge(s.independent))
	return ok
}

func coverageRows(history []scanCoverage, ok bool) ([]observation.LocalCoverage, bool) {
	if !ok {
		return nil, false
	}
	rows := make([]observation.LocalCoverage, len(history))
	for i, entry := range history {
		rows[i] = entry.local
	}
	return rows, true
}

func (h ScanHistory) coverageHistory(inputs []ScanAssessment, recorded observation.FileGaps, interruptions map[v5.JournalCursor]observation.FileGaps) ([]scanCoverage, bool) {
	if len(h.scans) == 0 || len(inputs) != len(h.scans) {
		return nil, false
	}
	progress := scanCoverage{recorded: recorded}
	out := make([]scanCoverage, len(inputs))
	for i, input := range inputs {
		r := h.scans[i].receipt
		if input.Start != r.start || input.End != r.end {
			return nil, false
		}
		before, restart := interruptions[r.start]
		progress.independent = progress.independent.Merge(before)
		if !progress.apply(input, r.at, r.gaps, restart) {
			return nil, false
		}
		out[i] = progress
	}
	return out, true
}
