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
	var independent observation.FileGaps
	out := make([]scanCoverage, len(inputs))
	for i, input := range inputs {
		r := h.scans[i].receipt
		if input.Start != r.start || input.End != r.end {
			return nil, false
		}
		before, restart := interruptions[r.start]
		recorded = recorded.Merge(r.gaps)
		independent = independent.Merge(before).Merge(input.Local.Gaps)
		coverage, ok := input.Local.AtScan(r.end.Identity, r.at, recorded.Merge(independent))
		if !ok {
			return nil, false
		}
		out[i] = scanCoverage{local: coverage, recorded: recorded, independent: independent, restart: restart}
	}
	return out, true
}
