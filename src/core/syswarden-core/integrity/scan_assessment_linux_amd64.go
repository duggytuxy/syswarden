package integrity

import (
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/observation"
)

// ScanAssessment binds a separately authenticated native report to one
// acknowledged attempt. Keep both cursors even if the report is missing.
type ScanAssessment struct {
	Start, End v5.JournalCursor            `json:"-"`
	Local      observation.LocalAssessment `json:"-"`
	// Optional UTC start of a completed comparison. Authenticate this
	// separately against both cursors. The journal signs only the end.
	CompletedStart time.Time `json:"-"`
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
	schedule              scanSchedule
	interval              RestartCoverage
}

// Include the interruption before this restart in both views. Keep earlier
// warnings in the generation view even when a new interval begins.
func (s *scanCoverage) beginRestart(before observation.FileGaps) {
	s.independent = s.independent.Merge(before)
	s.interval = RestartCoverage{IndependentGaps: before}
	s.schedule.deadline = time.Time{}
}

// Apply an independent report at the authenticated terminal instant.
func (s *scanCoverage) apply(input ScanAssessment, at time.Time, gaps observation.FileGaps, restart bool) bool {
	if !s.schedule.advance(input.CompletedStart, at, gaps) {
		return false
	}
	s.recorded = s.recorded.Merge(gaps)
	s.independent = s.independent.Merge(input.Local.Gaps)
	s.restart = restart
	var ok bool
	s.local, ok = input.Local.AtScan(input.End.Identity, at.Unix(), s.recorded.Merge(s.independent))
	if !ok || !restart && s.interval.Attempts == 0 {
		return ok
	}
	return s.interval.add(input, at.Unix(), gaps)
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
		if input.Start != r.start || input.End != r.end ||
			(!input.CompletedStart.IsZero() && input.CompletedStart != r.started) {
			return nil, false
		}
		before, restart := interruptions[r.start]
		if restart {
			progress.beginRestart(before)
		}
		if !progress.apply(input, r.at, r.gaps, restart) {
			return nil, false
		}
		out[i] = progress
	}
	return out, true
}
