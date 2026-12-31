package integrity

import "syswarden-core/observation"

// RestartAttempt is private and reports only selection indexes. Drift is
// relative to the signed approval. ChangedIndexes compares complete rows
// with the preceding complete attempt in this series, if any. An interrupted
// attempt has neither comparison. Gaps are cumulative through this attempt.
type RestartAttempt struct {
	Report  ScanReport `json:"-"`
	Restart bool       `json:"-"`
	Drift   []Change   `json:"-"`
	// Only retained replay with a verified witness can name a manager.
	// Complete rows otherwise say "unknown". Interruptions leave it empty.
	Manager                       string                    `json:"-"`
	PreviousSequence              uint64                    `json:"-"`
	ChangedIndexes                []int                     `json:"-"`
	Coverage                      observation.LocalCoverage `json:"-"`
	RecordedGaps, IndependentGaps observation.FileGaps      `json:"-"`
	SinceRestart                  RestartCoverage           `json:"-"`
	Timing                        ReconciliationTiming      `json:"-"`
}

// Timeline requires separate authorization for private comparisons, the
// approval and native reports. Supply the entire verified series including
// cursor pairs for missing reports. No package association, observation
// between attempts or permission to replace a baseline follows from a change.
func (r RestartScans) Timeline(record BaselineRecord, inputs []ScanAssessment, intervals []RestartInterval) ([]RestartAttempt, error) {
	if len(r.reports) == 0 || len(r.reports) != len(r.history.scans) || record.Expected != r.history.scans[0].receipt.head {
		return nil, ErrAudit
	}
	approved, err := VerifyBaseline(record.Document, record.Signature, record.Authority, record.Before, record.Expected)
	if err != nil {
		return nil, err
	}
	history, ok := r.restartCoverage(inputs, intervals)
	if !ok {
		return nil, ErrAudit
	}
	var timeline restartTimeline
	for i, entry := range history {
		report := r.reports[i]
		files := r.history.scans[i].files
		var comparison Comparison
		if report.Complete {
			comparison = Comparison{Changes: compareFiles(approved.Files, files), Manager: "unknown"}
		}
		timeline.append(report, entry, files, comparison)
	}
	return timeline.rows, nil
}

// Keep the last complete selection across interrupted attempts. Only
// indexes and verified comparison results leave this private builder.
type restartTimeline struct {
	rows     []RestartAttempt
	last     []File
	sequence uint64
}

func (t *restartTimeline) append(report ScanReport, entry scanCoverage, files []File, comparison Comparison) {
	row := RestartAttempt{Report: report, Restart: entry.restart, Coverage: entry.local,
		SinceRestart: entry.interval, Timing: entry.schedule.timing,
		RecordedGaps: entry.recorded, IndependentGaps: entry.independent}
	if report.Complete {
		row.Drift, row.Manager = comparison.Changes, comparison.Manager
		row.PreviousSequence = t.sequence
		for j, earlier := range t.last {
			if earlier != files[j] {
				row.ChangedIndexes = append(row.ChangedIndexes, j)
			}
		}
		t.last, t.sequence = files, report.Sequence
	}
	t.rows = append(t.rows, row)
}
