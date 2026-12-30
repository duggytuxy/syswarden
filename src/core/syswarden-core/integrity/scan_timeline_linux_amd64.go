package integrity

import "syswarden-core/observation"

// RestartAttempt is private and reports only selection indexes. Drift is
// relative to the signed approval. ChangedIndexes compares complete rows
// with the preceding complete attempt in this series, if any. An interrupted
// attempt has neither comparison. Gaps are cumulative through this attempt.
type RestartAttempt struct {
	Report                        ScanReport                `json:"-"`
	Restart                       bool                      `json:"-"`
	Drift                         []Change                  `json:"-"`
	PreviousSequence              uint64                    `json:"-"`
	ChangedIndexes                []int                     `json:"-"`
	Coverage                      observation.LocalCoverage `json:"-"`
	RecordedGaps, IndependentGaps observation.FileGaps      `json:"-"`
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
	rows := make([]RestartAttempt, len(history))
	var last []File
	var sequence uint64
	for i, entry := range history {
		report := r.reports[i]
		row := RestartAttempt{Report: report, Restart: entry.restart, Coverage: entry.local,
			RecordedGaps: entry.recorded, IndependentGaps: entry.independent}
		if report.Complete {
			// Signed replay already checked the full ordered selection
			// against this approval, including path-only missing rows.
			files := r.history.scans[i].files
			row.Drift = compareFiles(approved.Files, files)
			row.PreviousSequence = sequence
			for j, earlier := range last {
				if earlier != files[j] {
					row.ChangedIndexes = append(row.ChangedIndexes, j)
				}
			}
			last, sequence = files, report.Sequence
		}
		rows[i] = row
	}
	return rows, nil
}
