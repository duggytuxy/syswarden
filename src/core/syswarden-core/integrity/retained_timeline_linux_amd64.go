package integrity

import (
	"os"
	"slices"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// ReadRestartTimeline replays all committed successors of one replacement
// without requiring process-local monitor receipts. Authorize the complete
// private history, package witnesses, reports and file comparisons together.
// Supply one independent assessment per attempt and one interval per restart.
// The caller keeps all authority and inputs stable through return.
func (p LocationPolicy) ReadRestartTimeline(parent, directory *os.File, custody journal.CustodiedWindow,
	previous, replacement RetainedAudit, successors []RetainedAudit, inputs []ScanAssessment, intervals []RestartInterval) ([]RestartAttempt, error) {
	if len(successors) == 0 || len(intervals) != len(successors) || len(inputs) < len(successors) || len(inputs) >= MaxAuditScans {
		return nil, ErrAudit
	}
	t := retainedTimeline{inputs: slices.Clone(inputs), intervals: slices.Clone(intervals)}
	_, err := p.readReplacementAudit(parent, directory, custody, previous, replacement, successors, nil, nil, &t)
	if err != nil {
		return nil, err
	}
	if len(t.rows) != len(inputs) || !slices.Equal(t.inputs, inputs) || !slices.Equal(t.intervals, intervals) {
		return nil, ErrAudit
	}
	return t.rows, nil
}

type retainedTimeline struct {
	restartTimeline
	inputs    []ScanAssessment
	intervals []RestartInterval
	coverage  scanCoverage
}

// Only the signed replay supplies the group boundaries, clock, file
// selection and package decision. Never manufacture a monitor receipt.
func (t *retainedTimeline) add(report ScanReport, scan ScanAudit, start v5.JournalCursor, files []File, restart bool) bool {
	if len(t.rows) >= len(t.inputs) {
		return false
	}
	input := t.inputs[len(t.rows)]
	if input.Start != start || input.End != scan.Next.cursor || !t.coverage.apply(input, scan.At.Unix(), report.gaps(), restart) {
		return false
	}
	t.append(report, t.coverage, files, scan.Comparison)
	return true
}
