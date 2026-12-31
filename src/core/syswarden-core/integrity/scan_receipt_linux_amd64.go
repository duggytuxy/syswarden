package integrity

import (
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/observation"
)

// Preserve the actual publication separately from caller-editable summary
// fields. A receipt is local to this process and cannot replace a checkpoint.
type scanReceipt struct {
	start, end  v5.JournalCursor
	head        Head
	started, at time.Time
	gaps        observation.FileGaps
	terminal    []byte
}

func acknowledgedScan(start v5.JournalCursor, out Observation, at time.Time, terminal []byte) scanReceipt {
	return scanReceipt{
		start: start, end: out.Cursor, head: out.Head, started: out.Started, at: at.UTC(), terminal: terminal,
		gaps: observation.FileGaps{
			Stale: out.Stale, Overflow: out.Hints.Overflow, Invalidated: out.Hints.Invalidated,
			ScanOnly: out.ScanOnly, Incomplete: !out.Complete,
		},
	}
}

// ComparisonReference identifies the exact acknowledged native comparison
// for a private incident claim. Independently authorize and verify the
// signed publication before using this reference as historical evidence.
func (o Observation) ComparisonReference() (v5.IncidentRecordReference, error) {
	r := o.receipt
	if !o.Complete || r.gaps.Incomplete || r.terminal == nil || o.Head != r.head || o.Cursor != r.end {
		return v5.IncidentRecordReference{}, ErrComparison
	}
	return v5.IncidentRecordReferenceFromJSON(v5.ResolvedIncidentRecord{
		Schema: v5.EventSchema, Identity: r.end.Identity, Data: r.terminal,
	})
}

// FileCoverage applies the acknowledged warnings from this scan, including
// an interrupted attempt. Resolve the assessment and both group boundaries
// independently. Idle polls and uncertain writes have no usable receipt.
func (o Observation) FileCoverage(start, end v5.JournalCursor, a observation.LocalAssessment) (observation.LocalCoverage, bool) {
	r := o.receipt
	if r.terminal == nil || start != r.start || end != r.end || o.Head != r.head || o.Cursor != r.end {
		return observation.LocalCoverage{}, false
	}
	return a.AtScan(r.end.Identity, r.at.Unix(), r.gaps)
}
