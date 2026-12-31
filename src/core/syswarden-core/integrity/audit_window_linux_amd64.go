package integrity

import contracts "syswarden-core/contracts/v5"

// MaxAuditScans limits a private window to one approval and 32 scan
// groups, including incomplete attempts. Never truncate a longer history.
const MaxAuditScans = 32

const maxAuditFrames = 2 + 5*MaxAuditScans

// AuditComparison supplies the retained private selection for one completed
// comparison. Pin the terminal sequence independently of the journal bytes.
type AuditComparison struct {
	Sequence uint64           `json:"-"`
	Files    []File           `json:"-"`
	Package  *PackageEvidence `json:"-"`
}

// ScanReport identifies a group's terminal frame and the accompanying
// warnings. It discloses no file rows, attribution or decision times.
type ScanReport struct {
	Sequence                                         uint64 `json:"-"`
	Stale, Overflow, Invalidated, ScanOnly, Complete bool   `json:"-"`
}

// VerifyAuditWindow checks the exact approval and every subsequent scan
// from one exclusive producer. Authenticate both boundary cursors and the
// complete window independently. Supply all completed comparisons in order.
// No prefix or restart authority is released on a failed or partial read.
func VerifyAuditWindow(record BaselineRecord, start, end contracts.JournalCursor, data []byte, comparisons []AuditComparison) ([]ScanReport, error) {
	if len(comparisons) > MaxAuditScans {
		return nil, ErrAudit
	}
	statement, err := VerifyBaseline(record.Document, record.Signature, record.Authority, record.Before, record.Expected)
	if err != nil {
		return nil, err
	}
	entries, err := readAuditGroup(start, end, data, maxAuditFrames)
	if err != nil {
		return nil, ErrAudit
	}
	var window auditWindow
	return window.replay(record, statement, entries, end, comparisons)
}

// Keep the clock floor through an incomplete tail. Do not release counts
// to single-window readers authorized only for scan warnings.
type auditWindow struct {
	last               AuditPosition
	drifts, attributed int
	timeline           *retainedTimeline
}

func (w *auditWindow) replay(record BaselineRecord, statement Statement, entries []auditEntry, end contracts.JournalCursor, comparisons []AuditComparison) ([]ScanReport, error) {
	if len(entries) < 3 {
		return nil, ErrAudit
	}
	position, err := verifyDecisions(record, statement, entries[:2], entries[2].cursor)
	if err != nil {
		return nil, err
	}
	return w.replayScans(record, position, entries[2:], end, comparisons)
}

// A successor begins directly with scan evidence. The verified position
// retains the time floor and requires a fresh stale warning after restart.
func (w *auditWindow) replayScans(record BaselineRecord, position AuditPosition, entries []auditEntry, end contracts.JournalCursor, comparisons []AuditComparison) ([]ScanReport, error) {
	if len(entries) == 0 || position.head != record.Expected {
		return nil, ErrAudit
	}
	var reports []ScanReport
	begin := 0
	for i := range entries {
		if len(reports) == MaxAuditScans || i-begin >= 5 {
			return nil, ErrAudit
		}
		terminal := entries[i]
		var input AuditComparison
		switch terminal.event.ObservationCode.Value {
		case "fim_stale", "fim_overflow", "fim_invalidated", "fim_scan_only":
			continue
		case "fim_match", "fim_drift":
			if len(comparisons) == 0 || comparisons[0].Sequence != terminal.cursor.NextSequence {
				return nil, ErrAudit
			}
			input, comparisons = comparisons[0], comparisons[1:]
		case "fim_incomplete":
			// A failed scan consumes no private comparison.
		default:
			return nil, ErrAudit
		}
		next := end
		if i+1 < len(entries) {
			next = entries[i+1].cursor
		}
		scan, err := position.checkScan(record, input.Files, next, entries[begin:i+1], input.Package)
		if err != nil {
			return nil, err
		}
		if input.Package != nil && scan.Comparison.Manager == "unknown" {
			return nil, ErrAudit
		}
		if len(scan.Comparison.Changes) > 0 {
			w.drifts++
			if input.Package != nil {
				w.attributed++
			}
		}
		report := ScanReport{
			Sequence: terminal.cursor.NextSequence, Stale: scan.Stale, Overflow: scan.Overflow,
			Invalidated: scan.Invalidated, ScanOnly: scan.ScanOnly, Complete: scan.Complete,
		}
		reports = append(reports, report)
		if w.timeline != nil && !w.timeline.add(report, scan, position.cursor, input.Files, begin == 0) {
			return nil, ErrAudit
		}
		position, begin = scan.Next, i+1
	}
	if begin != len(entries) || len(comparisons) != 0 {
		return nil, ErrAudit
	}
	w.last = position
	return reports, nil
}
