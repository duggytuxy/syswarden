package integrity

import (
	"bytes"
	"slices"

	v5 "syswarden-core/contracts/v5"
)

// ScanHistory retains the private rows and acknowledged receipts of one
// bounded interval in this process. It confers no checkpoint authority.
// Keep it under the same access controls as the original observations.
type ScanHistory struct {
	scans []recordedScan
}

type recordedScan struct {
	receipt scanReceipt
	event   v5.IncidentRecordReference
	files   []File
}

// CollectScans requires an independently resolved approval and both
// interval cursors. Include acknowledged interruptions even when Poll or
// Reconcile returned an error. Never fill gaps from a later successful scan.
func CollectScans(head Head, start, end v5.JournalCursor, scans []Observation) (ScanHistory, error) {
	if len(scans) == 0 || len(scans) > MaxAuditScans {
		return ScanHistory{}, ErrAudit
	}
	h := ScanHistory{scans: make([]recordedScan, len(scans))}
	for i, o := range scans {
		r := o.receipt
		if r.terminal == nil || r.start != start || r.head != head || o.Head != head ||
			o.Cursor != r.end || o.Complete == r.gaps.Incomplete {
			return ScanHistory{}, ErrAudit
		}
		h.scans[i].receipt = r
		if o.Complete {
			event, err := o.ComparisonReference()
			if err != nil {
				return ScanHistory{}, ErrAudit
			}
			h.scans[i].event = event
			h.scans[i].files = o.PrivateFiles()
		}
		start = r.end
	}
	if start != end {
		return ScanHistory{}, ErrAudit
	}
	return h, nil
}

// Comparison selects a completed event by its full reference. Copies of
// the private rows are for authorized replay against a signed publication.
func (h ScanHistory) Comparison(event v5.IncidentRecordReference) ([]File, v5.JournalCursor, error) {
	for _, scan := range h.scans {
		if !scan.receipt.gaps.Incomplete && scan.event == event {
			return slices.Clone(scan.files), scan.receipt.end, nil
		}
	}
	return nil, v5.JournalCursor{}, ErrComparison
}

// VerifyAudit matches all receipts to the exact approval and scan groups
// of one independently authenticated window. Only warnings and completion
// are returned. A package claim requires its own separate witness review.
func (h ScanHistory) VerifyAudit(record BaselineRecord, start, end v5.JournalCursor, data []byte) ([]ScanReport, error) {
	if len(h.scans) == 0 || h.scans[0].receipt.head != record.Expected || h.scans[len(h.scans)-1].receipt.end != end {
		return nil, ErrAudit
	}
	statement, err := VerifyBaseline(record.Document, record.Signature, record.Authority, record.Before, record.Expected)
	if err != nil {
		return nil, err
	}
	entries, err := readAuditGroup(start, end, data, maxAuditFrames)
	if err != nil || len(entries) < 3 || entries[2].cursor != h.scans[0].receipt.start {
		return nil, ErrAudit
	}
	position, err := verifyDecisions(record, statement, entries[:2], entries[2].cursor)
	if err != nil {
		return nil, err
	}
	return h.verifyScans(record, &position, entries[2:], end)
}

func (h ScanHistory) verifyScans(record BaselineRecord, position *AuditPosition, entries []auditEntry, end v5.JournalCursor) ([]ScanReport, error) {
	start := position.cursor
	if len(h.scans) == 0 || h.scans[0].receipt.start != start || h.scans[0].receipt.head != record.Expected ||
		h.scans[len(h.scans)-1].receipt.end != end {
		return nil, ErrAudit
	}
	var comparisons []AuditComparison
	for _, scan := range h.scans {
		r := scan.receipt
		seq := r.end.NextSequence - 1
		// Check the cursor including the previous frame digest at every
		// group boundary. The last cursor was checked against end above.
		if r.start.NextSequence < start.NextSequence || r.start.NextSequence > seq || seq >= end.NextSequence ||
			entries[r.start.NextSequence-start.NextSequence].cursor != r.start ||
			entries[seq-start.NextSequence].at.Unix() != r.at || !bytes.Equal(entries[seq-start.NextSequence].payload, r.terminal) {
			return nil, ErrAudit
		}
		if !r.gaps.Incomplete {
			comparisons = append(comparisons, AuditComparison{Sequence: seq, Files: scan.files})
		}
	}
	var window auditWindow
	reports, err := window.replayScans(record, *position, entries, end, comparisons)
	if err != nil || len(reports) != len(h.scans) {
		return nil, ErrAudit
	}
	for i, report := range reports {
		r := h.scans[i].receipt
		g := r.gaps
		if report != (ScanReport{Sequence: r.end.NextSequence - 1, Complete: !g.Incomplete,
			Stale: g.Stale, Overflow: g.Overflow, Invalidated: g.Invalidated, ScanOnly: g.ScanOnly}) {
			return nil, ErrAudit
		}
	}
	// Advance the private clock floor only after every receipt agrees.
	*position = window.last
	return reports, nil
}
