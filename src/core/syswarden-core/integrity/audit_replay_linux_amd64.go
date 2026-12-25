package integrity

import (
	"bytes"
	"time"

	contracts "syswarden-core/contracts/v5"
)

// AuditPosition binds a private historical review to the next contiguous
// frame. It cannot authorize a writer, advance trust or start a monitor.
type AuditPosition struct {
	cursor    contracts.JournalCursor
	head      Head
	notBefore time.Time
	first     bool
}

type auditEntry struct {
	cursor  contracts.JournalCursor
	payload []byte
	event   contracts.Event
	at      time.Time
}

// Bound each group before decoding. The 32 KiB envelope covers a 16 KiB
// event, a 2 KiB header, framing and the chain digest.
func readAuditGroup(start, end contracts.JournalCursor, data []byte, limit int) ([]auditEntry, error) {
	scan, err := contracts.ReadEventJournalSegment(data, contracts.JournalReadContext{
		Start: start, MaxFrames: limit, MaxBytes: limit * (32 << 10),
	}, end)
	if err != nil {
		return nil, ErrAudit
	}
	return decodeAuditGroup(start, scan)
}

// Only decode a complete scan verified against both protected boundaries.
func decodeAuditGroup(start contracts.JournalCursor, scan contracts.JournalScan) ([]auditEntry, error) {
	if len(scan.Records) == 0 {
		return nil, ErrAudit
	}
	entries := make([]auditEntry, len(scan.Records))
	for i, frame := range scan.Records {
		event, err := contracts.DecodeEvent(frame.Payload)
		if err != nil {
			return nil, ErrAudit
		}
		at, err := time.Parse(time.RFC3339Nano, event.ReceivedAt)
		if err != nil {
			return nil, ErrAudit
		}
		entries[i] = auditEntry{start, frame.Payload, event, at}
		start.NextSequence++
		start.PreviousSHA256 = frame.FrameSHA256
	}
	return entries, nil
}

// Baseline decisions and loss signals never carry package attribution.
func (e auditEntry) matches(code, ref string) bool {
	want, err := encodeIntegrityEvent(e.cursor, e.at, code, ref, contracts.Field{State: contracts.Unavailable})
	return err == nil && bytes.Equal(want, e.payload)
}

// VerifyBaselineAudit checks one adjacent proposal and approval in exact
// journal frames. Resolve both positions from independently authenticated
// history and supply the protected before and after heads separately.
// The signed record alone cannot prove that the journal accepted it.
func VerifyBaselineAudit(record BaselineRecord, start, end contracts.JournalCursor, data []byte) (AuditPosition, error) {
	statement, err := VerifyBaseline(record.Document, record.Signature, record.Authority, record.Before, record.Expected)
	if err != nil {
		return AuditPosition{}, err
	}
	entries, err := readAuditGroup(start, end, data, 2)
	if err != nil || len(entries) != 2 {
		return AuditPosition{}, ErrAudit
	}
	return verifyDecisions(record, statement, entries, end)
}

func verifyDecisions(record BaselineRecord, statement Statement, entries []auditEntry, end contracts.JournalCursor) (AuditPosition, error) {
	proposal, approval := entries[0], entries[1]
	from, until, _ := statement.times()
	if proposal.cursor.Identity != statement.Identity || proposal.at.Before(from) || approval.at.Before(proposal.at) || !approval.at.Before(until) ||
		!proposal.matches("baseline_proposed", fingerprint(record.Document)) ||
		!approval.matches("baseline_approved", record.Expected.RecordSHA256) {
		return AuditPosition{}, ErrAudit
	}
	return AuditPosition{cursor: end, head: record.Expected, notBefore: approval.at, first: true}, nil
}

// ScanAudit retains the recorded coverage limitations even on a match.
// Incomplete observations have no comparison or private file result.
type ScanAudit struct {
	At                                               time.Time
	Stale, Overflow, Invalidated, ScanOnly, Complete bool
	Comparison                                       Comparison
	Next                                             AuditPosition `json:"-"`
}

// VerifyScan checks one contiguous group from the same exclusive producer.
// The caller authenticates the exact frame bytes and end position, retains
// the approval and supplies private rows only for a complete comparison.
// Never skip an intervening record or infer a new boundary from local bytes.
func (a AuditPosition) VerifyScan(record BaselineRecord, files []File, end contracts.JournalCursor, data []byte, proof *PackageEvidence) (ScanAudit, error) {
	if a.head != record.Expected || a == (AuditPosition{}) {
		return ScanAudit{}, ErrAudit
	}
	entries, err := readAuditGroup(a.cursor, end, data, 5)
	if err != nil {
		return ScanAudit{}, err
	}
	return a.checkScan(record, files, end, entries, proof)
}

func (a AuditPosition) checkScan(record BaselineRecord, files []File, end contracts.JournalCursor, entries []auditEntry, proof *PackageEvidence) (ScanAudit, error) {
	if len(entries) == 0 || len(entries) > 5 || entries[0].cursor != a.cursor {
		return ScanAudit{}, ErrAudit
	}
	last := entries[len(entries)-1]
	out := ScanAudit{At: last.at}
	// Match the optional signals in their publication order. Every signal
	// must refer to this baseline and the same decision instant.
	i := 0
	for _, signal := range []struct {
		code string
		flag *bool
	}{
		{"fim_stale", &out.Stale}, {"fim_overflow", &out.Overflow},
		{"fim_invalidated", &out.Invalidated}, {"fim_scan_only", &out.ScanOnly},
	} {
		if i < len(entries)-1 && entries[i].event.ObservationCode.Value == signal.code {
			if !entries[i].at.Equal(last.at) || !entries[i].matches(signal.code, a.head.RecordSHA256) {
				return ScanAudit{}, ErrAudit
			}
			*signal.flag = true
			i++
		}
	}
	if i != len(entries)-1 || a.first && !out.Stale {
		return ScanAudit{}, ErrAudit
	}
	if last.event.ObservationCode.Value == "fim_incomplete" {
		if files != nil || proof != nil || !last.matches("fim_incomplete", a.head.RecordSHA256) {
			return ScanAudit{}, ErrAudit
		}
		if _, err := VerifyBaseline(record.Document, record.Signature, record.Authority, record.Before, record.Expected); err != nil {
			return ScanAudit{}, err
		}
	} else {
		comparison, err := VerifyComparison(record, files, last.cursor, last.payload, proof)
		if err != nil {
			return ScanAudit{}, err
		}
		out.Comparison = comparison
		out.Complete = true
	}
	if last.at.Before(a.notBefore) {
		// A clock reversal can itself produce a stale, incomplete record.
		// Preserve the warning without lowering the comparison time bound.
		if out.Complete || !out.Stale {
			return ScanAudit{}, ErrAudit
		}
		// The reversal stops the writer. A restart begins stale again.
		a.first = true
	} else {
		a.notBefore = last.at
		// Only a complete scan establishes the first deadline.
		if out.Complete {
			a.first = false
		}
	}
	a.cursor = end
	out.Next = a
	return out, nil
}
