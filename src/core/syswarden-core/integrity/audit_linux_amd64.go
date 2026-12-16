package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// auditEventID names a journal position. The validated identifiers and digest
// cannot contain the NUL separators. No observed file data enters this ID.
func auditEventID(cursor contracts.JournalCursor) string {
	scope := strings.Join([]string{
		"syswarden/integrity/audit/v1", cursor.JournalID, cursor.Identity.ClusterID,
		cursor.Identity.NodeID, cursor.Identity.Epoch, strconv.FormatUint(cursor.NextSequence, 10),
		cursor.PreviousSHA256,
	}, "\x00")
	sum := sha256.Sum256([]byte(scope))
	return "baseline." + hex.EncodeToString(sum[:])
}

// appendAudit records the caller's observation without inferring authorization,
// policy outcome or effective protection. The caller owns the audit cursor and
// must reject a state transition if the journal does not acknowledge the event.
func appendAudit(s *journal.Segment, expected contracts.JournalCursor, when time.Time, decision string, reference [32]byte) (contracts.JournalCursor, error) {
	if s == nil {
		return contracts.JournalCursor{}, journal.ErrClosed
	}
	switch decision {
	case "baseline_proposed", "baseline_approved", "baseline_rejected", "baseline_ambiguous",
		"baseline_changed", "baseline_expired", "baseline_unavailable":
	default:
		return contracts.JournalCursor{}, contracts.ErrInvalidJournalEvent
	}
	return appendIntegrityEvent(s, expected, when, decision, hex.EncodeToString(reference[:]), contracts.Field{State: contracts.Unavailable})
}

func appendIntegrityEvent(s *journal.Segment, expected contracts.JournalCursor, when time.Time, decision, reference string, attribution contracts.Field) (contracts.JournalCursor, error) {
	payload, err := encodeIntegrityEvent(expected, when, decision, reference, attribution)
	if err != nil {
		return contracts.JournalCursor{}, err
	}
	receipt, err := s.Append(expected, payload)
	if err != nil {
		return contracts.JournalCursor{}, err
	}
	return receipt.End, nil
}

func encodeIntegrityEvent(expected contracts.JournalCursor, when time.Time, decision, reference string, attribution contracts.Field) ([]byte, error) {
	// Bound and validate the event ID inputs with the journal's own rules.
	if _, err := contracts.ScanEventJournal(nil, contracts.JournalReadContext{Start: expected, MaxBytes: 1, MaxFrames: 1}); err != nil {
		return nil, err
	}
	unknown := contracts.Field{State: contracts.Unavailable}
	na := contracts.Field{State: contracts.NotApplicable}
	return contracts.EncodeEvent(contracts.Event{
		Schema:     contracts.EventSchema,
		EventID:    contracts.Field{State: contracts.Present, Value: auditEventID(expected)},
		NodeID:     contracts.Field{State: contracts.Present, Value: expected.Identity.NodeID},
		ObservedAt: unknown, ReceivedAt: when.UTC().Format(time.RFC3339Nano), ClockQuality: "unknown",
		Provenance: contracts.Provenance{
			Format: "native", SourceID: contracts.Field{State: contracts.Present, Value: "syswarden.integrity"},
			OriginalSHA256: na,
		},
		Subject:         contracts.Subject{Kind: "unknown", Address: na},
		ObservationCode: contracts.Field{State: contracts.Present, Value: decision},
		Layer:           na, Severity: unknown, PolicyRef: unknown, ActionRef: unknown, ControlRef: unknown,
		EvidenceRef: contracts.Field{State: contracts.Present, Value: reference},
		Context:     contracts.ContextReferences{Reputation: unknown, Trust: unknown, History: unknown, Attribution: attribution},
	})
}
