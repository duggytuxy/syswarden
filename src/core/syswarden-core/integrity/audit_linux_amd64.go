package integrity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// A well-formed cursor alone cannot establish that the caller still owns
// the acknowledged journal position. Check it against the live writer.
func verifyAudit(log *journal.Segment, cursor contracts.JournalCursor, identity contracts.NodeIdentity) error {
	if log == nil || cursor.Identity != identity {
		return ErrAudit
	}
	if err := log.VerifyWriter(cursor); err != nil {
		return errors.Join(ErrAudit, err)
	}
	return nil
}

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
	if !baselineDecision(decision) {
		return contracts.JournalCursor{}, contracts.ErrInvalidJournalEvent
	}
	return appendIntegrityEvent(s, expected, when, decision, hex.EncodeToString(reference[:]), contracts.Field{State: contracts.Unavailable})
}

func baselineDecision(decision string) bool {
	switch decision {
	case "baseline_proposed", "baseline_approved", "baseline_rejected", "baseline_ambiguous",
		"baseline_changed", "baseline_expired", "baseline_unavailable":
		return true
	}
	return false
}

// VerifyCoverageSignal checks a native integrity signal at its original
// position in an authenticated journal. Baseline decisions and comparisons
// return an empty code and require separate verification. A window may
// span approvals, so the reference identifies a reported digest only.
func VerifyCoverageSignal(cursor contracts.JournalCursor, payload []byte) (string, error) {
	e, err := contracts.DecodeEvent(payload)
	if err != nil || cursor.NextSequence == math.MaxUint64 || e.Provenance.Format != "native" ||
		e.Provenance.SourceID != (contracts.Field{State: contracts.Present, Value: "syswarden.integrity"}) ||
		e.ObservationCode.State != contracts.Present {
		return "", contracts.ErrInvalidJournalEvent
	}
	code := e.ObservationCode.Value
	var signal string
	switch code {
	case "fim_stale", "fim_overflow", "fim_invalidated", "fim_scan_only", "fim_incomplete":
		signal = code
	case "fim_match", "fim_drift":
		// Only the separately selected comparison can establish file state.
	default:
		if !baselineDecision(code) {
			return "", contracts.ErrInvalidJournalEvent
		}
	}
	at, err := time.Parse(time.RFC3339Nano, e.ReceivedAt)
	ref := e.EvidenceRef.Value
	if err != nil || !validHash(ref) || ref == strings.Repeat("0", 64) {
		return "", contracts.ErrInvalidJournalEvent
	}
	attr := e.Context.Attribution
	if !validAttributionField(code, attr) {
		return "", contracts.ErrInvalidJournalEvent
	}
	want, err := encodeIntegrityEvent(cursor, at, code, ref, attr)
	if err != nil || !bytes.Equal(payload, want) {
		return "", contracts.ErrInvalidJournalEvent
	}
	return signal, nil
}

func appendIntegrityEvent(s *journal.Segment, expected contracts.JournalCursor, when time.Time, decision, reference string, attribution contracts.Field) (contracts.JournalCursor, error) {
	end, _, err := writeIntegrityEvent(s, expected, when, decision, reference, attribution)
	return end, err
}

// Return the exact event bytes only after the writer acknowledges them.
func writeIntegrityEvent(s *journal.Segment, expected contracts.JournalCursor, when time.Time, decision, reference string, attribution contracts.Field) (contracts.JournalCursor, []byte, error) {
	payload, err := encodeIntegrityEvent(expected, when, decision, reference, attribution)
	if err != nil {
		return contracts.JournalCursor{}, nil, err
	}
	receipt, err := s.Append(expected, payload)
	if err != nil {
		return contracts.JournalCursor{}, nil, err
	}
	return receipt.End, payload, nil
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
