package v5

import "bytes"

const (
	JournalPairSchema   = "syswarden.journal-export-pair.v1"
	MaxJournalPairBytes = len(JournalPairSchema) + 2 + 2*MaxJournalExportBytes
)

// JournalReceipt holds an authenticated historical receipt and both of
// its independently pinned boundaries. Only the canonical receipt bytes
// may cross the private handoff. The zero value cannot enter a pair.
type JournalReceipt struct {
	wire       string
	start, end JournalCheckpointAnchor
}

// ReadJournalReceipt performs the original single-segment verification.
// The caller must separately approve any disclosure of the relationship.
func ReadJournalReceipt(data, checkpoint, signature []byte, trust JournalExportContext) (JournalReceipt, error) {
	wire, err := RedactJournalSegment(data, checkpoint, signature, trust)
	if err != nil {
		return JournalReceipt{}, err
	}
	return JournalReceipt{string(wire), trust.Source.Anchor, trust.ExpectedNext}, nil
}

// Bytes returns an independent copy of the exact single-segment receipt.
func (r JournalReceipt) Bytes() []byte {
	if r.wire == "" {
		return nil
	}
	return []byte(r.wire)
}

// JournalReceiptPair joins two receipts with an exact common anchor. The
// fixed header and each receipt occupy one line, without a trailing LF.
func JournalReceiptPair(first, second JournalReceipt) ([]byte, error) {
	if first.wire == "" || second.wire == "" || first.wire == second.wire || first.end != second.start {
		return nil, ErrJournalExportAnchor
	}
	return []byte(JournalPairSchema + "\n" + first.wire + "\n" + second.wire), nil
}

// SplitJournalReceiptPair only separates untrusted transport bytes. It
// does not validate JSON, authenticate either record or attest adjacency.
// Require comparison with both independently pinned publications before use.
func SplitJournalReceiptPair(frame []byte) ([2][]byte, error) {
	var empty [2][]byte
	if len(frame) > MaxJournalPairBytes {
		return empty, ErrJournalExportMismatch
	}
	records, ok := bytes.CutPrefix(frame, []byte(JournalPairSchema+"\n"))
	if !ok {
		return empty, ErrJournalExportMismatch
	}
	a, b, ok := bytes.Cut(records, []byte{'\n'})
	if !ok || len(a) == 0 || len(b) == 0 || len(a) > MaxJournalExportBytes || len(b) > MaxJournalExportBytes ||
		bytes.ContainsAny(records, "\r\x00") || bytes.ContainsRune(b, '\n') || bytes.Equal(a, b) {
		return empty, ErrJournalExportMismatch
	}
	return [2][]byte{bytes.Clone(a), bytes.Clone(b)}, nil
}
