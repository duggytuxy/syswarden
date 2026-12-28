package incident

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	v5 "syswarden-core/contracts/v5"
)

var (
	errReplaySegment       = errors.New("incident replay requires a complete authenticated journal segment")
	errReplayEventConflict = errors.New("conflicting journal payloads for one event identity")
)

// Segment contains private journal input. Callers must obtain both the
// starting context and expected final anchor from protected continuity state.
// A valid signature alone cannot establish that this is the selected history.
type Segment struct {
	Data, Checkpoint, Signature []byte
	Context                     v5.JournalCheckpointContext
	Expected                    v5.JournalCheckpointAnchor
}

// Observation is a private projection. Sequence is the first local journal
// occurrence, independent of source timestamps and any causal interpretation.
type Observation struct {
	Format       string                     `json:"format"`
	Ref          v5.IncidentRecordReference `json:"ref"`
	Sequence     string                     `json:"sequence"`
	SourceID     v5.Field                   `json:"source_id"`
	ClockQuality string                     `json:"clock_quality"`
	ReceivedAt   string                     `json:"received_at"`
	ObservedAt   v5.Field                   `json:"observed_at"`
	Code         v5.Field                   `json:"code"`
}

type journalEntry struct {
	Observation
	previousSHA256 string
	frameSHA256    string
	evidenceRef    string // Private, checked against the exact payload before use in integrity history.
	repeated       bool   // An identical payload also appeared at another journal position.
	payload        []byte // Owned by the verified scan and used only for input binding.
}

func readSegment(s Segment, identity v5.NodeIdentity) ([]journalEntry, error) {
	if identity.Validate() != nil || s.Context.Anchor.Cursor.Identity != identity || s.Expected.Cursor.Identity != identity ||
		len(s.Data) > v5.MaxJournalScanBytes || len(s.Checkpoint) > v5.MaxCheckpointBytes || len(s.Signature) != ed25519.SignatureSize {
		return nil, errReplaySegment
	}
	scan, end, err := v5.ReadAuthenticatedJournalSegment(s.Data, s.Checkpoint, s.Signature, s.Context, v5.MaxJournalScanBytes, v5.MaxJournalScanFrames)
	if err != nil || end != s.Expected {
		return nil, errReplaySegment
	}

	// Verified frames already follow contiguous numeric sequence order. Check
	// duplicates against the exact payload, even when two encodings would
	// produce the same canonical incident reference.
	seen := make(map[string]int, len(scan.Records))
	entries := make([]journalEntry, 0, len(scan.Records))
	for _, record := range scan.Records {
		id := record.Header.EventID
		if prior, ok := seen[id]; ok {
			if !bytes.Equal(entries[prior].payload, record.Payload) {
				return nil, errReplayEventConflict
			}
			entries[prior].repeated = true
			continue
		}
		ref, err := v5.IncidentRecordReferenceFromJSON(v5.ResolvedIncidentRecord{Schema: v5.EventSchema, Identity: identity, Data: record.Payload})
		if err != nil || ref.RecordID != id {
			return nil, errReplaySegment
		}
		event, err := v5.DecodeEvent(record.Payload)
		if err != nil {
			return nil, errReplaySegment
		}
		seen[id] = len(entries)
		entries = append(entries, journalEntry{Observation: Observation{
			Format: event.Provenance.Format, Ref: ref, Sequence: record.Header.Sequence, SourceID: event.Provenance.SourceID,
			ClockQuality: event.ClockQuality, ReceivedAt: event.ReceivedAt,
			ObservedAt: event.ObservedAt, Code: event.ObservationCode,
		}, previousSHA256: record.Header.PreviousSHA256, frameSHA256: record.FrameSHA256, evidenceRef: event.EvidenceRef.Value, payload: record.Payload})
	}
	return entries, nil
}
