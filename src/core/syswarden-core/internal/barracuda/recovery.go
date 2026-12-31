package barracuda

import (
	"bytes"
	"crypto/ed25519"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// Segment gives each record the receipt time of its first appearance. A
// completely repeated second delivery adds no frame. Keep the original pair
// separately because those repeats still contribute to its input digest.
func (p Pair) Segment(start v5.JournalCursor) ([]byte, v5.JournalCursor, error) {
	data, end, err := p.first.Segment(start, p.firstAt)
	if err != nil {
		return nil, v5.JournalCursor{}, err
	}
	if len(p.next.rows) == 0 {
		return data, end, nil
	}
	tail, next, err := p.next.Segment(end, p.nextAt)
	if err != nil || len(tail) > v5.MaxJournalScanBytes-len(data) {
		return nil, v5.JournalCursor{}, errInput
	}
	return append(data, tail...), next, nil
}

// Recovery pins the receiver scope, exact original exports and both ends of a
// journal window. Supply these independently of the files under review.
type Recovery struct {
	Scope       Scope
	InputSHA256 string
	Context     v5.JournalCheckpointContext
	Expected    v5.JournalCheckpointAnchor
}

// History is a private read-only snapshot. Recovery authenticates a journal
// statement. The upstream IP lock still needs its own independent evidence.
type History struct {
	start, end       v5.JournalCheckpointAnchor
	pair             Pair
	identity         v5.NodeIdentity
	checkpointSHA256 string
	recordedAt       time.Time
	journalKey       ed25519.PublicKey
}

func (p Pair) Recover(data, checkpoint, signature []byte, pins Recovery) (History, error) {
	if p.inputSHA256 == "" || p.inputSHA256 != pins.InputSHA256 || p.first.scope != pins.Scope ||
		len(data) > v5.MaxJournalScanBytes || len(checkpoint) > v5.MaxCheckpointBytes || len(signature) != ed25519.SignatureSize {
		return History{}, errInput
	}
	start := pins.Context.Anchor.Cursor
	expected, cursor, err := p.Segment(start)
	if err != nil || cursor != pins.Expected.Cursor || !bytes.Equal(data, expected) {
		return History{}, errInput
	}
	_, end, err := v5.ReadAuthenticatedJournalSegment(data, checkpoint, signature, pins.Context, v5.MaxJournalScanBytes, p.comparison.FirstUnique+p.comparison.NewRecords)
	if err != nil || end != pins.Expected {
		return History{}, errInput
	}
	metadata, err := v5.DecodeJournalCheckpoint(checkpoint)
	if err != nil {
		return History{}, errInput
	}
	at, err := time.Parse(time.RFC3339Nano, metadata.RecordedAt)
	if err != nil || at.Before(p.nextAt) {
		return History{}, errInput
	}
	return History{start: pins.Context.Anchor, end: end, pair: p, identity: start.Identity, checkpointSHA256: end.PreviousSHA256, recordedAt: at.UTC(), journalKey: bytes.Clone(pins.Context.Authority.PublicKey)}, nil
}

// LockRecord binds a candidate lock to one record in the recovered history.
// It has no authorization or execution role.
type LockRecord struct {
	Match                         Match
	Identity                      v5.NodeIdentity
	Ref                           v5.IncidentRecordReference
	ReceivedAt, RecordedAt        time.Time
	InputSHA256, CheckpointSHA256 string
}

func (h History) UsesJournalKey(key ed25519.PublicKey) bool {
	return len(h.journalKey) == ed25519.PublicKeySize && bytes.Equal(h.journalKey, key)
}

func (h History) Correlate(lock Lock) (LockRecord, error) {
	if lock.Scope != h.pair.first.scope || !token.MatchString(lock.LogID) || !token.MatchString(lock.Scope.Application) {
		return LockRecord{}, errInput
	}
	id := logKey(lock.Scope.Application, lock.LogID)
	for _, part := range []struct {
		batch    Batch
		received time.Time
	}{{h.pair.first, h.pair.firstAt}, {h.pair.next, h.pair.nextAt}} {
		match, err := part.batch.Correlate(lock)
		if err != nil {
			continue
		}
		for _, row := range part.batch.rows {
			if row.eventID != id {
				continue
			}
			payload, err := v5.EncodeEvent(row.envelope(h.identity.NodeID, part.batch.sourceID(), part.received))
			if err != nil {
				return LockRecord{}, errInput
			}
			ref, err := v5.IncidentRecordReferenceFromJSON(v5.ResolvedIncidentRecord{Schema: v5.EventSchema, Identity: h.identity, Data: payload})
			if err != nil {
				return LockRecord{}, errInput
			}
			return LockRecord{Match: match, Identity: h.identity, Ref: ref, ReceivedAt: part.received, RecordedAt: h.recordedAt,
				InputSHA256: h.pair.inputSHA256, CheckpointSHA256: h.checkpointSHA256}, nil
		}
	}
	return LockRecord{}, errInput
}
