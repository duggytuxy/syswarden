package incident

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/barracuda"
)

// BarracudaLink is a private comparison of two independently supplied inputs.
// The event ID stays stable on redelivery. A change to the export, checkpoint
// or external expiry requires a new review even for the same event.
type BarracudaLink struct {
	IncidentID, RevisionSHA256 string
	Record                     barracuda.LockRecord
}

// ReviewBarracudaLock requires the exact selected event and one independent
// client lock. It does not infer a lock or a causal relation from IP reuse.
func ReviewBarracudaLock(history barracuda.History, selected v5.IncidentRecordReference, lock barracuda.Lock) (BarracudaLink, error) {
	record, err := history.Correlate(lock)
	if err != nil || record.Ref != selected || lock.At.After(record.ReceivedAt) ||
		!lock.Until.After(record.RecordedAt) || lock.Until.UTC().Year() > 9999 {
		return BarracudaLink{}, ErrUnboundClaim
	}
	id, err := EvaluationIncidentID(record.Identity, record.Ref)
	if err != nil {
		return BarracudaLink{}, err
	}
	// The evaluation ID already binds the node, epoch and canonical event.
	// This digest describes a review only, separate from a policy decision.
	revision := strings.Join([]string{"syswarden/barracuda-lock-review/v1", id, record.InputSHA256, record.CheckpointSHA256, lock.Until.UTC().Format(time.RFC3339Nano)}, "\x00")
	sum := sha256.Sum256([]byte(revision))
	return BarracudaLink{IncidentID: id, RevisionSHA256: hex.EncodeToString(sum[:]), Record: record}, nil
}
