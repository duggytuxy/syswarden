// Package alertmigration prepares a private, independently reviewed copy of
// an ordered legacy event selection. It never rewrites the input or activates it.
package alertmigration

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"

	v5 "syswarden-core/contracts/v5"
)

const (
	MaxEvents       = 128
	MaxSourceBytes  = 1 << 20
	MaxSegmentBytes = 2 << 20
)

var (
	ErrSelection = errors.New("invalid or unbound historical alert selection")
	ErrApproval  = errors.New("historical alert migration approval mismatch")
	ErrReconcile = errors.New("historical alert staging requires reconciliation")
)

// Input binds exact source bytes to trusted, independently assigned metadata.
// The caller defines record boundaries and authenticates order and completeness.
// A source timestamp or address cannot establish any of these identifiers.
type Input struct {
	Document                      []byte
	OriginalSHA256                string
	EventID, SourceID, ReceivedAt string
}

// Review pins the entire proposed private segment, including the byte digests
// of the ordered originals, assigned identities, epoch and receipt times.
type Review struct {
	Start, End                       v5.JournalCursor
	Count, SourceBytes, SegmentBytes int
	SegmentSHA256                    string
}

// Name is stable for the reviewed bytes. Only a verified digest may be used
// as an index, and a name collision never permits overwriting a file.
func (r Review) Name() string {
	if len(r.SegmentSHA256) != sha256.Size*2 {
		return ""
	}
	if b, err := hex.DecodeString(r.SegmentSHA256); err != nil || hex.EncodeToString(b) != r.SegmentSHA256 {
		return ""
	}
	return "segment-" + r.SegmentSHA256[:32] + ".swj"
}

type Plan struct {
	review  Review
	events  []v5.Event
	segment []byte
}

func (p Plan) Review() Review { return p.review }

// Events returns a private copy for authorized readers. Projected subjects
// may contain addresses. Never forward this slice to a terminal or browser.
func (p Plan) Events() []v5.Event { return slices.Clone(p.events) }

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Prepare validates every record before returning any result. Duplicate event
// identifiers are ambiguous even when the bytes match. Equal observations with
// distinct trusted identifiers remain separate and keep their input order.
func Prepare(start v5.JournalCursor, inputs []Input) (Plan, error) {
	if len(inputs) == 0 || len(inputs) > MaxEvents {
		return Plan{}, ErrSelection
	}
	p := Plan{review: Review{Start: start, End: start}, events: make([]v5.Event, 0, len(inputs))}
	seen := make(map[string]bool, len(inputs))
	present := func(s string) v5.Field { return v5.Field{State: v5.Present, Value: s} }
	for _, in := range inputs {
		if len(in.Document) == 0 || len(in.Document) > v5.MaxDocumentBytes || len(in.Document) > MaxSourceBytes-p.review.SourceBytes ||
			len(in.EventID) > v5.MaxIdentifierBytes || len(in.SourceID) > v5.MaxIdentifierBytes || len(in.ReceivedAt) > 64 ||
			seen[in.EventID] || digest(in.Document) != in.OriginalSHA256 {
			return Plan{}, ErrSelection
		}
		seen[in.EventID] = true
		e, err := v5.ProjectLegacyV4(in.Document, v5.MigrationContext{
			EventID: present(in.EventID), NodeID: present(start.Identity.NodeID), SourceID: present(in.SourceID), ReceivedAt: in.ReceivedAt,
		})
		if err != nil {
			return Plan{}, ErrSelection
		}
		body, err := v5.EncodeEvent(e)
		if err != nil {
			return Plan{}, ErrSelection
		}
		frame, next, err := v5.EncodeEventJournalFrame(body, p.review.End)
		if err != nil || len(frame) > MaxSegmentBytes-len(p.segment) {
			return Plan{}, ErrSelection
		}
		p.segment = append(p.segment, frame...)
		p.review.End = next
		p.review.SourceBytes += len(in.Document)
		p.events = append(p.events, e)
	}
	p.review.Count = len(p.events)
	p.review.SegmentBytes = len(p.segment)
	p.review.SegmentSHA256 = digest(p.segment)
	return p, nil
}
