package alertmigration

import (
	"bytes"
	"errors"
	"os"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// Approval comes from an independent review of the source selection, staging
// destination, exact projected bytes and authorized signed checkpoint. Neither
// a receipt nor a signature may supply its own expected successor.
type Approval struct {
	Expected              Review
	Name                  string
	Checkpoint, Signature []byte
	Authority             v5.JournalCheckpointContext
	Next                  v5.JournalCheckpointAnchor
}

func (a Approval) exportContext() v5.JournalExportContext {
	return v5.JournalExportContext{Source: a.Authority, ExpectedNext: a.Next, MaxBytes: MaxSegmentBytes, MaxFrames: MaxEvents}
}

func (p Plan) approved(a Approval) ([]byte, error) {
	if len(p.events) == 0 || a.Expected != p.review || a.Authority.Anchor.Cursor != p.review.Start ||
		a.Next.Cursor != p.review.End || a.Name != p.review.Name() {
		return nil, ErrApproval
	}
	receipt, err := v5.RedactJournalSegment(p.segment, a.Checkpoint, a.Signature, a.exportContext())
	if err != nil {
		return nil, ErrApproval
	}
	return receipt, nil
}

// Stage creates a new, private, immutable candidate. No active anchor is
// advanced. A failed write never triggers overwrite, deletion or a retry.
func (p Plan) Stage(dir *os.File, a Approval) ([]byte, error) {
	receipt, err := p.approved(a)
	if err != nil {
		return nil, err
	}
	if dir == nil {
		return nil, ErrReconcile
	}
	limits := journal.Limits{MaxBytes: MaxSegmentBytes, MaxFrames: MaxEvents}
	s, err := journal.CreateStagedSegment(dir, a.Name, p.review.Start, limits)
	if err != nil {
		return nil, errors.Join(ErrReconcile, err)
	}
	err = errors.Join(p.write(s, a), s.Close())
	if err != nil {
		return nil, errors.Join(ErrReconcile, err)
	}
	return check(dir, a, receipt)
}

func (p Plan) write(s *journal.Segment, a Approval) error {
	cursor := p.review.Start
	for _, e := range p.events {
		payload, err := v5.EncodeEvent(e)
		if err != nil {
			return err
		}
		receipt, err := s.Append(cursor, payload)
		if err != nil {
			return err
		}
		cursor = receipt.End
	}
	snapshot, err := s.Freeze(p.review.End)
	if err != nil {
		return err
	}
	if !bytes.Equal(snapshot.Data, p.segment) {
		return ErrReconcile
	}
	published, err := s.PublishCheckpoint(a.Checkpoint, a.Signature, a.Authority)
	if err != nil {
		return err
	}
	if published.Next != a.Next {
		return ErrReconcile
	}
	return nil
}

// Recover accepts only a complete signed publication under the same pins.
// An incomplete file remains available for separate review. An authenticated
// historical read cannot prove that a lost synchronization succeeded.
func (p Plan) Recover(dir *os.File, a Approval) ([]byte, error) {
	receipt, err := p.approved(a)
	if err != nil {
		return nil, err
	}
	if dir == nil {
		return nil, ErrReconcile
	}
	return check(dir, a, receipt)
}

func check(dir *os.File, a Approval, want []byte) ([]byte, error) {
	result, err := journal.ExportPublishedSegment(dir, a.Name, a.exportContext())
	if err != nil || !bytes.Equal(result, want) {
		return nil, errors.Join(ErrReconcile, err)
	}
	return result, nil
}
