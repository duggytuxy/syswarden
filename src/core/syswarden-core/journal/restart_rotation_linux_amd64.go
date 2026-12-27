package journal

import (
	"context"
	"errors"
	"os"
	"reflect"
)

// CreateNextSegment checks the complete independently retained interval
// against restart custody and the local continuity ledger. Hold explicit
// permission for rotation and exclusive custody of all supplied inputs.
// This creates only an empty writer. It cannot adopt or repair history.
func (w CustodiedWindow) CreateNextSegment(ctx context.Context, directory *os.File, name string, history []RetainedSegment, limits Limits) (*Segment, error) {
	return w.CreateReviewedNextSegment(ctx, directory, name, history, limits, func() error { return nil })
}

// CreateReviewedNextSegment also requires an independent grant recheck
// after custody closes, before releasing the writer. Keep the grant active
// throughout. The bounded check must not reenter the locked directory.
// Failure after creation leaves an uncertain empty successor for review.
func (w CustodiedWindow) CreateReviewedNextSegment(ctx context.Context, directory *os.File, name string, history []RetainedSegment, limits Limits, review func() error) (*Segment, error) {
	if ctx == nil || review == nil {
		return nil, ErrInvalidOptions
	}
	pinned, err := CopyRetainedHistory(history)
	if err != nil {
		return nil, err
	}
	anchor := w.WatchAnchor()
	if anchor == nil {
		return nil, ErrUnsafeStorage
	}
	files := make([]PublicationIdentity, len(pinned))
	for i, entry := range pinned {
		files[i], err = ObservePublication(directory, entry.Name)
		if err != nil {
			return nil, err
		}
	}
	// Keep ownership outside withCustody. A failed lease close suppresses
	// its return value even if a synchronized empty file already exists.
	var writer *Segment
	_, err = withCustody(w.Custody, func(c *custodySession) (struct{}, error) {
		a, err := c.rotationLedger(w.AnchorDirectory, pinned)
		if err != nil {
			return struct{}{}, err
		}
		check := func() error {
			if err := c.requireState(c.state); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if !anchor() || !reflect.DeepEqual(history, pinned) {
				return ErrRotationHistory
			}
			for i, entry := range pinned {
				if !files[i].Matches(directory, entry.Name) {
					return ErrChanged
				}
			}
			_, err := a.Current()
			return err
		}
		writer, err = createNextSegment(ctx, directory, name, pinned, limits, check)
		if err == nil {
			err = observeRotation(directory, pinned, files)
		}
		return struct{}{}, errors.Join(err, a.Close())
	})
	if writer == nil {
		return nil, err
	}
	if err == nil && ctx.Err() == nil {
		err = review()
	}
	if err == nil {
		err = recheckRotation(ctx, writer.directory, pinned, files)
	}
	if !anchor() || !reflect.DeepEqual(history, pinned) {
		err = errors.Join(err, ErrRotationHistory)
	}
	for i, entry := range pinned {
		if !files[i].Matches(directory, entry.Name) {
			err = errors.Join(err, ErrChanged)
			break
		}
	}
	// A cancellation during lease close cannot undo creation. Preserve
	// the empty file for reconciliation and never release its writer.
	if err = errors.Join(err, ctx.Err(), writer.VerifyWriter(pinned[len(pinned)-1].Trust.ExpectedNext.Cursor)); err != nil {
		return nil, errors.Join(ErrCommitUncertain, err, writer.Close())
	}
	return writer, nil
}

// Reauthenticate each signed predecessor under the writer's directory
// lock after the last external lookup. Hold only one publication at a
// time, even when the rotation exceeds the private read window budget.
func recheckRotation(ctx context.Context, dir *os.File, history []RetainedSegment, files []PublicationIdentity) error {
	for i := range history {
		if err := ctx.Err(); err != nil {
			return err
		}
		read := retainedRead{history: history[i : i+1], files: files[i : i+1], windows: make([]PublishedWindow, 1)}
		if err := read.visit(dir, 1, false); err != nil {
			return errors.Join(ErrChanged, err)
		}
	}
	return nil
}

// Creating the successor changes directory timestamps. Require the same
// directory and every original publication, then pin the new timestamps
// before closing the ledger and the custody lease.
func observeRotation(directory *os.File, history []RetainedSegment, files []PublicationIdentity) error {
	for i, entry := range history {
		original := files[i]
		next, err := ObservePublication(directory, entry.Name)
		if err != nil || original.directory.Dev != next.directory.Dev || original.directory.Ino != next.directory.Ino ||
			!sameStamp(original.segment, next.segment) || !sameStamp(original.checkpoint, next.checkpoint) {
			return errors.Join(ErrChanged, err)
		}
		files[i] = next
	}
	return nil
}

func (c *custodySession) rotationLedger(directory *os.File, history []RetainedSegment) (*AnchorStore, error) {
	if c.state.Pending != (CustodyIntent{}) {
		return nil, ErrCustodyPending
	}
	last := history[len(history)-1].Trust
	expected := c.state
	expected.Head, expected.Authority = last.ExpectedNext, last.Source.Authority
	if !sameRestartState(c.state, expected) || expected.Head.NextSequence > expected.Authority.LastSequence {
		return nil, ErrCustodyState
	}
	a, err := OpenAnchorStore(directory, c.state.Initial, expected.Head)
	if err != nil {
		return nil, err
	}
	if a.state.count >= MaxAnchorRecords {
		return nil, errors.Join(ErrFull, a.Close())
	}
	data, err := a.readExact()
	if err == nil {
		_, err = scanAnchorHistory(data, c.state.Initial, history)
	}
	if err != nil {
		return nil, errors.Join(err, a.Close())
	}
	return a, nil
}
