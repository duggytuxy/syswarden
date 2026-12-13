package journal

import (
	"context"
	"errors"
	"math"
	"os"

	contracts "syswarden-core/contracts/v5"
)

var ErrRotationHistory = errors.New("journal rotation requires complete independently anchored history")

// RetainedSegment identifies one member of the independently authorized
// retained interval. The name is only a locator. Its bytes, continuity and
// signer are checked again under the rotation lock.
type RetainedSegment struct {
	Name  string
	Trust contracts.JournalExportContext
}

// CreateNextSegment checks the complete retained interval, in order, and
// creates an empty successor under one directory lock. The caller must pin
// the interval and committed head outside this directory. There is no implicit
// bootstrap, eviction, repair or durable adoption of a publication here.
func CreateNextSegment(ctx context.Context, directory *os.File, name string, history []RetainedSegment, limits Limits) (*Segment, error) {
	if ctx == nil || len(history) == 0 || len(history) > rotationSegments {
		return nil, ErrInvalidOptions
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(history) == rotationSegments {
		return nil, ErrFull
	}
	head := history[len(history)-1].Trust.ExpectedNext
	if err := validateOptions(name, head.Cursor, limits); err != nil {
		return nil, err
	}
	if head.NextSequence == math.MaxUint64 || head.Cursor.NextSequence == math.MaxUint64 {
		return nil, contracts.ErrJournalSequenceLimit
	}
	dir, err := openDirectory(directory)
	if err != nil {
		return nil, err
	}
	if err = verifyRotation(ctx, dir, name, history, limits); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	s, err := openSegmentLocked(dir, name, head.Cursor, limits, true)
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	// Once creation starts, finish synchronization even if work is cancelled.
	s.rotationAnchor = &head
	return finishCreation(s)
}

func verifyRotation(ctx context.Context, dir *os.File, name string, history []RetainedSegment, limits Limits) error {
	seen := map[string]bool{name: true}
	for i, entry := range history {
		if seen[entry.Name] || !validName(entry.Name) ||
			i > 0 && entry.Trust.Source.Anchor != history[i-1].Trust.ExpectedNext {
			return ErrRotationHistory
		}
		seen[entry.Name] = true
		readLimits := Limits{MaxBytes: entry.Trust.MaxBytes, MaxFrames: entry.Trust.MaxFrames}
		if err := validateOptions(entry.Name, entry.Trust.Source.Anchor.Cursor, readLimits); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		s, err := openSegmentLocked(dir, entry.Name, entry.Trust.Source.Anchor.Cursor, readLimits, false)
		if err != nil {
			return err
		}
		// Reuse the complete verification path. The file is borrowed only for
		// this iteration and no receipt is released during a rotation.
		_, err = s.exportPublication(entry.Trust)
		if err = errors.Join(err, s.file.Close()); err != nil {
			return err
		}
	}
	// Inspect allocation after reading history, as close to O_EXCL as possible.
	// All required names were opened once. Count equality excludes extras.
	capacity, err := inspectRotation(dir, int64(limits.MaxBytes))
	if err != nil {
		return err
	}
	if capacity.RecoveryRequired || capacity.Segments != len(history) {
		return ErrRotationHistory
	}
	if capacity.Pressure {
		return ErrFull
	}
	return ctx.Err()
}
