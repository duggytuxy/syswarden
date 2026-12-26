package journal

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"math"
	"os"
	"reflect"
	"slices"

	"golang.org/x/sys/unix"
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
	return createNextSegment(ctx, directory, name, history, limits, nil)
}

// CopyRetainedHistory snapshots bounded rotation inputs, including the
// borrowed public keys. Only rotation verifies the history and its files.
func CopyRetainedHistory(history []RetainedSegment) ([]RetainedSegment, error) {
	if len(history) == 0 || len(history) > rotationSegments {
		return nil, ErrInvalidOptions
	}
	history = slices.Clone(history)
	for i := range history {
		key := &history[i].Trust.Source.Authority.PublicKey
		if len(*key) != ed25519.PublicKeySize {
			return nil, ErrRotationHistory
		}
		*key = bytes.Clone(*key)
	}
	return history, nil
}

func createNextSegment(ctx context.Context, directory *os.File, name string, original []RetainedSegment, limits Limits, check func() error) (*Segment, error) {
	if ctx == nil {
		return nil, ErrInvalidOptions
	}
	// Keep the head used for creation and the inputs used for verification
	// together, even if a cancellation check refreshes caller-owned buffers.
	history, err := CopyRetainedHistory(original)
	if err != nil {
		return nil, err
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
	if err = verifyRotation(ctx, dir, name, history, limits, check); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	if !reflect.DeepEqual(history, original) {
		return nil, errors.Join(ErrRotationHistory, dir.Close())
	}
	s, err := openSegmentLocked(dir, name, head.Cursor, limits, true)
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	// Once creation starts, finish synchronization even if work is cancelled.
	s.rotationAnchor = &head
	return finishCreation(s)
}

func verifyRotation(ctx context.Context, dir *os.File, name string, history []RetainedSegment, limits Limits, check func() error) error {
	fd := int(dir.Fd())
	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil || !privateDirectory(before) {
		return errors.Join(ErrUnsafeStorage, err)
	}
	files := make(map[string]unix.Stat_t, 2*len(history))
	seen := map[string]bool{name: true}
	var expected contracts.JournalCheckpointAnchor
	for i, entry := range history {
		if seen[entry.Name] || !validName(entry.Name) ||
			i > 0 && entry.Trust.Source.Anchor != expected {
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
		publication, err := s.exportPublication(entry.Trust)
		if err = errors.Join(err, s.file.Close()); err != nil {
			return err
		}
		_, checkpoint := checkpointNames(entry.Name)
		files[entry.Name] = s.stamp
		files[checkpoint] = publication.checkpointStamp
		expected = entry.Trust.ExpectedNext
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
	if err := ctx.Err(); err != nil {
		return err
	}
	// A restart also requires fresh independent custody while both
	// local locks are held. Recheck all names after that lookup.
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	// The allocation scan alone cannot tell a replacement from the pair
	// authenticated earlier. Require those exact identities through the
	// last cancellation check, with no pending publication alongside them.
	for _, entry := range history {
		pending, _ := checkpointNames(entry.Name)
		if err := requireAbsent(dir, pending); err != nil {
			return errors.Join(ErrRotationHistory, err)
		}
	}
	return unchangedRotation(fd, before, files)
}
