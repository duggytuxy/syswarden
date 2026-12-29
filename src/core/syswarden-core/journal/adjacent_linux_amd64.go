package journal

import (
	"errors"
	"os"
	"reflect"

	contracts "syswarden-core/contracts/v5"
)

// ReadAdjacentWindows reads the last two committed publications from one
// private directory under one restart lease. Authorize both raw reads and
// their relationship independently. Resolve the earlier signer separately
// from the current restart authority. No history is adopted or repaired.
func (w CustodiedWindow) ReadAdjacentWindows(directory *os.File, previous, current RetainedSegment) ([2]PublishedWindow, error) {
	out, err := w.ReadRetainedWindows(directory, []RetainedSegment{previous, current})
	if err != nil {
		return [2]PublishedWindow{}, err
	}
	return [2]PublishedWindow{out[0], out[1]}, nil
}

// ReadRetainedWindows requires separate authority to read every publication
// and their relationship. Pin the exact suffix, including historical signers,
// independently of storage. The entire read shares the existing pair budget
// and returns nothing until every file, ledger and lease has closed cleanly.
func (w CustodiedWindow) ReadRetainedWindows(directory *os.File, history []RetainedSegment) ([]PublishedWindow, error) {
	if directory == nil {
		return nil, ErrInvalidOptions
	}
	pinned, err := CopyRetainedHistory(history)
	if err != nil {
		return nil, err
	}
	files, err := observeSuffix(directory, pinned)
	if err != nil {
		return nil, err
	}
	read := retainedRead{history: pinned, files: files, windows: make([]PublishedWindow, len(pinned))}
	last := pinned[len(pinned)-1]
	result, err := w.current(directory, last.Name, last.Trust, &read)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(history, pinned) {
		return nil, ErrCustodyState
	}
	read.windows[len(pinned)-1] = result.window
	if err := read.recheckClosed(directory); err != nil {
		return nil, err
	}
	return read.windows, nil
}

// Check each private read budget and the combined ceiling before taking
// custody. These metadata checks cannot replace the authenticated reads.
func observeSuffix(directory *os.File, history []RetainedSegment) ([]PublicationIdentity, error) {
	files := make([]PublicationIdentity, len(history))
	seen := make(map[string]bool, len(history))
	bytesLeft := int64(2 * contracts.MaxJournalScanBytes)
	framesLeft := uint64(2 * contracts.MaxJournalScanFrames)
	var expected contracts.JournalCheckpointAnchor
	for i, entry := range history {
		trust := entry.Trust
		start, end := trust.Source.Anchor.Cursor, trust.ExpectedNext.Cursor
		limits := Limits{MaxBytes: trust.MaxBytes, MaxFrames: trust.MaxFrames}
		if seen[entry.Name] || i > 0 && expected != trust.Source.Anchor || limits.MaxFrames < 1 ||
			validateOptions(entry.Name, start, limits) != nil || end.NextSequence < start.NextSequence {
			return nil, ErrInvalidOptions
		}
		seen[entry.Name] = true
		file, err := ObservePublication(directory, entry.Name)
		if err != nil {
			return nil, err
		}
		frames := end.NextSequence - start.NextSequence
		if file.segment.Size > int64(limits.MaxBytes) || file.checkpoint.Size > maxCheckpointBundleBytes {
			return nil, ErrUnsafeStorage
		}
		if file.segment.Size > bytesLeft || frames > framesLeft || frames > uint64(limits.MaxFrames) {
			return nil, ErrFull
		}
		bytesLeft -= file.segment.Size
		framesLeft -= frames
		files[i] = file
		expected = entry.Trust.ExpectedNext
	}
	return files, nil
}

type retainedRead struct {
	history []RetainedSegment
	files   []PublicationIdentity
	windows []PublishedWindow
	// Optional private comparison output, never derived from supplied receipts.
	receipts []contracts.JournalReceipt
}

// A custody backend may perform I/O on release, after both local locks
// have closed. Reacquire the publication lock without waiting and compare
// all bytes again. Metadata alone can miss same-length rewrites.
func (r *retainedRead) recheckClosed(directory *os.File) error {
	dir, err := openDirectory(directory)
	if err != nil {
		return err
	}
	err = r.visit(dir, len(r.history), true)
	for i, entry := range r.history {
		if !r.files[i].Matches(dir, entry.Name) {
			err = errors.Join(err, ErrUnsafeStorage)
			break
		}
	}
	return errors.Join(err, dir.Close())
}

// Borrow the directory lock and open one file at a time. While the
// latest segment is already held, visit only the earlier publications.
func (r *retainedRead) visit(directory *os.File, count int, recheck bool) error {
	for i, entry := range r.history[:count] {
		file := r.files[i]
		limits := Limits{MaxBytes: entry.Trust.MaxBytes, MaxFrames: entry.Trust.MaxFrames}
		s, err := openSegmentLocked(directory, entry.Name, entry.Trust.Source.Anchor.Cursor, limits, false)
		if err != nil {
			return err
		}
		if !sameStamp(file.segment, s.stamp) {
			err = ErrUnsafeStorage
		} else if recheck {
			window := r.windows[i]
			var bundle []byte
			bundle, err = encodeCheckpointBundle(window.Checkpoint, window.Signature)
			if err == nil {
				err = s.recheckPublication(window.Data, bundle, file.checkpoint)
			}
		} else {
			var out *verifiedPublication
			out, err = s.exportPublication(entry.Trust)
			if err == nil && !sameStamp(out.checkpointStamp, file.checkpoint) {
				err = ErrUnsafeStorage
			}
			if err == nil {
				r.windows[i] = out.window
				if r.receipts != nil {
					r.receipts[i] = out.authenticated
				}
			}
		}
		if err = errors.Join(err, s.file.Close()); err != nil {
			return err
		}
	}
	return nil
}
