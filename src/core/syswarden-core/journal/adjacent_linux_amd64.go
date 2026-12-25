package journal

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
)

// ReadAdjacentWindows reads the last two committed publications from one
// private directory under one restart lease. Authorize both raw reads and
// their relationship independently. Resolve the earlier signer separately
// from the current restart authority. No history is adopted or repaired.
func (w CustodiedWindow) ReadAdjacentWindows(directory *os.File, previous, current RetainedSegment) ([2]PublishedWindow, error) {
	var empty [2]PublishedWindow
	key := previous.Trust.Source.Authority.PublicKey
	if directory == nil || previous.Name == current.Name || len(key) != ed25519.PublicKeySize ||
		previous.Trust.ExpectedNext != current.Trust.Source.Anchor {
		return empty, ErrInvalidOptions
	}
	first, err := ObservePublication(directory, previous.Name)
	if err != nil {
		return empty, err
	}
	last, err := ObservePublication(directory, current.Name)
	if err != nil {
		return empty, err
	}
	previous.Trust.Source.Authority.PublicKey = bytes.Clone(key)
	prior := precedingWindow{RetainedSegment: previous}
	result, err := w.current(directory, current.Name, current.Trust, &prior)
	if err != nil {
		return empty, err
	}
	if !bytes.Equal(key, previous.Trust.Source.Authority.PublicKey) {
		return empty, ErrCustodyState
	}
	// The backend may perform I/O during lease acquisition and closure.
	// Keep both sets of names bound across those unlocked intervals.
	if !first.Matches(directory, previous.Name) || !last.Matches(directory, current.Name) {
		return empty, ErrUnsafeStorage
	}
	return [2]PublishedWindow{prior.window, result.window}, nil
}

type precedingWindow struct {
	RetainedSegment
	window PublishedWindow
}

// Borrow the latest segment's directory lock. Close only the earlier file.
// The caller withholds both windows until all locks have closed successfully.
func (p *precedingWindow) readLocked(directory *os.File) error {
	limits := Limits{MaxBytes: p.Trust.MaxBytes, MaxFrames: p.Trust.MaxFrames}
	start := p.Trust.Source.Anchor.Cursor
	if err := validateOptions(p.Name, start, limits); err != nil {
		return err
	}
	s, err := openSegmentLocked(directory, p.Name, start, limits, false)
	if err != nil {
		return err
	}
	out, err := s.exportPublication(p.Trust)
	if err = errors.Join(err, s.file.Close()); err != nil {
		return err
	}
	p.window = out.window
	return nil
}
