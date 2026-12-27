//go:build linux && amd64

package journal

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
)

// CustodiedWindow requires independent custody and a separate local anchor
// directory. Keep both and the authorized publication under exclusive
// custody for the entire operation. Never derive them from incoming data.
type CustodiedWindow struct {
	Custody         RestartCustody `json:"-"`
	AnchorDirectory *os.File       `json:"-"`
}

// WatchAnchor samples the private continuity directory and its named ledger
// across separate locked reads. A matching head alone cannot distinguish
// an identical replacement. Nil means the initial observation failed.
// Always use ReadBoundWindow for content and CheckHead for current authority.
func (w CustodiedWindow) WatchAnchor() func() bool {
	directory := w.AnchorDirectory
	if directory == nil {
		return nil
	}
	type stamp struct{ directory, ledger unix.Stat_t }
	observe := func() (stamp, bool) {
		conn, err := directory.SyscallConn()
		if err != nil {
			return stamp{}, false
		}
		var s stamp
		ok := false
		err = conn.Control(func(fd uintptr) {
			var after unix.Stat_t
			ok = unix.Fstat(int(fd), &s.directory) == nil && privateDirectory(s.directory) &&
				unix.Fstatat(int(fd), anchorName, &s.ledger, unix.AT_SYMLINK_NOFOLLOW) == nil &&
				privateFile(s.ledger) && s.ledger.Size > 0 && s.ledger.Size <= maxAnchorFile &&
				unix.Fstat(int(fd), &after) == nil && sameStamp(s.directory, after)
		})
		return s, ok && err == nil
	}
	before, ok := observe()
	if !ok {
		return nil
	}
	return func() bool {
		after, ok := observe()
		return ok && sameStamp(before.directory, after.directory) && sameStamp(before.ledger, after.ledger)
	}
}

// WatchHead checks current authority and both adjacent anchors before the
// first lookup and on each subsequent call. Keep the same signing key and
// ledger across separate acquisitions, including lease closure. Stop on nil
// or false. No lock is held between calls. ReadBoundWindow remains required.
func (w CustodiedWindow) WatchHead(trust contracts.JournalExportContext) func() bool {
	key := trust.Source.Authority.PublicKey
	if len(key) != ed25519.PublicKeySize {
		return nil
	}
	anchor := w.WatchAnchor()
	if anchor == nil {
		return nil
	}
	expected := bytes.Clone(key)
	current := func() bool {
		return bytes.Equal(key, expected) && anchor() && w.CheckHead(trust) == nil &&
			bytes.Equal(key, expected) && anchor()
	}
	if !current() {
		return nil
	}
	return current
}

// ReadBoundWindow reads only the most recently committed publication. A
// signed historical segment can still be valid for a different review.
// Check the exact adjacent anchors and current signer policy under the
// same lease. This operation never adopts a head or repairs a pending write.
func (w CustodiedWindow) ReadBoundWindow(directory *os.File, name string, trust contracts.JournalExportContext) (PublishedWindow, string, error) {
	if directory == nil {
		return PublishedWindow{}, "", ErrInvalidOptions
	}
	publication, err := ObservePublication(directory, name)
	if err != nil {
		return PublishedWindow{}, "", err
	}
	result, err := w.current(directory, name, trust, nil)
	if err != nil {
		return PublishedWindow{}, "", err
	}
	read := retainedRead{
		history: []RetainedSegment{{Name: name, Trust: trust}},
		files:   []PublicationIdentity{publication},
		windows: []PublishedWindow{result.window},
	}
	if err := read.recheckClosed(directory); err != nil {
		return PublishedWindow{}, "", err
	}
	return result.window, result.receiptSHA256, nil
}

// CheckHead rechecks the authority and adjacent continuity records after
// a grant lookup. It cannot authenticate the publication by itself.
func (w CustodiedWindow) CheckHead(trust contracts.JournalExportContext) error {
	_, err := w.current(nil, "", trust, nil)
	return err
}

func (w CustodiedWindow) current(directory *os.File, name string, trust contracts.JournalExportContext, read *retainedRead) (*verifiedPublication, error) {
	original := trust.Source.Authority.PublicKey
	if w.AnchorDirectory == nil || len(original) != ed25519.PublicKeySize {
		return nil, ErrInvalidOptions
	}
	// The backend acquires its lease before the ledger opens and releases
	// it after the ledger closes. Check the named file across both gaps.
	anchor := w.WatchAnchor()
	if anchor == nil {
		return nil, ErrUnsafeStorage
	}
	trust.Source.Authority.PublicKey = bytes.Clone(original)
	var initial contracts.JournalCheckpointAnchor
	var ledger anchorState
	result, err := withCustody(w.Custody, func(c *custodySession) (*verifiedPublication, error) {
		if c.state.Pending != (CustodyIntent{}) {
			return nil, ErrCustodyPending
		}
		expected := c.state
		expected.Head, expected.Authority = trust.ExpectedNext, trust.Source.Authority
		if !sameRestartState(c.state, expected) {
			return nil, ErrCustodyState
		}
		a, err := acquireAnchorMode(w.AnchorDirectory, c.state.Initial, false, true)
		if err != nil {
			return nil, err
		}
		out, err := c.readWindow(a, directory, name, trust, read)
		initial, ledger = a.initial, a.state
		return out, errors.Join(err, a.Close())
	})
	if !bytes.Equal(original, trust.Source.Authority.PublicKey) {
		return nil, errors.Join(err, ErrCustodyState)
	}
	if !anchor() {
		return nil, errors.Join(err, ErrUnsafeStorage)
	}
	if err != nil {
		return nil, err
	}
	err = w.recheckLedger(initial, ledger)
	if !anchor() {
		return nil, errors.Join(err, ErrUnsafeStorage)
	}
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Lease release can overlap another local writer. Reacquire the ledger
// without waiting and compare the entire chain, including earlier records
// outside the requested suffix. A matching head alone is insufficient.
func (w CustodiedWindow) recheckLedger(initial contracts.JournalCheckpointAnchor, expected anchorState) error {
	a, err := acquireAnchorMode(w.AnchorDirectory, initial, false, true)
	if err != nil {
		return err
	}
	a.state = expected
	_, err = a.Current()
	return errors.Join(err, a.Close())
}

func (c *custodySession) readWindow(a *AnchorStore, directory *os.File, name string, trust contracts.JournalExportContext, read *retainedRead) (*verifiedPublication, error) {
	data, err := a.readExact()
	if err != nil {
		return nil, err
	}
	// Verify every transition in the requested suffix, including empty
	// publications whose event cursor did not change.
	var state anchorState
	if read != nil {
		state, err = scanAnchorHistory(data, c.state.Initial, read.history)
	} else {
		state, err = inspectRecoveryTail(data, c.state.Initial, trust.Source.Anchor)
	}
	if err != nil || state.head != c.state.Head {
		return nil, errors.Join(ErrAnchorConflict, err)
	}
	a.state = state
	check := func() error {
		if err := c.requireState(c.state); err != nil {
			return err
		}
		_, err := a.Current()
		return err
	}
	if directory == nil {
		return nil, check()
	}
	limits := Limits{MaxFrames: trust.MaxFrames, MaxBytes: trust.MaxBytes}
	s, err := acquire(directory, name, trust.Source.Anchor.Cursor, limits, false)
	if err != nil {
		return nil, err
	}
	if read != nil {
		if !sameStamp(read.files[len(read.files)-1].segment, s.stamp) {
			return nil, errors.Join(ErrUnsafeStorage, s.Close())
		}
		if err = read.visit(s.directory, len(read.history)-1, false); err != nil {
			return nil, errors.Join(err, s.Close())
		}
	}
	out, err := s.exportPublication(trust)
	if err == nil {
		err = check()
	}
	if err == nil && read != nil {
		err = read.visit(s.directory, len(read.history)-1, true)
	}
	if err == nil {
		var bundle []byte
		bundle, err = encodeCheckpointBundle(out.window.Checkpoint, out.window.Signature)
		if err == nil {
			err = s.recheckPublication(out.window.Data, bundle, out.checkpointStamp)
		}
	}
	return out, errors.Join(err, s.Close())
}
