package integrity

import (
	"context"
	"errors"
	"os"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// BoundSession holds a trusted parent and the original directory throughout
// a single private approval. Copies share the challenge and descriptor lifetime.
// There is no operation to change the location or fall back to another root.
type BoundSession struct {
	session Session
	root    *os.File
}

// NewBoundSession resolves the independently protected location of an
// enrolled root. Location is policy, never a path taken from a proposal.
// The caller retains the parent descriptor and must close the session.
func NewBoundSession(parent *os.File, location Location, authority Authority, before Head, log *journal.Segment, cursor contracts.JournalCursor) (BoundSession, error) {
	return NewChainedSession(parent, LocationChain{location}, authority, before, log, cursor)
}

// NewChainedSession checks the complete enrolled path from a trusted
// directory to the approved root. The caller retains the directory.
// Keep enrollment stable and close the session on every exit.
func NewChainedSession(parent *os.File, chain LocationChain, authority Authority, before Head, log *journal.Segment, cursor contracts.JournalCursor) (BoundSession, error) {
	s, err := NewSession(authority, before, log, cursor)
	if err != nil {
		return BoundSession{}, err
	}
	binding, root, err := openLocation(parent, chain, s.state.authority.Scope)
	if err != nil {
		return BoundSession{}, err
	}
	s.state.binding = binding
	return BoundSession{session: s, root: root}, nil
}

// Propose captures the original directory and checks its name before
// recording the proposal. Supply independently refreshed operator authority.
func (s BoundSession) Propose(ctx context.Context, current Authority) ([]byte, error) {
	return s.session.Propose(ctx, s.root, current)
}

// Approve consumes the original pending challenge, including on refusal.
func (s BoundSession) Approve(ctx context.Context, document, signature []byte, current Authority) (Head, error) {
	return s.session.Approve(ctx, s.root, document, signature, current)
}

// Current remains available after Close while the caller retains exclusive
// custody of the active journal writer at the acknowledged position.
func (s BoundSession) Current() (Head, contracts.JournalCursor, error) {
	return s.session.Current()
}

// Close discards a pending challenge. The caller retains journal custody.
func (s BoundSession) Close() error {
	st := s.session.state
	if st == nil {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.binding == nil {
		return nil
	}
	st.pending = nil
	st.stopped = true
	err := errors.Join(st.binding.close(), s.root.Close())
	st.binding = nil
	return err
}

// A changed binding consumes the outstanding challenge permanently. Retain
// the acknowledged predecessor and cursor unless the refusal itself failed.
func (st *sessionState) checkLocation() error {
	if st.binding != nil && st.binding.check() != nil {
		st.stopped = true
		return st.refuse("baseline_changed", ErrCaptureChanged)
	}
	return nil
}
