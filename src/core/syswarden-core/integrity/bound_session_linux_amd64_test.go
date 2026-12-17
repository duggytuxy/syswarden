package integrity

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

// Move a real directory at a deterministic point after the first binding
// check. No test hooks in the production capture or notification paths.
type moveOnCheck struct {
	context.Context
	once sync.Once
	move func()
}

func (c *moveOnCheck) Err() error {
	c.once.Do(c.move)
	return c.Context.Err()
}

func moveApproved(t *testing.T, files *os.Root) {
	t.Helper()
	if err := files.Rename("approved", "retained"); err != nil {
		t.Fatal(err)
	}
	if err := files.Mkdir("approved", 0700); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, files, "approved/example.conf", []byte("synthetic-content"))
}

func signedBoundProposal(t *testing.T, s BoundSession, a Authority) ([]byte, []byte) {
	t.Helper()
	doc, err := s.Propose(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := SigningMessage(doc)
	if err != nil {
		t.Fatal(err)
	}
	return doc, ed25519.Sign(fixtureKey(), msg)
}

func TestBoundSessionCreateAndReplace(t *testing.T) {
	files, parent, loc, scope := syntheticLocation(t)
	start := auditFixtureCursor()
	log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 20})
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := authorityFor(scope, now)
	before, err := InitialHead(scope)
	if err != nil {
		t.Fatal(err)
	}
	cursor := start
	for _, operation := range []string{"create", "replace"} {
		if operation == "replace" {
			captureWrite(t, files, "approved/example.conf", []byte("reviewed replacement"))
		}
		s, err := NewBoundSession(parent, loc, a, before, log, cursor)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		s.session.state.now = func() time.Time { return now }
		copySession := s
		doc, sig := signedBoundProposal(t, s, a)
		captureWrite(t, files, "unrelated", []byte("preserved"))
		head, err := copySession.Approve(t.Context(), doc, sig, a)
		if err != nil || head.Generation != before.Generation+1 {
			t.Fatal("valid selection refused", err)
		}
		stmt, err := VerifyBaseline(doc, sig, a, before, head)
		if err != nil || stmt.Operation != operation {
			t.Fatal("approval no longer verifiable", err)
		}
		if s.Close() != nil || copySession.Close() != nil {
			t.Fatal("session close")
		}
		if doc, err := copySession.Propose(t.Context(), a); err == nil || doc != nil {
			t.Fatal("closed copy issued a proposal")
		}
		prior, previous := cursor, before
		before, cursor, err = s.Current()
		if err != nil || head != before || cursor.NextSequence != prior.NextSequence+2 {
			t.Fatal("lost acknowledged approval", err)
		}
		m, err := NewBoundMonitor(parent, loc, BaselineRecord{Document: doc, Signature: sig, Authority: a, Before: previous, Expected: head}, log, cursor)
		if err != nil {
			t.Fatal(err)
		}
		m.state.now = func() time.Time { return now }
		o, err := m.Poll(t.Context(), head, nil)
		if err != nil || !o.Complete || !o.Stale || len(o.Changes) != 0 || o.Head != head || m.Close() != nil {
			t.Fatal("monitor diverged from approval", err)
		}
		cursor = o.Cursor
	}
}

func TestBoundSessionLosesLocation(t *testing.T) {
	for _, when := range []string{"before proposal", "during proposal", "before approval", "during approval", "during drift", "full journal"} {
		t.Run(when, func(t *testing.T) {
			files, parent, loc, scope := syntheticLocation(t)
			start := auditFixtureCursor()
			frames := 5
			if when == "full journal" {
				frames = 1
			}
			log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: frames})
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			a := authorityFor(scope, now)
			before, err := InitialHead(scope)
			if err != nil {
				t.Fatal(err)
			}
			s, err := NewBoundSession(parent, loc, a, before, log, start)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			s.session.state.now = func() time.Time { return now }
			copySession := s
			proposal := when == "before proposal" || when == "during proposal"
			var doc, sig []byte
			if !proposal {
				doc, sig = signedBoundProposal(t, s, a)
			}
			if err := parent.Close(); err != nil {
				t.Fatal(err)
			}
			moved := false
			move := func() { moveApproved(t, files); moved = true }
			ctx := t.Context()
			if when == "during drift" {
				captureWrite(t, files, "approved/example.conf", []byte("different bytes"))
			}
			if when == "during proposal" || when == "during approval" || when == "during drift" {
				ctx = &moveOnCheck{Context: ctx, move: move}
			} else {
				move()
			}
			if proposal {
				doc, err = copySession.Propose(ctx, a)
				if doc != nil {
					t.Fatal("released a proposal for a displaced root")
				}
			} else {
				var head Head
				head, err = copySession.Approve(ctx, doc, sig, a)
				if head != (Head{}) {
					t.Fatal("approval survived root displacement")
				}
			}
			if !moved || !errors.Is(err, ErrCaptureChanged) || s.session.state.pending != nil {
				t.Fatal("accepted uncertain location", err)
			}
			head, cursor, readErr := s.Current()
			if when == "full journal" {
				if !errors.Is(err, ErrAudit) || !errors.Is(readErr, ErrAudit) || head != (Head{}) || cursor != (contracts.JournalCursor{}) {
					t.Fatal("failed refusal leaked state")
				}
			} else {
				if readErr != nil || head != before {
					t.Fatal("approval advanced on refusal", readErr)
				}
				want := []string{"baseline_changed"}
				if !proposal {
					want = append([]string{"baseline_proposed"}, want...)
				}
				f := approvalFixture{log: log, auth: a}
				f.observations(t, want...)
				if cursor.NextSequence != start.NextSequence+uint64(len(want)) {
					t.Fatal("wrong refusal cursor")
				}
			}
			if files.Rename("approved", "substitute") != nil || files.Rename("retained", "approved") != nil {
				t.Fatal("restore test directory")
			}
			if retry, err := s.Propose(t.Context(), a); err == nil || retry != nil {
				t.Fatal("a restored directory revived a stopped session")
			}
			if head, err := s.Approve(t.Context(), doc, sig, a); err == nil || head != (Head{}) {
				t.Fatal("reused old challenge")
			}
		})
	}
}

func TestBoundSessionCloseAndRevoke(t *testing.T) {
	_, parent, loc, scope := syntheticLocation(t)
	start := auditFixtureCursor()
	log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 5})
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := authorityFor(scope, now)
	before, err := InitialHead(scope)
	if err != nil {
		t.Fatal(err)
	}
	wrong := loc
	wrong.RootID = "different"
	if empty, err := NewBoundSession(parent, wrong, a, before, log, start); err == nil || empty.Close() != nil {
		t.Fatal("wrong policy accepted")
	}
	s, err := NewBoundSession(parent, loc, a, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	s.session.state.now = func() time.Time { return now }
	doc, sig := signedBoundProposal(t, s, a)
	revoked := a
	revoked.LastGeneration = 0
	if head, err := s.Approve(t.Context(), doc, sig, revoked); err == nil || head != (Head{}) {
		t.Fatal("revocation ignored")
	}
	doc, sig = signedBoundProposal(t, s, a)
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			if err := s.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if head, err := s.Approve(t.Context(), doc, sig, a); err == nil || head != (Head{}) {
		t.Fatal("closed session approved a challenge")
	}
	if observed, cursor, err := s.Current(); err != nil || observed != before || cursor.NextSequence != start.NextSequence+3 {
		t.Fatal("unexpected session state", err)
	}
}
