package integrity

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-core/journal"
)

// Observe readable opens on the selected file. Descriptor-only lookup must
// remain possible without opening its content after the location is lost.
func TestEnrolledLocationBeforeReadableOpen(t *testing.T) {
	for _, step := range []string{"proposal", "approval", "monitor"} {
		t.Run(step, func(t *testing.T) {
			files, anchor, chain, scope := enrollChain(t, "group", "settings", "approved")
			policy := inspectPolicy(t, files, chain, scope)
			start := auditFixtureCursor()
			log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 12})
			now := time.Now().UTC()
			auth := authorityFor(scope, now)
			before, err := InitialHead(scope)
			if err != nil {
				t.Fatal(err)
			}
			s, err := policy.NewSession(anchor, auth, before, log, start)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			var doc, sig []byte
			if step != "proposal" {
				doc, sig = signedBoundProposal(t, s, auth)
			}
			var m Monitor
			var head Head
			if step == "monitor" {
				head, err = s.Approve(t.Context(), doc, sig, auth)
				if err != nil {
					t.Fatal(err)
				}
				_, at, err := s.Current()
				if err != nil {
					t.Fatal(err)
				}
				record := BaselineRecord{Document: doc, Signature: sig, Authority: auth, Before: before, Expected: head}
				m, err = policy.NewMonitor(anchor, record, log, at)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = m.Close() }()
			}
			fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = unix.Close(fd) }()
			path := filepath.Join(anchor.Name(), "group", "settings", "approved", "example.conf")
			if _, err := unix.InotifyAddWatch(fd, path, unix.IN_OPEN); err != nil {
				t.Fatal(err)
			}
			ctx := &moveOnCheck{Context: t.Context(), move: func() {
				substituteAncestor(t, files)
			}}
			var want []string
			switch step {
			case "proposal":
				if got, err := s.Propose(ctx, auth); got != nil || !errors.Is(err, ErrCaptureChanged) {
					t.Fatal("released a displaced proposal", err)
				}
				want = []string{"baseline_changed"}
			case "approval":
				if got, err := s.Approve(ctx, doc, sig, auth); got != (Head{}) || !errors.Is(err, ErrCaptureChanged) {
					t.Fatal("accepted a displaced selection", err)
				}
				want = []string{"baseline_proposed", "baseline_changed"}
			case "monitor":
				got, err := m.Poll(ctx, head, nil)
				if !errors.Is(err, ErrCaptureChanged) || got.Complete || got.PrivateFiles() != nil || !got.Hints.Invalidated {
					t.Fatal("released a displaced scan", err)
				}
				want = []string{"baseline_proposed", "baseline_approved", "fim_stale", "fim_invalidated", "fim_incomplete"}
			}
			if _, err := unix.Read(fd, make([]byte, 4096)); err != unix.EAGAIN {
				t.Fatal("opened file for reading through the displaced path", err)
			}
			(&approvalFixture{log: log, auth: auth}).observations(t, want...)
		})
	}
}
