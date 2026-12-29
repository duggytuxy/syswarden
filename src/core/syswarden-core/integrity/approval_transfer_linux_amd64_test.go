package integrity

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

func TestBoundApprovalTransfersOriginalPinsOnce(t *testing.T) {
	for _, change := range []string{"monitor", "rollback", "location", "writer", "intervening decision"} {
		t.Run(change, func(t *testing.T) {
			files, anchor, chain, scope := enrollChain(t, "group", "approved")
			policy := inspectPolicy(t, files, chain, scope)
			start := auditFixtureCursor()
			log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 12})
			now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
			a := authorityFor(scope, now)
			before, err := InitialHead(scope)
			if err != nil {
				t.Fatal(err)
			}
			s, err := policy.NewSession(anchor, a, before, log, start)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			s.session.state.now = func() time.Time { return now }
			binding := s.session.state.binding
			copySession := s
			refuse := func(record BaselineRecord, position contracts.JournalCursor) {
				t.Helper()
				if m, err := copySession.StartMonitor(record, position); err == nil || m.state != nil {
					t.Fatal("released an unauthorized monitor")
				}
			}
			doc, sig := signedBoundProposal(t, s, a)
			refuse(BaselineRecord{}, start)
			now = now.Add(time.Second)
			head, err := s.Approve(t.Context(), doc, sig, a)
			if err != nil {
				t.Fatal(err)
			}
			_, at, err := s.Current()
			if err != nil {
				t.Fatal(err)
			}
			record := BaselineRecord{Document: doc, Signature: sig, Authority: a, Before: before, Expected: head}
			bad := record
			bad.Signature = bytes.Clone(sig)
			bad.Signature[0] ^= 1
			refuse(bad, at)
			refuse(record, start)
			switch change {
			case "location":
				if err := files.Chmod("group", 0710); err != nil { // #nosec G302 -- [0710] Grant group traversal to test rejection of changed approval ancestry.
					t.Fatal(err)
				}
				refuse(record, at)
				if err := files.Chmod("group", 0700); err != nil { // #nosec G302 -- [0700] This mode restores the original ancestor mode to verify that the refused approval transfer stays invalid.
					t.Fatal(err)
				}
				refuse(record, at)
				return
			case "writer":
				if _, err := log.Freeze(at); err != nil {
					t.Fatal(err)
				}
				refuse(record, at)
				return
			case "intervening decision":
				if _, err := s.Propose(t.Context(), a); !errors.Is(err, ErrPending) {
					t.Fatal("unexpected second proposal", err)
				}
				_, later, err := s.Current()
				if err != nil {
					t.Fatal(err)
				}
				refuse(record, later)
				return
			}
			m, err := s.StartMonitor(record, at)
			if err != nil || m.state.binding != binding || m.state.root != s.root {
				t.Fatal("lost original descriptors", err)
			}
			defer func() { _ = m.Close() }()
			refuse(record, at)
			if _, _, err := copySession.Current(); !errors.Is(err, ErrAudit) || copySession.Close() != nil {
				t.Fatal("session retained writer access", err)
			}
			m.state.now = func() time.Time { return now }
			if change == "rollback" {
				now = now.Add(-time.Nanosecond)
				if out, err := m.Poll(t.Context(), head, nil); !errors.Is(err, ErrStale) || out.Complete || out.Scanned {
					t.Fatal("accepted a scan before the approval decision", err)
				}
				return
			}
			captureWrite(t, files, "group/approved/example.conf", []byte("offline change"))
			out, err := m.Poll(t.Context(), head, nil)
			if err != nil || !out.Stale || !out.Complete || len(out.Changes) != 1 || !out.Changes[0].Content {
				t.Fatal("first scan lost intervening drift or startup gap", err)
			}
			if err := unix.Fsetxattr(int(anchor.Fd()), "user.fixture", []byte("new"), 0); err != nil {
				t.Fatal(err)
			}
			if out, err := m.Poll(t.Context(), head, nil); !errors.Is(err, ErrCaptureChanged) || out.Complete || !out.Hints.Invalidated {
				t.Fatal("transfer dropped directory attribute policy", err)
			}
		})
	}
}
