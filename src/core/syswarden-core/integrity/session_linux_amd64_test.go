package integrity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

type approvalFixture struct {
	files   *os.Root
	dir     *os.File
	log     *journal.Segment
	auth    Authority
	before  Head
	session Session
	now     time.Time
}

func newApproval(t *testing.T, frames int) *approvalFixture {
	t.Helper()
	start := auditFixtureCursor()
	log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: frames})
	return approvalWithLog(t, log)
}

func approvalWithLog(t *testing.T, log *journal.Segment) *approvalFixture {
	t.Helper()
	start := auditFixtureCursor()
	r, dir := captureFixture(t)
	captureWrite(t, r, "monitored.conf", []byte("synthetic-original"))
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := authorityFor(Scope{Identity: start.Identity, RootID: "root.fixture", Root: captureFixtureIdentity(t, dir), Paths: []string{"monitored.conf"}}, now)
	before, err := InitialHead(a.Scope)
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewSession(a, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	session.state.now = func() time.Time { return now }
	return &approvalFixture{r, dir, log, a, before, session, now}
}

func (f *approvalFixture) proposal(t *testing.T) ([]byte, []byte) {
	t.Helper()
	doc, err := f.session.Propose(t.Context(), f.dir, f.auth)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := SigningMessage(doc)
	if err != nil {
		t.Fatal(err)
	}
	return doc, ed25519.Sign(fixtureKey(), msg)
}

func (f *approvalFixture) observations(t *testing.T, want ...string) []contracts.Event {
	t.Helper()
	snap, err := f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	scan, err := contracts.ReadEventJournalSegment(snap.Data, contracts.JournalReadContext{
		Start: auditFixtureCursor(), MaxBytes: contracts.MaxJournalScanBytes, MaxFrames: contracts.MaxJournalScanFrames,
	}, snap.End)
	if err != nil || len(scan.Records) != len(want) {
		t.Fatalf("expected %d audit events, got %d: %v", len(want), len(scan.Records), err)
	}
	for _, hidden := range []string{"monitored.conf", "synthetic-original", f.auth.OperatorID, f.auth.KeyID, f.auth.Scope.RootID} {
		if bytes.Contains(snap.Data, []byte(hidden)) {
			t.Fatal("sensitive review data entered the journal")
		}
	}
	events := make([]contracts.Event, len(want))
	for i, expected := range want {
		e, err := contracts.DecodeEvent(scan.Records[i].Payload)
		if err != nil || e.ObservationCode.Value != expected || e.Context.Attribution.State != contracts.Unavailable {
			t.Fatalf("unexpected observation at %d: %s %v", i, e.ObservationCode.Value, err)
		}
		events[i] = e
	}
	return events
}

func TestIntegritySessionCreateAndReplace(t *testing.T) {
	f := newApproval(t, 12)
	doc, sig := f.proposal(t)
	if head, _, err := f.session.Current(); err != nil || head != f.before {
		t.Fatal("proposal created trust", err)
	}
	first, err := f.session.Approve(t.Context(), f.dir, doc, sig, f.auth)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := VerifyBaseline(doc, sig, f.auth, f.before, first)
	if err != nil || first.Generation != 1 || approved.Operation != "create" || approved.Files[0].SHA256 != fingerprint([]byte("synthetic-original")) {
		t.Fatal("creation did not bind the exact observation", err)
	}
	if out, err := f.session.Propose(t.Context(), f.dir, f.auth); out != nil || !errors.Is(err, ErrPending) {
		t.Fatal("session allowed uncommitted successor")
	}
	head, cursor, err := f.session.Current()
	if err != nil || head != first {
		t.Fatal("incorrect accepted state", err)
	}
	// Simulate separately retained trusted state. Changes including those made
	// by a package must get a fresh operator signature before replacement.
	captureWrite(t, f.files, "monitored.conf", []byte("synthetic-package-change"))
	other, err := NewSession(f.auth, first, f.log, cursor)
	if err != nil {
		t.Fatal(err)
	}
	f.session = other
	f.session.state.now = func() time.Time { return f.now.Add(time.Second) }
	doc2, sig2 := f.proposal(t)
	if got, err := f.session.Approve(t.Context(), f.dir, doc2, sig, f.auth); got != (Head{}) || !errors.Is(err, ErrApproval) {
		t.Fatal("old signature authorized a replacement", err)
	}
	if got, err := f.session.Approve(t.Context(), f.dir, doc2, sig2, f.auth); got != (Head{}) || !errors.Is(err, ErrPending) {
		t.Fatal("refused proposal retained approval authority", err)
	}
	newDoc, newSig := f.proposal(t)
	if bytes.Equal(doc2, newDoc) {
		t.Fatal("challenge was reused")
	}
	second, err := f.session.Approve(t.Context(), f.dir, newDoc, newSig, f.auth)
	if err != nil {
		t.Fatal(err)
	}
	replaced, err := VerifyBaseline(newDoc, newSig, f.auth, first, second)
	if err != nil || second.Generation != 2 || replaced.Operation != "replace" || replaced.PreviousSHA256 != first.RecordSHA256 ||
		replaced.Files[0].SHA256 == approved.Files[0].SHA256 {
		t.Fatal("replacement lost lineage", err)
	}
	if _, err = VerifyBaseline(doc, sig, f.auth, f.before, second); !errors.Is(err, ErrHistory) {
		t.Fatal("rollback accepted")
	}
	if _, err = VerifyBaseline(doc, sig, f.auth, f.before, first); err != nil {
		t.Fatal("historical record changed", err)
	}
	events := f.observations(t, "baseline_proposed", "baseline_approved", "baseline_ambiguous", "baseline_proposed", "baseline_rejected", "baseline_ambiguous", "baseline_proposed", "baseline_approved")
	if events[0].EvidenceRef.Value != fingerprint(doc) || events[1].EvidenceRef.Value != first.RecordSHA256 || events[7].EvidenceRef.Value != second.RecordSHA256 {
		t.Fatal("journal references do not identify the exact proposal and signed records")
	}
}

func TestIntegritySessionRefusesChangedFiles(t *testing.T) {
	for _, kind := range []string{"bytes", "replacement", "permissions", "attribute", "missing", "symlink", "root", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			f := newApproval(t, 4)
			doc, sig := f.proposal(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := "baseline_changed"
			var err error
			switch kind {
			case "bytes":
				captureWrite(t, f.files, "monitored.conf", []byte("synthetic-modified"))
			case "replacement":
				captureWrite(t, f.files, "alternate", []byte("synthetic-original"))
				err = f.files.Rename("alternate", "monitored.conf")
			case "permissions":
				err = f.files.Chmod("monitored.conf", 0400)
			case "attribute":
				file, e := f.files.Open("monitored.conf")
				if e != nil {
					t.Fatal(e)
				}
				err = unix.Fsetxattr(int(file.Fd()), "user.fixture", []byte("changed"), 0)
				err = errors.Join(err, file.Close())
			case "missing", "symlink":
				want = "baseline_unavailable"
				err = f.files.Rename("monitored.conf", "preserved")
				if err == nil && kind == "symlink" {
					err = f.files.Symlink("preserved", "monitored.conf")
				}
			case "root":
				want = "baseline_ambiguous"
				_, f.dir = captureFixture(t)
			case "cancelled":
				want = "baseline_unavailable"
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			if head, err := f.session.Approve(ctx, f.dir, doc, sig, f.auth); err == nil || head != (Head{}) {
				t.Fatal("reviewed and live state diverged")
			}
			if head, _, err := f.session.Current(); err != nil || head != f.before {
				t.Fatal("refusal changed head", err)
			}
			f.observations(t, "baseline_proposed", want)
		})
	}
}

func TestIntegritySessionFreshAuthorityAndChallenge(t *testing.T) {
	for _, kind := range []string{"revoked", "key", "operator", "paths", "generation", "changed-doc", "unsigned", "ambiguous", "restart"} {
		t.Run(kind, func(t *testing.T) {
			f := newApproval(t, 6)
			doc, sig := f.proposal(t)
			current := f.auth
			want := "baseline_rejected"
			switch kind {
			case "revoked":
				current.Until = f.now
			case "key":
				current.PublicKey = bytes.Clone(f.auth.PublicKey)
				current.PublicKey[2] ^= 1
			case "operator":
				current.OperatorID = "untrusted"
			case "paths":
				current.Scope.Paths = []string{"another"}
			case "generation":
				current.FirstGeneration = 2
			case "changed-doc":
				doc[len(doc)-1] ^= 1
				want = "baseline_ambiguous"
			case "unsigned":
				sig = nil
			case "ambiguous":
				if got, err := f.session.Propose(t.Context(), f.dir, current); got != nil || !errors.Is(err, ErrPending) {
					t.Fatal("duplicate proposal accepted")
				}
				f.observations(t, "baseline_proposed", "baseline_ambiguous")
				return
			case "restart":
				_, cursor, err := f.session.Current()
				if err != nil {
					t.Fatal(err)
				}
				f.session, err = NewSession(current, f.before, f.log, cursor)
				if err != nil {
					t.Fatal(err)
				}
				want = "baseline_ambiguous"
			}
			got, err := f.session.Approve(t.Context(), f.dir, doc, sig, current)
			if err == nil || got != (Head{}) {
				t.Fatal("unapproved request advanced the head")
			}
			f.observations(t, "baseline_proposed", want)
		})
	}
}

func TestIntegritySessionRevocationBeforeCapture(t *testing.T) {
	f := newApproval(t, 4)
	original := f.auth
	original.Scope.Paths = slices.Clone(f.auth.Scope.Paths)
	original.PublicKey = bytes.Clone(f.auth.PublicKey)
	f.auth.PublicKey[0] ^= 1
	f.auth.Scope.Paths[0] = "other"
	if doc, err := f.session.Propose(t.Context(), nil, f.auth); doc != nil || !errors.Is(err, ErrHistory) {
		t.Fatal("scope change reached capture", err)
	}
	if _, err := f.session.Propose(t.Context(), f.dir, original); err != nil {
		t.Fatal("caller mutated the enrolled authority", err)
	}
	f.observations(t, "baseline_rejected", "baseline_proposed")
}

func TestIntegritySessionDecisionInstant(t *testing.T) {
	for _, kind := range []string{"exclusive-end", "last-instant", "clock-regression", "elapsed", "validity-cap"} {
		t.Run(kind, func(t *testing.T) {
			f := newApproval(t, 4)
			end := f.now.Add(ApprovalLifetime)
			if kind == "validity-cap" {
				end = f.now.Add(time.Minute)
				f.auth.Until = end
			}
			doc, sig := f.proposal(t)
			statement, err := DecodeStatement(doc)
			if err != nil || statement.ExpiresAt != end.Format(time.RFC3339Nano) {
				t.Fatal("validity bound", err)
			}
			instant := end
			switch kind {
			case "last-instant":
				instant = end.Add(-time.Nanosecond)
			case "clock-regression":
				instant = f.now.Add(-time.Nanosecond)
			case "elapsed":
				f.session.state.deadline = f.now
				instant = f.now.Add(time.Second)
			}
			calls := 0
			f.session.state.now = func() time.Time {
				calls++
				if calls == 1 {
					return f.now
				}
				if calls == 2 {
					return instant
				}
				return end
			}
			head, err := f.session.Approve(t.Context(), f.dir, doc, sig, f.auth)
			if kind == "last-instant" {
				if err != nil || head.Generation != 1 || calls != 2 {
					t.Fatal("decision was retimed", err)
				}
				events := f.observations(t, "baseline_proposed", "baseline_approved")
				if events[1].ReceivedAt != instant.Format(time.RFC3339Nano) {
					t.Fatal("decision and event have different timestamps")
				}
			} else {
				if !errors.Is(err, ErrExpired) || head != (Head{}) {
					t.Fatal("accepted outside approval interval", err)
				}
				f.observations(t, "baseline_proposed", "baseline_expired")
			}
		})
	}
}

func TestIntegritySessionAuditFailure(t *testing.T) {
	for _, kind := range []string{"capacity", "conflict", "rejection", "closed"} {
		t.Run(kind, func(t *testing.T) {
			f := newApproval(t, 1)
			doc, sig := f.proposal(t)
			want := journal.ErrFull
			switch kind {
			case "conflict":
				want = journal.ErrConflict
				f.session.state.cursor = auditFixtureCursor()
			case "rejection":
				sig = nil
			case "closed":
				want = journal.ErrClosed
				if err := f.log.Close(); err != nil {
					t.Fatal(err)
				}
			}
			got, err := f.session.Approve(t.Context(), f.dir, doc, sig, f.auth)
			if got != (Head{}) || !errors.Is(err, ErrAudit) || !errors.Is(err, want) {
				t.Fatal("audit failure returned authority or lost error", err)
			}
			if kind == "rejection" && !errors.Is(err, ErrApproval) {
				t.Fatal("audit failure masked refusal")
			}
			if head, cursor, err := f.session.Current(); head != (Head{}) || cursor != (contracts.JournalCursor{}) || !errors.Is(err, ErrAudit) {
				t.Fatal("released uncertain continuity")
			}
			if out, err := f.session.Propose(t.Context(), f.dir, f.auth); out != nil || !errors.Is(err, ErrAudit) {
				t.Fatal("continued after audit failure")
			}
			if f.log.AppendAccounting().Acknowledged != 1 {
				t.Fatal("unrecorded transition")
			}
		})
	}
}

func TestIntegritySessionSingleAcceptance(t *testing.T) {
	f := newApproval(t, 16)
	doc, sig := f.proposal(t)
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range 8 {
		session := f.session
		wg.Go(func() { _, err := session.Approve(t.Context(), f.dir, doc, sig, f.auth); results <- err })
	}
	wg.Wait()
	close(results)
	count := 0
	for err := range results {
		if err == nil {
			count++
		} else if !errors.Is(err, ErrPending) {
			t.Fatal(err)
		}
	}
	if count != 1 {
		t.Fatal("approval was not single use", count)
	}
	f.observations(t, "baseline_proposed", "baseline_approved", "baseline_ambiguous", "baseline_ambiguous", "baseline_ambiguous", "baseline_ambiguous", "baseline_ambiguous", "baseline_ambiguous", "baseline_ambiguous")
}

func TestIntegritySessionGroupOwnershipChange(t *testing.T) {
	f := newApproval(t, 4)
	doc, sig := f.proposal(t)
	file, err := f.files.Open("monitored.conf")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	var before, after unix.Stat_t
	if err = unix.Fstat(int(file.Fd()), &before); err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		if group == int(before.Gid) {
			continue
		}
		if err = file.Chown(-1, group); err != nil {
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EINVAL) {
				continue
			}
			t.Fatal(err)
		}
		if err = unix.Fstat(int(file.Fd()), &after); err != nil {
			t.Fatal(err)
		}
		if after.Gid == before.Gid || after.Ino != before.Ino || after.Mode != before.Mode || after.Uid != before.Uid {
			t.Fatal("fixture did not isolate group ownership drift")
		}
		if head, err := f.session.Approve(t.Context(), f.dir, doc, sig, f.auth); head != (Head{}) || !errors.Is(err, ErrChanged) {
			t.Fatal("group ownership change was not refused", err)
		}
		f.observations(t, "baseline_proposed", "baseline_changed")
		return
	}
	t.Skip("group ownership fixture needs a second mapped group")
}
