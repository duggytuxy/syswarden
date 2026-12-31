package integrity

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"syswarden-core/journal"
)

func TestEnrolledApprovalRequiresExactFilesAndPreservesDrift(t *testing.T) {
	files, anchor, chain, scope := enrollChain(t, "approved")
	scope.Paths = []string{"example.conf", "second"}
	const path = "approved/second"
	captureWrite(t, files, path, []byte("reference"))
	p := inspectPolicy(t, files, chain, scope)
	root, err := files.Open("approved")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	// Establish the synthetic reference before the review begins.
	_, expected, err := capture(t.Context(), root, scope.Paths, scope.Root)
	if err != nil {
		t.Fatal(err)
	}
	for _, rows := range [][]File{{}, expected[:1], {expected[1], expected[0]}, {expected[0], {Path: "second"}}} {
		p.ApprovalFiles = rows
		if p.admit(scope) != ErrCaptureScope {
			t.Fatal("accepted incomplete or unordered reference")
		}
	}
	p.ApprovalFiles = slices.Clone(expected)
	if raw, err := json.Marshal(p); err != nil || string(raw) != "{}" {
		t.Fatal("disclosed the independent selection", err)
	}
	start := auditFixtureCursor()
	log := auditFixtureSegment(t, start, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16})
	auth := authorityFor(scope, time.Now().UTC())
	before, err := InitialHead(scope)
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.NewSession(anchor, auth, before, log, start)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	captureWrite(t, files, path, []byte("different"))
	p.ApprovalFiles[1].SHA256 = fingerprint([]byte("different"))
	if doc, err := s.Propose(t.Context(), auth); !errors.Is(err, ErrChanged) || doc != nil {
		t.Fatal("used the caller's revised reference", err)
	}
	if head, cursor, err := s.Current(); err != nil || head != before || cursor.NextSequence != start.NextSequence+1 {
		t.Fatal("failed to record the refusal against the original head", err)
	}
	captureWrite(t, files, path, []byte("reference"))
	doc, sig := signedBoundProposal(t, s, auth)
	if err := files.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if head, err := s.Approve(t.Context(), doc, sig, auth); !errors.Is(err, ErrChanged) || head != (Head{}) {
		t.Fatal("approved a different mode", err)
	}
	if err := files.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	doc, sig = signedBoundProposal(t, s, auth)
	head, err := s.Approve(t.Context(), doc, sig, auth)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := s.Current()
	if err != nil {
		t.Fatal(err)
	}
	record := BaselineRecord{Document: doc, Signature: sig, Authority: auth, Before: before, Expected: head}
	if m, err := p.NewMonitor(anchor, record, log, cursor); !errors.Is(err, ErrApproval) || m.state != nil {
		t.Fatal("monitor accepted another reference", err)
	}
	m, err := s.StartMonitor(record, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	captureWrite(t, files, path, []byte("different"))
	out, err := m.Reconcile(t.Context(), head, nil)
	if err != nil || !out.Complete || !slices.Equal(out.Changes, []Change{{Index: 1, Content: true}}) {
		t.Fatal("a later change disappeared from monitoring", err)
	}
}

func TestRestartRechecksApprovalFilesBeforeRotation(t *testing.T) {
	f := retainedReplacementUntil(t, 3, time.Minute)
	p := f.restartPlan()
	rows := f.last.Comparisons[0].Files
	for _, late := range []bool{false, true} {
		f.policy.ApprovalFiles = slices.Clone(rows)
		change := func() { f.policy.ApprovalFiles[0].XAttrsSHA256 = fingerprint([]byte("different")) }
		plan := p
		if late {
			plan.Resolve = func(ctx context.Context) (Head, Authority, error) {
				change()
				return p.Resolve(ctx)
			}
		} else {
			change()
		}
		m, writer, err := f.policy.RestartMonitor(t.Context(), f.parent, f.directory, f.custody, plan)
		if !errors.Is(err, ErrApproval) || m.state != nil || writer != nil {
			t.Fatal("disputed approval released a monitor", err)
		}
		capacity, err := journal.InspectRotationCapacity(f.directory, plan.Limits)
		if err != nil || capacity.Segments != 2 || capacity.RecoveryRequired {
			t.Fatal("reference mismatch consumed a new writer", err)
		}
	}
	f.policy.ApprovalFiles = slices.Clone(rows)
	captureWrite(t, f.files, "group/settings/approved/example.conf", []byte("changed while stopped"))
	run := f.restartWithPlan(t, p)
	run.now = p.Replacement.Approval.Authority.Until
	if out := run.scan(t, nil); !out.Complete || !slices.Equal(out.Changes, []Change{{Content: true}}) {
		t.Fatal("restart suppressed observed drift")
	}
}
