package incident

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/journal"
)

func monitorScanFixture(t *testing.T) (reviewFixture, integrity.Observation, integrity.Observation) {
	t.Helper()
	f := reviewFixture{dir: reviewDirectory(t)}
	root := reviewDirectory(t)
	path := filepath.Join(root.Name(), "private.conf")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	start := replaySegmentFixture(t).Context.Anchor.Cursor
	limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16}
	log, err := journal.CreateSegment(f.dir, reviewSegmentName, start, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	record, cursor := approvedFixture(t, root, log, start)
	m, err := integrity.NewMonitor(root, record, log, cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	match, err := m.Poll(t.Context(), record.Expected, nil)
	if err != nil || !match.Complete || match.ScanOnly {
		t.Fatal("live notification setup failed", err)
	}
	if err := os.WriteFile(path, []byte("updated"), 0600); err != nil {
		t.Fatal(err)
	}
	drift, err := m.Poll(t.Context(), record.Expected, nil)
	if err != nil || !drift.Complete || !drift.Hints.Dirty || len(drift.Changes) != 1 {
		t.Fatal("lost live change", err)
	}
	again, err := m.Reconcile(t.Context(), record.Expected, nil)
	if err != nil || !again.Complete || drift.ObservationSHA256 != again.ObservationSHA256 {
		t.Fatal("expected two comparisons of identical files", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	trust, entries := publishReviewSegment(t, log, start, again.Cursor, limits, 6)
	f.plan.Trust = trust
	f.evidence = IntegrityEvidence{Approval: record}
	ref, err := drift.ComparisonReference()
	if err != nil || ref != entries[4].Ref {
		t.Fatal("acknowledged event disagrees with signed replay", err)
	}
	return f.selectReviewEvent(t, entries[3].Ref, entries[4].Ref), drift, again
}

func TestIncidentUsesAcknowledgedMonitorEvent(t *testing.T) {
	f, drift, again := monitorScanFixture(t)
	p := IntegrityPublication{Directory: f.dir, Name: reviewSegmentName, Plan: f.plan, Evidence: f.evidence}
	frame, err := p.ReviewScan(f.access, drift)
	if err != nil {
		t.Fatal(err)
	}
	f.evidence.Files = drift.PrivateFiles()
	if saved, err := f.review(); err != nil || !bytes.Equal(saved, frame) {
		t.Fatal("live scan and independently replayed frame disagree", err)
	}
	c := newProofExample(t, f)
	verified, err := c.verify()
	if err != nil || !bytes.Equal(verified.Frame, frame) || !verified.Report.Redacted {
		t.Fatal("redacted proof did not reproduce the scan explanation", err)
	}
	deny := func(p IntegrityPublication, a IntegrityAccess, scan integrity.Observation) {
		t.Helper()
		if raw, err := p.ReviewScan(a, scan); err == nil || raw != nil {
			t.Fatal("released an unrelated or unauthorized comparison")
		}
	}
	deny(p, f.access, again)
	again.Cursor = drift.Cursor
	deny(p, f.access, again)
	deny(p, f.access, integrity.Observation{Complete: true, Head: drift.Head, Cursor: drift.Cursor})
	deny(p, IntegrityAccess{}, drift)
	bad := p
	bad.Evidence.Files = drift.PrivateFiles()
	deny(bad, f.access, drift)
	bad = p
	bad.Plan.Trust.ExpectedNext.Cursor = v5.JournalCursor{}
	deny(bad, f.access, drift)
}
