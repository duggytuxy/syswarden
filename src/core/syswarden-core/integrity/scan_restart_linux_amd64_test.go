package integrity

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/observation"
)

func signedRestart(t *testing.T, run *monitorFixture, plan MonitorRestart, end v5.JournalCursor) AuditPublication {
	t.Helper()
	trust := plan.History[len(plan.History)-1].Trust
	return publishAuditWithTrust(t, run, v5.JournalCheckpointContext{
		Anchor: trust.ExpectedNext, Authority: trust.Source.Authority,
	}, end, nil, replacementKey(0x41))
}

func TestRestartReceiptsRequireSignedContinuation(t *testing.T) {
	f := retainedReplacementUntil(t, 3, time.Minute)
	previous := f.review(t)
	plan := f.restartPlan()
	start := plan.Replacement.Segment.Trust.ExpectedNext.Cursor
	run := f.restartWithPlan(t, plan)
	run.now = previous.RestartPosition().notBefore.Add(time.Second)
	match := run.scan(t, nil)
	captureWrite(t, f.files, "group/settings/approved/example.conf", []byte("offline change"))
	run.hints(t, Hints{}, nil)
	run.now = match.NextScan
	drift := run.scan(t, nil)
	if len(drift.Changes) != 1 || !drift.Changes[0].Content {
		t.Fatal("missed the scheduled change")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := run.m.Reconcile(ctx, plan.Current, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete {
		t.Fatal("missing terminal interruption", err)
	}
	h, err := CollectScans(plan.Current, start, gap.Cursor, []Observation{match, drift, gap})
	if err != nil {
		t.Fatal(err)
	}
	pub := signedRestart(t, run, plan, gap.Cursor)
	review, err := h.VerifyRestart(previous, pub)
	want := []ScanReport{
		{Sequence: match.Cursor.NextSequence - 1, Complete: true, Stale: true},
		{Sequence: drift.Cursor.NextSequence - 1, Complete: true},
		{Sequence: gap.Cursor.NextSequence - 1},
	}
	if err != nil || !slices.Equal(review.Reports(), want) {
		t.Fatal("incorrect signed restart review", err)
	}
	clear(review.Reports())
	if !slices.Equal(review.Reports(), want) {
		t.Fatal("edited reports changed private review")
	}
	deny := func(history ScanHistory, prior ReplacementAudit, next AuditPublication) {
		t.Helper()
		got, err := history.VerifyRestart(prior, next)
		if err == nil || got.Reports() != nil || got.history.scans != nil {
			t.Fatal("disputed continuation released a partial report")
		}
	}
	short, err := CollectScans(plan.Current, start, drift.Cursor, []Observation{match, drift})
	if err != nil {
		t.Fatal(err)
	}
	deny(short, previous, pub)
	deny(h, ReplacementAudit{}, pub)
	for _, change := range []func(*AuditPublication){
		func(p *AuditPublication) { p.Approval = plan.Previous.Approval },
		func(p *AuditPublication) { p.Comparisons = []AuditComparison{retainedComparison(drift, nil)} },
		func(p *AuditPublication) { p.Trust.Source.Anchor.NextSequence++ },
		func(p *AuditPublication) { p.Trust.ExpectedNext.Cursor = drift.Cursor },
		func(p *AuditPublication) { p.Window.Data = p.Window.Data[:len(p.Window.Data)-1] },
		func(p *AuditPublication) { p.Window.Signature = nil },
		func(p *AuditPublication) { p.Approval.Signature = nil },
	} {
		bad := pub
		change(&bad)
		deny(h, previous, bad)
	}
	// A separately valid signing key rotation must go through the full
	// retained review to establish role separation across generations.
	rotated := pub
	cp, err := v5.DecodeJournalCheckpoint(pub.Window.Checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	key := replacementKey(0x43)
	rotated.Trust.Source.Authority.PublicKey = key.Public().(ed25519.PublicKey)
	rotated.Window.Checkpoint, rotated.Window.Signature = signAuditCheckpoint(t, cp, key)
	_, next, err := v5.ReadAuthenticatedJournalSegment(rotated.Window.Data, rotated.Window.Checkpoint,
		rotated.Window.Signature, rotated.Trust.Source, rotated.Trust.MaxBytes, rotated.Trust.MaxFrames)
	if err != nil || next.Cursor != gap.Cursor {
		t.Fatal("invalid signing key rotation control", err)
	}
	rotated.Trust.ExpectedNext = next
	deny(h, previous, rotated)
	full := previous
	full.replacement.Scans = make([]ScanReport, MaxAuditScans-2)
	deny(h, full, pub)
	late := previous
	late.restart.notBefore = run.now.Add(time.Second)
	deny(h, late, pub)
}

func TestRestartCoverageRetainsEarlierQueueLoss(t *testing.T) {
	f := retainedReplacementUntil(t, 4, time.Minute)
	plan := f.restartPlan()
	prior := f.review(t)
	old := f.restartWithPlan(t, plan)
	old.now = prior.RestartPosition().notBefore.Add(time.Second)
	first := old.scan(t, nil)
	// Exceed the bounded native drain using unselected sibling entries.
	const dir = "group/settings/approved/"
	captureWrite(t, f.files, dir+"other", []byte("noise"))
	for range 300 {
		if f.files.Rename(dir+"other", dir+"noise") != nil || f.files.Rename(dir+"noise", dir+"other") != nil {
			t.Fatal("could not exercise the bounded drain")
		}
	}
	loss := old.scan(t, nil)
	if !loss.Hints.Overflow || loss.ScanOnly {
		t.Fatal("lost the queue interruption")
	}
	f.commitRestart(t, &plan, old, loss.Cursor, retainedComparison(first, nil), retainedComparison(loss, nil))
	before := f.readHistory(t, plan)
	run := f.restartWithPlan(t, plan)
	run.now = old.now.Add(time.Second)
	match := run.scan(t, nil)
	run.now = match.NextScan
	missing := run.scan(t, nil)
	run.now = missing.NextScan
	last := run.scan(t, nil)
	h, err := CollectScans(plan.Current, loss.Cursor, last.Cursor, []Observation{match, missing, last})
	if err != nil {
		t.Fatal(err)
	}
	pub := signedRestart(t, run, plan, last.Cursor)
	if _, err := h.VerifyRestart(prior, pub); err == nil {
		t.Fatal("skipped the publication containing queue loss")
	}
	verified, err := h.VerifyRestart(before, pub)
	if err != nil {
		t.Fatal(err)
	}
	native := observation.NativeSources{
		Logs: observation.NativeObserved, Audit: observation.NativeUnavailable, Filtering: observation.NativeObserved,
		Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
	}
	local := func(o Observation) observation.LocalAssessment {
		return observation.LocalAssessment{Identity: o.Cursor.Identity, ObservedAt: o.Finished.Unix(),
			Assessment: observation.Assess(observation.Request{}, native)}
	}
	inputs := []ScanAssessment{
		{Start: loss.Cursor, End: match.Cursor, Local: local(match)},
		{Start: match.Cursor, End: missing.Cursor},
		{Start: missing.Cursor, End: last.Cursor, Local: local(last)},
	}
	if rows, ok := h.FileCoverage(inputs); !ok || rows[2].Native.Notifications != observation.NativeObserved {
		t.Fatal("the current publication unexpectedly reported new queue loss")
	}
	degraded := native
	degraded.Notifications, degraded.Reconciliation = observation.NativeDegraded, observation.NativeDegraded
	want := observation.LocalCoverage{Disposition: observation.NotRequested, ReducedCoverage: true, Native: degraded}
	if rows, ok := verified.FileCoverage(inputs); !ok || !slices.Equal(rows, []observation.LocalCoverage{
		want, {Missing: true, ReducedCoverage: true}, want,
	}) {
		t.Fatal("restart erased earlier loss or invented a missing assessment")
	}
	inputs[2].Local.ObservedAt--
	if rows, ok := verified.FileCoverage(inputs); ok || rows != nil {
		t.Fatal("stale assessment released partial coverage")
	}
}
