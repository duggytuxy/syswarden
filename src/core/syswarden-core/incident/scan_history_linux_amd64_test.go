package incident

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/journal"
)

// Keep the approval, an interrupted retry and an interrupted tail in
// one private publication. The selected drift precedes the final attempt.
func incidentScanFixture(t *testing.T) (reviewFixture, integrity.ScanHistory, integrity.ScanHistory) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	f := reviewFixture{dir: reviewDirectory(t)}
	parent := reviewDirectory(t)
	files := fixtureRoot(t, parent)
	must(files.Mkdir("approved", 0700))
	must(files.WriteFile("approved/private.conf", []byte("before"), 0600))
	root, err := files.Open("approved")
	must(err)
	rootID, err := integrity.InspectRoot(root)
	must(err)
	must(root.Close())
	parentID, err := integrity.InspectRoot(parent)
	must(err)

	anchor := replaySegmentFixture(t).Context.Anchor
	log, err := journal.CreateSegment(f.dir, reviewSegmentName, anchor.Cursor, journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16})
	must(err)
	defer func() { _ = log.Close() }()
	scope := integrity.Scope{Identity: anchor.Cursor.Identity, RootID: "root.fixture", Root: rootID, Paths: []string{"private.conf"}}
	before, err := integrity.InitialHead(scope)
	must(err)
	key, signer, err := ed25519.GenerateKey(nil)
	must(err)
	now := time.Now().UTC()
	a := integrity.Authority{Scope: scope, OperatorID: "operator.fixture", KeyID: "key.fixture", PublicKey: key,
		FirstGeneration: 1, LastGeneration: 1, From: now.Add(-time.Hour), Until: now.Add(time.Hour)}
	location := integrity.Location{Parent: parentID, Name: "approved", RootID: scope.RootID}
	session, err := integrity.NewBoundSession(parent, location, a, before, log, anchor.Cursor)
	must(err)
	defer func() { _ = session.Close() }()
	doc, err := session.Propose(t.Context(), a)
	must(err)
	msg, err := integrity.SigningMessage(doc)
	must(err)
	sig := ed25519.Sign(signer, msg)
	head, err := session.Approve(t.Context(), doc, sig, a)
	must(err)
	_, start, err := session.Current()
	must(err)
	record := integrity.BaselineRecord{Document: doc, Signature: sig, Authority: a, Before: before, Expected: head}
	m, err := session.StartMonitor(record, start)
	must(err)
	defer func() { _ = m.Close() }()
	first, err := m.Poll(t.Context(), head, nil)
	must(err)
	if !first.Complete || first.ScanOnly || !first.Stale {
		t.Fatal("expected a startup comparison with notifications")
	}
	interrupt := func() integrity.Observation {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		gap, err := m.Reconcile(ctx, head, nil)
		if !errors.Is(err, context.Canceled) || gap.Complete {
			t.Fatal("expected an acknowledged interruption", err)
		}
		return gap
	}
	gap := interrupt()
	must(files.WriteFile("approved/private.conf", []byte("after"), 0600))
	drift, err := m.Poll(t.Context(), head, nil)
	must(err)
	if len(drift.Changes) != 1 || !drift.Changes[0].Content {
		t.Fatal("retry missed a content change")
	}
	tail := interrupt()
	must(m.Close())
	scans := []integrity.Observation{first, gap, drift, tail}
	history, err := integrity.CollectScans(head, start, tail.Cursor, scans)
	must(err)
	suffix, err := integrity.CollectScans(head, first.Cursor, tail.Cursor, scans[1:])
	must(err)
	trust, entries := sealGeneration(t, log, anchor, tail.Cursor)
	if len(entries) != 7 {
		t.Fatal("unexpected signed history")
	}
	f.plan.Trust = trust
	f.evidence.Approval = record
	return f.selectReviewEvent(t, entries[3].Ref, entries[5].Ref), history, suffix
}

func TestIncidentReviewIncludesEveryAcknowledgedScan(t *testing.T) {
	f, history, suffix := incidentScanFixture(t)
	p := IntegrityPublication{Directory: f.dir, Name: reviewSegmentName, Plan: f.plan, Evidence: f.evidence}
	access := IntegrityScanAccess{Review: f.access, AllowScanAudit: true}
	got, err := p.ReviewScanHistory(access, history)
	if err != nil || !slices.Equal(got.Scans, []integrity.ScanReport{
		{Sequence: 4, Complete: true, Stale: true}, {Sequence: 5}, {Sequence: 6, Complete: true}, {Sequence: 7},
	}) {
		t.Fatal("lost a signed comparison or interruption", err)
	}
	id := p.Plan.Trust.Source.Anchor.Cursor.Identity
	want, err := v5.EncodeIntegrityReview(v5.IntegrityReview{
		IncidentSHA256:  reviewDigest("incident", id.ClusterID, id.NodeID, id.Epoch, p.Plan.Expected[0].IncidentID),
		SelectionSHA256: f.access.SelectionSHA256, Sequence: 6, Manager: "unknown",
		Files: 1, Changed: 1, Content: 1, Stale: 1, Incomplete: 2,
		Supporting: 1, Contradicting: 1, Hypotheses: 1, Unresolved: 2, MissingClaims: 1, MissingSources: 1,
	})
	if err != nil || !bytes.Equal(got.Frame, want) {
		t.Fatal("lost the incident explanation", err)
	}
	if raw, err := json.Marshal(got); err != nil || string(raw) != "{}" {
		t.Fatal("serialized a private review", err)
	}
	f.evidence.Files, _, err = history.Comparison(f.plan.Event)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := f.review(); err != nil || !bytes.Equal(raw, got.Frame) {
		t.Fatal("history changed the private incident projection", err)
	}
	deny := func(p IntegrityPublication, a IntegrityScanAccess, h integrity.ScanHistory) {
		t.Helper()
		if out, err := p.ReviewScanHistory(a, h); err == nil || out.Frame != nil || out.Scans != nil {
			t.Fatal("released a partial or unauthorized review")
		}
	}
	deny(p, IntegrityScanAccess{Review: f.access}, history)
	deny(p, IntegrityScanAccess{AllowScanAudit: true}, history)
	deny(p, access, integrity.ScanHistory{})
	deny(p, access, suffix)
	other := p
	other.Evidence.Files = f.evidence.Files
	deny(other, access, history)
	other = p
	other.Plan.Trust.ExpectedNext.Cursor.NextSequence--
	deny(other, access, history)
	other = p
	other.Plan.Event.SHA256 = proofSHA256(nil)
	deny(other, access, history)
}
