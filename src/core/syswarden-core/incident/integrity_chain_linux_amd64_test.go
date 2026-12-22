package incident

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"syswarden-core/integrity"
	"syswarden-core/journal"
)

func TestIntegrityLocationAncestorReview(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	anchor := reviewDirectory(t)
	files, err := os.OpenRoot(anchor.Name())
	must(err)
	defer func() { _ = files.Close() }()
	must(files.Mkdir("private-group", 0700))
	must(files.Mkdir("private-group/approved", 0700))
	must(files.WriteFile("private-group/approved/example.conf", []byte("original"), 0600))
	identity := func(name string) integrity.Root {
		t.Helper()
		dir, err := files.Open(name)
		must(err)
		id, err := integrity.InspectRoot(dir)
		must(dir.Close())
		must(err)
		return id
	}
	start := replaySegmentFixture(t).Context.Anchor.Cursor
	scope := integrity.Scope{Identity: start.Identity, RootID: "root.fixture",
		Root: identity("private-group/approved"), Paths: []string{"example.conf"}}
	chain := integrity.LocationChain{
		{Parent: identity("."), Name: "private-group", RootID: scope.RootID},
		{Parent: identity("private-group"), Name: "approved", RootID: scope.RootID},
	}
	f := reviewFixture{dir: reviewDirectory(t)}
	limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 9}
	log, err := journal.CreateSegment(f.dir, reviewSegmentName, start, limits)
	must(err)
	defer func() { _ = log.Close() }()
	key, signer, err := ed25519.GenerateKey(nil)
	must(err)
	now := time.Now().UTC()
	auth := integrity.Authority{Scope: scope, OperatorID: "operator.fixture", KeyID: "key.fixture", PublicKey: key,
		FirstGeneration: 1, LastGeneration: 1, From: now.Add(-time.Hour), Until: now.Add(time.Hour)}
	before, err := integrity.InitialHead(scope)
	must(err)
	session, err := integrity.NewChainedSession(anchor, chain, auth, before, log, start)
	must(err)
	defer func() { _ = session.Close() }()
	doc, err := session.Propose(t.Context(), auth)
	must(err)
	msg, err := integrity.SigningMessage(doc)
	must(err)
	sig := ed25519.Sign(signer, msg)
	head, err := session.Approve(t.Context(), doc, sig, auth)
	must(err)
	must(session.Close())
	_, cursor, err := session.Current()
	must(err)
	record := integrity.BaselineRecord{Document: doc, Signature: sig, Authority: auth, Before: before, Expected: head}
	m, err := integrity.NewChainedMonitor(anchor, chain, record, log, cursor)
	must(err)
	defer func() { _ = m.Close() }()
	first, err := m.Poll(t.Context(), head, nil)
	must(err)
	if !first.Complete || first.ScanOnly || !first.Stale || len(first.Changes) != 0 {
		t.Fatal("expected a matching first comparison")
	}

	// Change the parent without changing the address or identity of the
	// approved root. The root's watches cannot establish parent continuity.
	must(files.Rename("private-group", "retained"))
	must(files.Mkdir("private-group", 0700))
	must(files.Rename("retained/approved", "private-group/approved"))
	if identity("private-group/approved") != scope.Root {
		t.Fatal("fixture changed the approved directory")
	}
	loss, err := m.Poll(t.Context(), head, nil)
	if !errors.Is(err, integrity.ErrCaptureChanged) || errors.Is(err, integrity.ErrAudit) ||
		loss.Complete || loss.PrivateFiles() != nil || loss.Cursor.NextSequence != 8 {
		t.Fatal("ancestor loss did not preserve the three required reports", err)
	}
	must(m.Close())
	if bad, err := integrity.NewChainedMonitor(anchor, chain, record, log, loss.Cursor); err != integrity.ErrCaptureScope || bad.Close() != nil {
		t.Fatal("a replacement inherited authorization", err)
	}
	must(files.Rename("private-group/approved", "retained/approved"))
	must(files.Rename("private-group", "replacement"))
	must(files.Rename("retained", "private-group"))
	must(files.WriteFile("private-group/approved/example.conf", []byte("modified"), 0600))
	restarted, err := integrity.NewChainedMonitor(anchor, chain, record, log, loss.Cursor)
	must(err)
	defer func() { _ = restarted.Close() }()
	last, err := restarted.Reconcile(t.Context(), head, nil)
	must(err)
	must(restarted.Close())
	if !last.Stale || !last.Complete || !slices.Equal(last.Changes, []integrity.Change{{Content: true}}) {
		t.Fatal("recovered comparison lost drift or restart gap")
	}

	trust, entries := publishReviewSegment(t, log, start, last.Cursor, limits, 9)
	f.plan.Trust = trust
	f.evidence = IntegrityEvidence{Approval: record, Files: first.PrivateFiles()}
	initial := newProofExample(t, f.selectReviewEvent(t, entries[1].Ref, entries[3].Ref))
	f.evidence.Files = last.PrivateFiles()
	final := newProofExample(t, f.selectReviewEvent(t, entries[3].Ref, entries[8].Ref))
	for _, private := range [][]byte{[]byte("private-group"), []byte("example.conf")} {
		for _, entry := range entries {
			if bytes.Contains(entry.payload, private) {
				t.Fatal("location leaked into journal")
			}
		}
		if bytes.Contains(initial.wire, private) || bytes.Contains(final.wire, private) {
			t.Fatal("location leaked into redacted proof")
		}
	}
	points, grant := historySelection(initial, final)
	grant.AllowTimeline = true
	resolve := func() (IntegrityHistoryGrant, error) { return grant, nil }
	got, err := ReviewIntegrityHistory(points, resolve)
	must(err)
	want := []IntegritySignal{{5, "fim_stale", true}, {6, "fim_invalidated", true}, {7, "fim_incomplete", true}, {8, "fim_stale", true}}
	if len(got.Timeline) != 1 || got.Timeline[0].After != 4 || got.Timeline[0].Before != 9 || got.Timeline[0].Omitted != 0 ||
		!slices.Equal(got.Timeline[0].Signals, want) ||
		!slices.Equal(got.Between, []IntegritySignals{{Stale: 2, Invalidated: 1, Incomplete: 1}}) ||
		len(got.Reviews) != 2 || got.Reviews[0].Changed != 0 || got.Reviews[1].Content != 1 ||
		got.Reviews[1].MissingSources != 1 || got.Reviews[1].Contradicting != 1 || got.Reviews[1].Manager != "unknown" {
		t.Fatal("historical comparison lost the interruption or inferred attribution")
	}

	points[1].Publication.Evidence.Files = first.PrivateFiles()
	if got, err := ReviewIntegrityHistory(points, resolve); err != ErrIntegrityRead || !reflect.DeepEqual(got, IntegrityHistory{}) {
		t.Fatal("substituted pre-loss rows yielded a partial review", err)
	}
}
