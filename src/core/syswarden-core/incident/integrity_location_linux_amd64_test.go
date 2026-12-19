package incident

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"testing"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/journal"
)

func TestIntegrityLocationReviewAfterRecovery(t *testing.T) {
	for _, result := range []string{"fim_match", "fim_drift"} {
		t.Run(result, func(t *testing.T) {
			reviewLocationRecovery(t, result)
		})
	}
}

func reviewLocationRecovery(t *testing.T, result string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	parent := reviewDirectory(t)
	parentID, err := integrity.InspectRoot(parent)
	must(err)
	files, err := os.OpenRoot(parent.Name())
	must(err)
	defer func() { _ = files.Close() }()
	must(files.Mkdir("approved", 0700))
	must(files.WriteFile("approved/private.conf", []byte("original"), 0600))
	root, err := files.Open("approved")
	must(err)
	defer func() { _ = root.Close() }()

	f := reviewFixture{dir: reviewDirectory(t)}
	start := replaySegmentFixture(t).Context.Anchor.Cursor
	limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16}
	log, err := journal.CreateSegment(f.dir, reviewSegmentName, start, limits)
	must(err)
	defer func() { _ = log.Close() }()
	approved, cursor := approvedFixture(t, root, log, start)
	location := integrity.Location{Parent: parentID, Name: "approved", RootID: approved.Authority.Scope.RootID}
	open := func(at v5.JournalCursor) (integrity.Monitor, integrity.Observation) {
		t.Helper()
		m, err := integrity.NewBoundMonitor(parent, location, approved, log, at)
		must(err)
		t.Cleanup(func() { _ = m.Close() })
		obs, err := m.Poll(t.Context(), approved.Expected, nil)
		must(err)
		if !obs.Scanned || !obs.Complete || !obs.Stale || obs.ScanOnly || obs.Head != approved.Expected {
			t.Fatal("expected a complete comparison under the original approval after a startup gap")
		}
		return m, obs
	}
	m, first := open(cursor)
	if len(first.Changes) != 0 {
		t.Fatal("initial comparison differed from the approval")
	}

	// The original directory and file still exist on the held descriptors.
	must(files.Rename("approved", "moved"))
	gap, err := m.Poll(t.Context(), approved.Expected, nil)
	if !errors.Is(err, integrity.ErrStale) || gap.Head != approved.Expected || !gap.Stale || !gap.Hints.Invalidated ||
		gap.Complete || gap.PrivateFiles() != nil || len(gap.Changes) != 0 || gap.ObservationSHA256 != "" ||
		gap.TransactionSHA256 != "" || !gap.NextScan.IsZero() {
		t.Fatal("lost location did not invalidate coverage", err)
	}
	codes := []string{"baseline_proposed", "baseline_approved", "fim_stale", "fim_match", "fim_stale", "fim_invalidated"}
	scanOnly := 0
	if gap.ScanOnly {
		codes = append(codes, "fim_scan_only")
		scanOnly++
	}
	codes = append(codes, "fim_incomplete")
	snapshot, err := log.Snapshot()
	must(err)
	if gap.Cursor != snapshot.End || snapshot.Frames != len(codes) {
		t.Fatal("gap cursor did not acknowledge the entire loss sequence")
	}

	must(files.Rename("moved", "approved"))
	if _, err := m.Poll(t.Context(), approved.Expected, nil); !errors.Is(err, integrity.ErrMonitor) {
		t.Fatal("restoring the directory revived the failed monitor", err)
	}
	must(m.Close())
	var wantChanges []integrity.Change
	if result == "fim_drift" {
		must(files.WriteFile("approved/private.conf", []byte("modified"), 0600))
		wantChanges = []integrity.Change{{Content: true}}
	}
	restarted, last := open(gap.Cursor)
	must(restarted.Close())
	if !slices.Equal(last.Changes, wantChanges) {
		t.Fatal("recovery changed the approved baseline")
	}
	codes = append(codes, "fim_stale", result)
	trust, entries := publishReviewSegment(t, log, start, last.Cursor, limits, len(codes))
	for i, entry := range entries {
		if entry.Code != (v5.Field{State: v5.Present, Value: codes[i]}) {
			t.Fatalf("unexpected signed event at position %d", i+1)
		}
	}

	// Historical replay must work even when the location is unavailable again.
	must(files.Rename("approved", "moved"))
	f.plan.Trust = trust
	f.evidence = IntegrityEvidence{Approval: approved, Files: last.PrivateFiles()}
	f = f.selectReviewEvent(t, entries[3].Ref, entries[len(entries)-1].Ref)
	raw, err := f.review()
	must(err)
	id := start.Identity
	want, err := v5.EncodeIntegrityReview(v5.IntegrityReview{
		IncidentSHA256:  reviewDigest("incident", id.ClusterID, id.NodeID, id.Epoch, f.plan.Expected[0].IncidentID),
		SelectionSHA256: f.access.SelectionSHA256, Sequence: uint64(len(codes)), Manager: "unknown",
		Files: 1, Changed: len(wantChanges), Content: len(wantChanges),
		Stale: 3, Invalidated: 1, ScanOnly: scanOnly, Incomplete: 1,
		Supporting: 1, Contradicting: 1, Hypotheses: 1, Unresolved: 2, MissingClaims: 1, MissingSources: 1,
	})
	must(err)
	if !bytes.Equal(raw, want) {
		t.Fatal("recovered comparison lost the location gap or incident context")
	}
	must(VerifyIntegrityReview(raw, f.dir, reviewSegmentName, f.access, f.plan, f.evidence))

	// The screen must still describe the authenticated gap even if the
	// original directory has disappeared again since the comparison.
	example := newProofExample(t, f)
	permit := example.grant
	permit.Operation = DisplayPrivate
	grant := IntegrityPageGrant{
		Permit: permit, ScopeSHA256: proofSHA256([]byte("private location reviewer")),
		ProofSHA256: proofSHA256(example.wire), ValidUntil: permit.Expected.ValidUntil,
	}
	resolve := func() (IntegrityPageGrant, error) { return grant, nil }
	page, err := example.publication.Page(example.wire, resolve, example.trust)
	must(err)
	history, err := v5.DecodeIntegrityPage(page.Frame)
	must(err)
	shown, err := v5.EncodeIntegrityReview(history.Review)
	must(err)
	if !bytes.Equal(shown, want) || history.Selection != f.access.SelectionSHA256 {
		t.Fatal("the private page lost the original approval, gap or recovered comparison")
	}
	other := example.publication
	other.Plan.BaselineSHA256 = proofSHA256([]byte("another approved baseline"))
	if got, err := other.Page(example.wire, resolve, example.trust); !errors.Is(err, ErrIntegrityRead) || got.Frame != nil {
		t.Fatal("location history was rebound to a different baseline")
	}

	// Pin fresh relations and authorize each loss signal independently. Only
	// comparison verification should reject the selected event.
	for _, entry := range entries[4:snapshot.Frames] {
		candidate := f.selectReviewEvent(t, entries[3].Ref, entry.Ref)
		if got, err := candidate.review(); !errors.Is(err, integrity.ErrComparison) || got != nil {
			t.Fatal("loss signal passed as a comparison or failed before verification", entry.Code.Value, err)
		}
	}
}
