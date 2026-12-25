package incident

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/integrity"
	"syswarden-core/journal"
)

func TestPublishedIntegrityReviewAfterOverflow(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root := reviewDirectory(t)
	files, err := os.OpenRoot(root.Name())
	must(err)
	defer func() { _ = files.Close() }()
	must(files.WriteFile("private.conf", []byte("original"), 0600))
	must(files.WriteFile("before", []byte("noise"), 0600))
	f := reviewFixture{dir: reviewDirectory(t)}
	start := replaySegmentFixture(t).Context.Anchor.Cursor
	limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16}
	log, err := journal.CreateSegment(f.dir, reviewSegmentName, start, limits)
	must(err)
	defer func() { _ = log.Close() }()
	approved, cursor := approvedFixture(t, root, log, start)
	open := func(at v5.JournalCursor) integrity.Monitor {
		t.Helper()
		m, err := integrity.NewMonitor(root, approved, log, at)
		must(err)
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	m := open(cursor)
	first, err := m.Poll(t.Context(), approved.Expected, nil)
	must(err)
	if !first.Complete || !first.Stale || first.ScanOnly || len(first.Changes) != 0 {
		t.Fatal("expected an initial match with active watches")
	}

	// Fill the bounded inotify drain with unrelated renames. Cancel the
	// triggered scan before watches can be restored or files compared.
	for range 300 {
		must(files.Rename("before", "after"))
		must(files.Rename("after", "before"))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := m.Poll(ctx, approved.Expected, nil)
	if !errors.Is(err, context.Canceled) || !gap.Hints.Overflow || !gap.Hints.Invalidated || !gap.ScanOnly ||
		!gap.Scanned || gap.Complete || gap.PrivateFiles() != nil || gap.ObservationSHA256 != "" || !gap.NextScan.IsZero() {
		t.Fatal("notification loss or incomplete scan misreported", err)
	}
	must(m.Close())
	restarted := open(gap.Cursor)
	match, err := restarted.Poll(t.Context(), approved.Expected, nil)
	must(err)
	if !match.Complete || !match.Stale || match.ScanOnly || len(match.Changes) != 0 {
		t.Fatal("restart did not reconcile the original selection")
	}
	must(files.WriteFile("private.conf", []byte("modified"), 0600))
	drift, err := restarted.Reconcile(t.Context(), approved.Expected, nil)
	must(err)
	trailing, err := restarted.Reconcile(ctx, approved.Expected, nil)
	if !errors.Is(err, context.Canceled) || trailing.Complete || trailing.Cursor.NextSequence != drift.Cursor.NextSequence+1 {
		t.Fatal("canceled trailing scan did not record one incomplete comparison", err)
	}
	must(restarted.Close())
	if !drift.Complete || !slices.Equal(drift.Changes, []integrity.Change{{Content: true}}) {
		t.Fatal("later reconciliation missed the change")
	}
	codes := []string{"baseline_proposed", "baseline_approved", "fim_stale", "fim_match", "fim_overflow",
		"fim_invalidated", "fim_scan_only", "fim_incomplete", "fim_stale", "fim_match", "fim_drift", "fim_incomplete"}
	trust, entries := publishReviewSegment(t, log, start, trailing.Cursor, limits, len(codes))
	for i, entry := range entries {
		if entry.Code != (v5.Field{State: v5.Present, Value: codes[i]}) {
			t.Fatalf("unexpected event at sequence %d", i+1)
		}
	}
	f.plan.Trust = trust
	var pair [2]proofExample
	for index, obs := range []integrity.Observation{match, drift} {
		seq := obs.Cursor.NextSequence - 1
		f.evidence = IntegrityEvidence{Approval: approved, Files: obs.PrivateFiles()}
		selected := f.selectReviewEvent(t, entries[3].Ref, entries[seq-1].Ref)
		example := newProofExample(t, selected)
		pair[index] = example
		result, err := example.verify()
		must(err)
		want, err := v5.EncodeIntegrityReview(v5.IntegrityReview{
			IncidentSHA256:  reviewDigest("incident", start.Identity.ClusterID, start.Identity.NodeID, start.Identity.Epoch, selected.plan.Expected[0].IncidentID),
			SelectionSHA256: selected.access.SelectionSHA256, Sequence: seq, Manager: "unknown",
			Files: 1, Changed: len(obs.Changes), Content: len(obs.Changes),
			Stale: 2, Overflow: 1, Invalidated: 1, ScanOnly: 1, Incomplete: 2,
			Supporting: 1, Contradicting: 1, Hypotheses: 1, Unresolved: 2, MissingClaims: 1, MissingSources: 1,
		})
		must(err)
		if !result.Report.Authentic || !result.Report.Redacted || !bytes.Equal(result.Frame, want) ||
			bytes.Contains(example.wire, []byte("private.conf")) || bytes.Contains(example.wire, []byte("Window signals")) {
			t.Fatal("redacted proof or historical comparison changed after recovery")
		}
		for _, signal := range []string{"overflow=1", "invalidated=1", "scan-only=1", "incomplete=2"} {
			altered := bytes.Replace(result.Frame, []byte(signal), []byte(strings.TrimSuffix(signal, "1")+"0"), 1)
			if VerifyIntegrityReview(altered, selected.dir, reviewSegmentName, selected.access, selected.plan, selected.evidence) == nil {
				t.Fatal("omitted signal verified", signal)
			}
		}
	}
	checkIntegrityPair(t, pair)
	t.Run("consecutive history", func(t *testing.T) {
		f.evidence = IntegrityEvidence{Approval: approved, Files: first.PrivateFiles()}
		before := f.selectReviewEvent(t, entries[1].Ref, entries[3].Ref)
		initial := newProofExample(t, before)
		checkIntegrityHistory(t, initial, pair[0], pair[1])
		t.Run("scan audit", func(t *testing.T) {
			in, grant := historySelection(initial, pair[0], pair[1])
			grant.AllowScanAudit, grant.AllowTimeline, grant.AllowEdges = true, true, true
			history, err := ReviewIntegrityHistory(in, func() (IntegrityHistoryGrant, error) { return grant, nil })
			if err != nil {
				t.Fatal(err)
			}
			want := []integrity.ScanReport{
				{Sequence: 4, Complete: true, Stale: true},
				{Sequence: 8, Overflow: true, Invalidated: true, ScanOnly: true},
				{Sequence: 10, Complete: true, Stale: true},
				{Sequence: 11, Complete: true}, {Sequence: 12},
			}
			if !slices.Equal(history.Scans, want) || len(history.Reviews) != 3 || history.Reviews[2].Content != 1 || history.Reviews[2].Contradicting != 1 {
				t.Fatal("scan audit lost a terminal result or changed the incident")
			}
			// A consecutive subset is eligible for ordinary history but
			// cannot establish every comparison in the signed window.
			grant.Pages = grant.Pages[1:]
			short, err := ReviewIntegrityHistory(in[1:], func() (IntegrityHistoryGrant, error) { return grant, nil })
			if err != ErrIntegrityRead || short.Reviews != nil || short.Scans != nil || short.gaps != nil {
				t.Fatal("audit disclosed a partial selection")
			}
		})

		// Both changed and original inventories have one missing source.
		// Sign the changed plan independently to rule out a bad proof.
		before.plan.RequiredNativeSources[1] = "different.fixture"
		before.access.SelectionSHA256, err = before.plan.SelectionSHA256()
		must(err)
		changed := newProofExample(t, before)
		var points [2]IntegrityPoint
		grant := IntegrityPairGrant{AllowComparison: true}
		for i, example := range []proofExample{changed, pair[0]} {
			points[i] = IntegrityPoint{Publication: example.publication, Proof: example.wire, Trust: example.trust}
			grant.Pages[i] = example.pageGrant()
			grant.Pages[i].Permit.Now = changed.grant.Now
			_, err := example.publication.Page(example.wire, grant.Pages[i].resolve, example.trust)
			must(err)
		}
		got, err := CompareIntegrityPoints(points, func() (IntegrityPairGrant, error) { return grant, nil })
		if err != ErrIntegrityRead || got != (IntegrityPair{}) {
			t.Fatal("equal counts concealed a different source inventory")
		}
	})
}

func TestIntegrityHistoryTimelineLimits(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	f := reviewFixture{dir: reviewDirectory(t)}
	start := replaySegmentFixture(t).Context.Anchor.Cursor
	const limit = MaxIntegrityTimelineSignals
	// Twelve frames through the second comparison, two more comparisons
	// and two intervals of canceled scans at and beyond the detail limit.
	limits := journal.Limits{MaxBytes: 1 << 20, MaxFrames: 12 + 2 + limit + (limit + 2)}
	log, err := journal.CreateSegment(f.dir, reviewSegmentName, start, limits)
	must(err)
	defer func() { _ = log.Close() }()
	root, other := reviewDirectory(t), reviewDirectory(t)
	for _, dir := range []*os.File{root, other} {
		must(os.WriteFile(filepath.Join(dir.Name(), "private.conf"), []byte("original"), 0600))
	}
	approved, cursor := approvedFixture(t, root, log, start)
	open := func(dir *os.File, record integrity.BaselineRecord, at v5.JournalCursor) integrity.Monitor {
		t.Helper()
		m, err := integrity.NewMonitor(dir, record, log, at)
		must(err)
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	match := func(m integrity.Monitor) integrity.Observation {
		t.Helper()
		obs, err := m.Reconcile(t.Context(), approved.Expected, nil)
		must(err)
		if !obs.Complete || obs.ScanOnly || len(obs.Changes) != 0 {
			t.Fatal("expected an observed match")
		}
		return obs
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	incomplete := func(m integrity.Monitor, head integrity.Head) v5.JournalCursor {
		t.Helper()
		obs, err := m.Reconcile(ctx, head, nil)
		if !errors.Is(err, context.Canceled) || obs.Complete {
			t.Fatal("expected an incomplete scan", err)
		}
		return obs.Cursor
	}
	m := open(root, approved, cursor)
	first := match(m)
	cursor = incomplete(m, approved.Expected)
	must(m.Close())

	// A second approval names another root in the same journal. Its two
	// decisions are not coverage signals. Its canceled scan contributes
	// three reports but no comparison.
	second, cursor := approvedFixture(t, other, log, cursor)
	m = open(other, second, cursor)
	cursor = incomplete(m, second.Expected)
	must(m.Close())
	m = open(root, approved, cursor)
	comparisons := []integrity.Observation{first, match(m)}
	for _, count := range []int{limit, limit + 2} {
		for range count {
			incomplete(m, approved.Expected)
		}
		comparisons = append(comparisons, match(m))
	}
	must(m.Close())
	trust, entries := publishReviewSegment(t, log, start, comparisons[3].Cursor, limits, limits.MaxFrames)
	f.plan.Trust = trust
	var proofs []proofExample
	from := entries[1].Ref
	for _, obs := range comparisons {
		to := entries[obs.Cursor.NextSequence-2].Ref
		f.evidence = IntegrityEvidence{Approval: approved, Files: obs.PrivateFiles()}
		proofs = append(proofs, newProofExample(t, f.selectReviewEvent(t, from, to)))
		from = to
	}
	points, grant := historySelection(proofs...)
	grant.AllowTimeline, grant.AllowEdges = true, true
	got, err := ReviewIntegrityHistory(points, func() (IntegrityHistoryGrant, error) { return grant, nil })
	must(err)
	want := []IntegritySignals{{Stale: 2, ScanOnly: 1, Incomplete: 2}, {Incomplete: limit}, {Incomplete: limit + 2}}
	if len(got.Timeline) != 3 || !slices.Equal(got.Between, want) ||
		got.Edges == nil || *got.Edges != (IntegrityWindowEdges{Before: IntegritySignals{Stale: 1}}) {
		t.Fatal("bounded disclosure lost or reclassified coverage signals")
	}
	mixed := []IntegritySignal{
		{Sequence: 5, Code: "fim_incomplete", ReferencesBaseline: true},
		{Sequence: 8, Code: "fim_stale"},
		{Sequence: 9, Code: "fim_scan_only"},
		{Sequence: 10, Code: "fim_incomplete"},
		{Sequence: 11, Code: "fim_stale", ReferencesBaseline: true},
	}
	if !slices.Equal(got.Timeline[0].Signals, mixed) || got.Timeline[0].Omitted != 0 {
		t.Fatal("another approval was attributed to the selected baseline")
	}
	grant.AllowScanAudit = true
	strict, err := ReviewIntegrityHistory(points, func() (IntegrityHistoryGrant, error) { return grant, nil })
	if err != ErrIntegrityRead || strict.Scans != nil || strict.Reviews != nil {
		t.Fatal("multiple approvals released a scan audit")
	}
	for i, interval := range got.Timeline {
		if interval.After != comparisons[i].Cursor.NextSequence-1 || interval.Before != comparisons[i+1].Cursor.NextSequence-1 {
			t.Fatal("incorrect interval boundary", i)
		}
		if i == 0 {
			continue
		}
		if len(interval.Signals) != limit || interval.Omitted+limit != want[i].Incomplete {
			t.Fatal("incorrect prefix or omitted count", i)
		}
		for j, signal := range interval.Signals {
			if signal != (IntegritySignal{Sequence: interval.After + uint64(j) + 1, Code: "fim_incomplete", ReferencesBaseline: true}) {
				t.Fatal("unexpected signal inside the bounded prefix", i, j)
			}
		}
	}
}

func TestPublishedIntegrityReviewRequiresBoundSignals(t *testing.T) {
	source := publishedReviewFixture(t)
	window, err := journal.ReadPublishedWindow(source.dir, reviewSegmentName, source.plan.Trust)
	if err != nil {
		t.Fatal(err)
	}
	segment := source.plan.input().Segment
	segment.Data, segment.Checkpoint, segment.Signature = window.Data, window.Checkpoint, window.Signature
	start := segment.Context.Anchor.Cursor
	entries, err := readSegment(segment, start.Identity)
	if err != nil || len(entries) != 6 || entries[3].Code.Value != "fim_match" || entries[4].Code.Value != "fim_stale" {
		t.Fatal("expected a signed match followed by a restart", err)
	}
	approved, err := integrity.DecodeStatement(source.evidence.Approval.Document)
	if err != nil {
		t.Fatal(err)
	}
	signal, err := v5.DecodeEvent(entries[4].payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{1, 2, 3} {
		t.Run("repeated "+entries[index].Code.Value, func(t *testing.T) {
			signed := replayWithPayloads(t, 1, entries[0].payload, entries[1].payload, entries[2].payload, entries[3].payload, entries[index].payload)
			f := source
			f.plan.Trust.ExpectedNext = signed.Expected
			f.evidence.Files = approved.Files
			f = f.selectReviewEvent(t, entries[1].Ref, entries[3].Ref)
			in := f.plan.input()
			in.Segment, in.Claims = signed, f.evidence.Claims
			got, err := in.integrityFrame(f.plan.Event, f.access.SelectionSHA256, f.evidence)
			if got != nil || err != ErrIntegrityRead {
				t.Fatal("an integrity event was accepted twice at different positions", err)
			}
		})
	}
	// Finish the window with the restart signal. Sign each variant again
	// so the checkpoint and earlier comparison remain independently valid.
	for _, tc := range []struct {
		name  string
		edit  func(*v5.Event)
		stale int
	}{
		{"original", func(*v5.Event) {}, 2},
		{"another approval", func(e *v5.Event) { e.EvidenceRef.Value = proofSHA256([]byte("other approval")) }, 2},
		{"unrelated source", func(e *v5.Event) { e.Provenance.SourceID.Value = "sensor.fixture" }, 1},
		{"partial source", func(e *v5.Event) { e.Provenance.SourceID.State = v5.Partial }, 0},
		{"stale code", func(e *v5.Event) { e.ObservationCode.State = v5.Stale }, 0},
		{"missing code", func(e *v5.Event) { e.ObservationCode = v5.Field{State: v5.Missing} }, 0},
		{"unknown code", func(e *v5.Event) { e.ObservationCode.Value = "fim_unknown" }, 0},
		{"baseline with wrong position", func(e *v5.Event) {
			e.ObservationCode.Value = "baseline_approved"
			e.EventID.Value = entries[5].Ref.RecordID
		}, 0},
		{"baseline with partial reference", func(e *v5.Event) {
			e.ObservationCode.Value = "baseline_proposed"
			e.EvidenceRef.State = v5.Partial
		}, 0},
		{"unselected match with attribution", func(e *v5.Event) {
			e.ObservationCode.Value = "fim_match"
			e.Context.Attribution = v5.Field{State: v5.Present, Value: "rpm." + strings.Repeat("a", 64)}
		}, 0},
		{"unselected drift with invalid transaction", func(e *v5.Event) {
			e.ObservationCode.Value = "fim_drift"
			e.Context.Attribution = v5.Field{State: v5.Present, Value: "rpm." + strings.Repeat("0", 64)}
		}, 0},
		{"unselected drift with transaction claim", func(e *v5.Event) {
			e.ObservationCode.Value = "fim_drift"
			e.Context.Attribution = v5.Field{State: v5.Present, Value: "rpm." + strings.Repeat("a", 64)}
		}, 1},
		{"wrong position", func(e *v5.Event) { e.EventID.Value = entries[5].Ref.RecordID }, 0},
		{"unbound record", func(e *v5.Event) { e.EvidenceRef.Value = "unbound" }, 0},
		{"empty digest", func(e *v5.Event) { e.EvidenceRef.Value = strings.Repeat("0", 64) }, 0},
		{"partial evidence", func(e *v5.Event) { e.EvidenceRef.State = v5.Partial }, 0},
		{"clock claim", func(e *v5.Event) { e.ClockQuality = "synchronized" }, 0},
		{"package claim", func(e *v5.Event) {
			e.Context.Attribution = v5.Field{State: v5.Present, Value: "rpm." + strings.Repeat("a", 64)}
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := signal
			tc.edit(&event)
			payload, err := v5.EncodeEvent(event)
			if err != nil {
				t.Fatal(err)
			}
			signed := replayWithPayloads(t, 1, entries[0].payload, entries[1].payload, entries[2].payload, entries[3].payload, payload)
			f := source
			f.plan.Trust.ExpectedNext = signed.Expected
			f.evidence.Files = approved.Files
			f = f.selectReviewEvent(t, entries[1].Ref, entries[3].Ref)
			in := f.plan.input()
			in.Segment, in.Claims = signed, f.evidence.Claims
			got, err := in.integrityFrame(f.plan.Event, f.access.SelectionSHA256, f.evidence)
			if tc.stale == 0 {
				if got != nil || !errors.Is(err, ErrIntegrityRead) {
					t.Fatal("ambiguous signal released a review", err)
				}
			} else if err != nil || got.Stale != tc.stale || got.Sequence != 4 || got.Changed != 0 {
				t.Fatal("window signal count or original comparison changed", err)
			}
		})
	}
}
