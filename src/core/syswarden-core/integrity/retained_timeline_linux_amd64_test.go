package integrity

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"syswarden-core/observation"
)

// Inspect the synthetic reference separately from the approval and
// monitor observations, before making any later changes in the fixture.
func (f retainedFixture) referenceFiles(t *testing.T) []File {
	t.Helper()
	root, err := f.files.Open("group/settings/approved")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	scope := f.last.Approval.Authority.Scope
	_, files, err := capture(t.Context(), root, scope.Paths, scope.Root)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestRetainedReviewRequiresEnrolledReplacementFiles(t *testing.T) {
	f := retainedReplacement(t)
	expected := f.referenceFiles(t)
	f.policy.ApprovalFiles = []File{}
	f.refuse(t, ErrApproval)
	f.policy.ApprovalFiles = f.first.Comparisons[0].Files
	f.refuse(t, ErrApproval)
	f.policy.ApprovalFiles = slices.Clone(expected)
	f.policy.ApprovalFiles[0].Mode = "256"
	f.refuse(t, ErrApproval)
	// Replay checks the enrollment against the replacement, even if the
	// live content changes again before the review.
	captureWrite(t, f.files, "group/settings/approved/example.conf", []byte("later"))
	f.policy.ApprovalFiles = slices.Clone(expected)
	f.review(t)
	custody := f.custody
	f.custody.Custody = afterCustody{custody.Custody, func() {
		f.policy.ApprovalFiles[0].XAttrsSHA256 = fingerprint([]byte("other"))
	}}
	f.refuse(t, ErrAudit)
	f.custody, f.policy.ApprovalFiles = custody, expected
	f.review(t)
}

// Retain no in-process ScanHistory. Reopen custody after each publication
// and preserve only the private comparisons, approvals and native inputs.
type timelineFixture struct {
	retainedFixture
	plan      MonitorRestart
	inputs    []ScanAssessment
	intervals []RestartInterval
}

func committedTimeline(t *testing.T) timelineFixture {
	t.Helper()
	f := timelineFixture{retainedFixture: retainedReplacementUntil(t, 5, time.Minute)}
	f.plan = f.restartPlan()
	f.policy.ApprovalFiles = f.referenceFiles(t)
	cursor := f.last.Segment.Trust.ExpectedNext.Cursor
	observe := func(o Observation, when time.Time) {
		f.inputs = append(f.inputs, ScanAssessment{Start: cursor, End: o.Cursor, Local: observation.LocalAssessment{
			Identity: cursor.Identity, ObservedAt: when.Unix(),
			Assessment: observation.Assess(observation.Request{}, observation.NativeSources{
				Logs: observation.NativeObserved, Audit: observation.NativeUnavailable, Filtering: observation.NativeObserved,
				Notifications: observation.NativeObserved, Reconciliation: observation.NativeObserved,
			}),
		}})
		cursor = o.Cursor
	}
	at := f.review(t).RestartPosition().notBefore.Add(time.Second)
	const name = "group/settings/approved/example.conf"
	if err := f.files.Rename(name, "saved"); err != nil {
		t.Fatal(err)
	}
	run := f.restartWithPlan(t, f.plan)
	run.now = at
	drift := run.scan(t, nil)
	observe(drift, at)
	proof := packageFixture(t, run.record.Authority.Scope, drift.Head, drift.ObservationSHA256, at, "deb")
	run.hints(t, Hints{Dirty: true}, nil)
	again := run.scan(t, proof)
	observe(again, at)
	f.commitRestart(t, &f.plan, run, cursor, retainedComparison(drift, nil), retainedComparison(again, proof))

	run = f.restartWithPlan(t, f.plan)
	run.now = at.Add(ScanInterval)
	run.hints(t, Hints{Overflow: true}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gap, err := run.m.Reconcile(ctx, f.plan.Current, nil)
	if !errors.Is(err, context.Canceled) || gap.Complete {
		t.Fatal("expected an interrupted comparison", err)
	}
	observe(gap, run.now)
	f.commitRestart(t, &f.plan, run, cursor)
	if err := f.files.Rename("saved", name); err != nil {
		t.Fatal(err)
	}
	run = f.restartWithPlan(t, f.plan)
	run.now = at.Add(2 * ScanInterval)
	restored := run.scan(t, nil)
	observe(restored, run.now)
	f.commitRestart(t, &f.plan, run, cursor, retainedComparison(restored, nil))
	for _, successor := range f.plan.Successors {
		trust := successor.Segment.Trust
		f.intervals = append(f.intervals, RestartInterval{Start: trust.Source.Anchor, End: trust.ExpectedNext})
	}
	return f
}

func (f timelineFixture) read() ([]RestartAttempt, error) {
	return f.policy.ReadRestartTimeline(f.parent, f.directory, f.custody, f.first, f.last, f.plan.Successors, f.inputs, f.intervals)
}

func (f timelineFixture) deny(t *testing.T) {
	t.Helper()
	if rows, err := f.read(); err == nil || rows != nil {
		t.Fatal("disputed recovery released a partial timeline")
	}
}

func TestRetainedTimelineReplaysWitnessAndRestoration(t *testing.T) {
	f := committedTimeline(t)
	rows, err := f.read()
	if err != nil || len(rows) != 4 {
		t.Fatal("could not recover all attempts", err)
	}
	for i, row := range rows {
		if row.Report.Sequence != f.inputs[i].End.NextSequence-1 || row.Restart != (i != 1) ||
			row.Report.Complete != (i != 2) || row.Manager != []string{"unknown", "deb", "", "unknown"}[i] {
			t.Fatal("lost the signed group boundary or package decision")
		}
		if raw, err := json.Marshal(row); err != nil || string(raw) != "{}" {
			t.Fatal("serialized a private row", err)
		}
	}
	if !slices.Equal(rows[0].Drift, []Change{{Missing: true}}) || !slices.Equal(rows[1].Drift, rows[0].Drift) ||
		rows[1].PreviousSequence != rows[0].Report.Sequence || rows[1].ChangedIndexes != nil ||
		rows[2].Drift != nil || rows[2].PreviousSequence != 0 || rows[3].PreviousSequence != rows[1].Report.Sequence ||
		rows[3].Drift != nil || !slices.Equal(rows[3].ChangedIndexes, []int{0}) {
		t.Fatal("lost a recurring absence, interruption or restoration")
	}
	proof := f.plan.Successors[0].Comparisons[1].Package
	f.plan.Successors[0].Comparisons[1].Package = nil
	without, err := f.read()
	if err != nil || len(without) != 4 || without[1].Manager != "unknown" || !slices.Equal(without[1].Drift, rows[1].Drift) {
		t.Fatal("attributed a journal claim without its independent witness", err)
	}
	f.plan.Successors[0].Comparisons[1].Package = proof
	proof.Signature[0] ^= 1
	f.deny(t)
	proof.Signature[0] ^= 1
	f.plan.Successors[2].Comparisons = nil
	f.deny(t)
}

func TestRetainedTimelinePreservesCoverageAcrossMissingReport(t *testing.T) {
	f := committedTimeline(t)
	f.inputs[2].Local = observation.LocalAssessment{}
	f.intervals[1].Before.Invalidated = true
	rows, err := f.read()
	if err != nil || len(rows) != 4 {
		t.Fatal("missing native report prevented replay", err)
	}
	if !rows[0].RecordedGaps.Stale || !rows[0].RecordedGaps.ScanOnly || rows[1].Coverage.Native.Notifications != observation.NativeDegraded ||
		rows[1].IndependentGaps != (observation.FileGaps{}) || rows[2].Coverage != (observation.LocalCoverage{Missing: true, ReducedCoverage: true}) {
		t.Fatal("an interruption changed an earlier source or filled a missing report")
	}
	last := rows[3]
	if !last.RecordedGaps.Overflow || !last.RecordedGaps.Incomplete ||
		last.IndependentGaps != (observation.FileGaps{Invalidated: true}) || !last.Coverage.ReducedCoverage ||
		last.Coverage.Disposition != observation.NotRequested || last.Coverage.Native.Notifications != observation.NativeDegraded ||
		last.Coverage.Native.Reconciliation != observation.NativeDegraded || last.Coverage.Native.Logs != observation.NativeObserved ||
		last.Coverage.Native.Audit != observation.NativeUnavailable || last.Coverage.Native.Filtering != observation.NativeObserved {
		t.Fatal("lost independent or signed interruptions after recovery")
	}
	bad := f
	bad.inputs = f.inputs[:3]
	bad.deny(t)
	bad.inputs = append(slices.Clone(f.inputs), f.inputs[3])
	bad.deny(t)
	bad = f
	bad.intervals = f.intervals[:2]
	bad.deny(t)
	f.intervals[2].End.NextSequence++
	f.deny(t)
	f.intervals[2].End.NextSequence--
	f.inputs[3].Local.ObservedAt--
	f.deny(t)
	f.inputs[3].Local.ObservedAt++
	f.inputs[2].Start.NextSequence++
	f.deny(t)
	f.inputs[2].Start.NextSequence--
	f.custody.Custody = afterCustody{f.custody.Custody, func() {
		f.intervals[1].Before.Invalidated = false
		f.inputs[3].Local = observation.LocalAssessment{}
	}}
	f.deny(t)
}
