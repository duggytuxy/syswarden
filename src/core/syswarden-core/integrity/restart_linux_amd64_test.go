package integrity

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	contracts "syswarden-core/contracts/v5"
	"syswarden-core/journal"
)

func (f retainedFixture) restartPlan() MonitorRestart {
	return MonitorRestart{
		Current: f.last.Approval.Expected, Previous: f.first, Replacement: f.last,
		History: []journal.RetainedSegment{f.first.Segment, f.last.Segment},
		Name:    "segment-2123456789abcdef0123456789abcdef.swj", Limits: journal.Limits{MaxBytes: 1 << 20, MaxFrames: 16},
	}
}

func (f retainedFixture) restartMonitor(t *testing.T) *monitorFixture {
	t.Helper()
	return f.restartWithPlan(t, f.restartPlan())
}

func (f retainedFixture) restartWithPlan(t *testing.T, plan MonitorRestart) *monitorFixture {
	t.Helper()
	m, writer, err := f.policy.RestartMonitor(t.Context(), f.parent, f.directory, f.custody, plan)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(m.Close(), writer.Close()); err != nil {
			t.Error(err)
		}
	})
	fix := &monitorFixture{approvalFixture: &approvalFixture{log: writer}, record: plan.Replacement.Approval, m: m}
	m.state.now = func() time.Time { return fix.now }
	return fix
}

func TestRestartMonitorRequiresCurrentEnrollment(t *testing.T) {
	f := retainedReplacementUntil(t, 3, time.Second)
	plan := f.restartPlan()
	if data, err := json.Marshal(plan); err != nil || string(data) != "{}" {
		t.Fatal("restart exposed private evidence")
	}
	refuse := func(p MonitorRestart, want error) {
		t.Helper()
		m, writer, err := f.policy.RestartMonitor(t.Context(), f.parent, f.directory, f.custody, p)
		if m.state != nil || writer != nil || !errors.Is(err, want) {
			t.Fatal("invalid review or location released a monitor", err)
		}
		capacity, err := journal.InspectRotationCapacity(f.directory, plan.Limits)
		if err != nil || capacity.Segments != 2 || capacity.RecoveryRequired {
			t.Fatal("failed review consumed a successor", err)
		}
	}
	stale := plan
	stale.Current = f.first.Approval.Expected
	refuse(stale, ErrHistory)
	stale = plan
	stale.History = plan.History[1:]
	refuse(stale, ErrHistory)
	stale = plan
	stale.History = slices.Clone(plan.History)
	stale.History[0].Trust.MaxBytes++
	refuse(stale, ErrHistory)
	stale = plan
	stale.Previous.Comparisons = stale.Previous.Comparisons[:2]
	refuse(stale, ErrAudit)
	backend := f.custody.Custody
	f.custody.Custody = afterCustody{backend, func() { substituteAncestor(t, f.files) }}
	refuse(plan, ErrCaptureChanged)
	f.custody.Custody = backend
	refuse(plan, ErrCaptureScope)
	if data, err := f.files.ReadFile("group/unrelated"); err != nil || string(data) != "preserve" {
		t.Fatal("unrelated directory contents changed", err)
	}
}

func TestRestartMonitorRetainsUncertainEmptyWriter(t *testing.T) {
	for _, change := range []string{"attribute", "review", "policy"} {
		t.Run(change, func(t *testing.T) {
			f := retainedReplacementUntil(t, 3, time.Second)
			plan := f.restartPlan()
			closes := 0
			f.custody.Custody = afterCustody{f.custody.Custody, func() {
				closes++
				if closes != 2 {
					return
				}
				switch change {
				case "attribute":
					if err := unix.Fsetxattr(int(f.parent.Fd()), "user.fixture", []byte("new"), 0); err != nil {
						t.Fatal(err)
					}
				case "review":
					plan.Previous.Comparisons[2].Package = nil
				case "policy":
					f.policy.XAttrsSHA256[0] = fingerprint([]byte("different"))
				}
			}}
			m, writer, err := f.policy.RestartMonitor(t.Context(), f.parent, f.directory, f.custody, plan)
			if closes != 2 || m.state != nil || writer != nil || !errors.Is(err, journal.ErrCommitUncertain) {
				t.Fatal("late change released an uncertain writer", err)
			}
			var st unix.Stat_t
			capacity, err := journal.InspectRotationCapacity(f.directory, plan.Limits)
			if err != nil || capacity.Segments != 3 || !capacity.RecoveryRequired ||
				unix.Fstatat(int(f.directory.Fd()), plan.Name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Size != 0 {
				t.Fatal("missing or occupied successor after late change", err)
			}
		})
	}
}

func TestRestartMonitorReconcilesUnobservedDrift(t *testing.T) {
	f := retainedReplacementUntil(t, 3, time.Second)
	review := f.review(t)
	position := review.RestartPosition()
	captureWrite(t, f.files, "group/settings/approved/example.conf", []byte("changed while offline"))
	run := f.restartMonitor(t)
	run.now = position.notBefore.Add(2 * ScanInterval)
	first := run.scan(t, nil)
	if !first.Stale || first.Manager != "unknown" || !slices.Equal(first.Changes, []Change{{Content: true}}) {
		t.Fatal("restart hid offline drift or credited an old package")
	}
	snap, err := run.log.Snapshot()
	if err != nil || snap.Start != f.last.Segment.Trust.ExpectedNext.Cursor {
		t.Fatal("restart used the wrong checkpoint", err)
	}
	scan, err := position.VerifyScan(run.record, first.PrivateFiles(), first.Cursor, snap.Data, nil)
	if err != nil || !scan.Stale || !scan.Complete || !slices.Equal(scan.Comparison.Changes, first.Changes) {
		t.Fatal("offline drift did not replay", err)
	}
	data, end := auditFixtureGroup(t, position.cursor, auditFixtureEntry{run.now, "fim_drift", first.ObservationSHA256})
	if got, err := position.VerifyScan(run.record, first.PrivateFiles(), end, data, nil); !errors.Is(err, ErrAudit) || !reflect.DeepEqual(got, ScanAudit{}) {
		t.Fatal("lost the restart warning", err)
	}
	run.hints(t, Hints{}, nil)
	if err := f.files.Rename("group/settings/approved/example.conf", "group/retained"); err != nil {
		t.Fatal(err)
	}
	run.now = first.NextScan
	next := run.scan(t, nil)
	if next.Stale || !slices.Equal(next.Changes, []Change{{Missing: true}}) {
		t.Fatal("the first deadline missed a rename without hints")
	}
	source := f.last.Segment.Trust
	pub := publishAuditWithTrust(t, run, contracts.JournalCheckpointContext{Authority: source.Source.Authority, Anchor: source.ExpectedNext}, next.Cursor, nil, replacementKey(0x41))
	if err = run.log.Close(); err != nil {
		t.Fatal(err)
	}
	plan := f.restartPlan()
	head, err := journal.CommitCustodiedPublication(f.custody.Custody, f.custody.AnchorDirectory, f.directory, plan.Name, plan.Limits)
	if err != nil || head != pub.Trust.ExpectedNext {
		t.Fatal("restart journal failed to commit", err)
	}
	window, _, err := f.custody.ReadBoundWindow(f.directory, plan.Name, pub.Trust)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := scan.Next.VerifyScan(run.record, next.PrivateFiles(), next.Cursor, window.Data[len(snap.Data):], nil)
	if err != nil || !slices.Equal(verified.Comparison.Changes, next.Changes) {
		t.Fatal("committed deadline comparison did not replay", err)
	}
	f.refuse(t, journal.ErrCustodyState)
}

func TestRestartMonitorPreservesLastComparisonTime(t *testing.T) {
	f := retainedReplacementUntil(t, 3, time.Minute)
	position := f.review(t).RestartPosition()
	run := f.restartMonitor(t)
	run.now = position.notBefore.Add(-time.Second)
	statement, err := DecodeStatement(run.record.Document)
	if err != nil {
		t.Fatal(err)
	}
	issued, _, _ := statement.times()
	if !run.now.After(issued) {
		t.Fatal("clock must remain after the approved proposal")
	}
	out, err := run.m.Reconcile(t.Context(), run.record.Expected, nil)
	if !errors.Is(err, ErrStale) || !out.Stale || out.Complete || out.Scanned || out.PrivateFiles() != nil {
		t.Fatal("backward clock allowed a comparison", err)
	}
	snapshot, err := run.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	scan, err := position.VerifyScan(run.record, nil, out.Cursor, snapshot.Data, nil)
	if err != nil || scan.Complete || !scan.Stale || scan.Next.notBefore != position.notBefore {
		t.Fatal("clock reversal lowered the time floor", err)
	}
	if _, err := run.m.Poll(t.Context(), run.record.Expected, nil); !errors.Is(err, ErrMonitor) {
		t.Fatal("clock reversal did not stop the monitor", err)
	}
}
