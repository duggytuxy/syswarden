package integrity

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
)

type monitorFixture struct {
	*approvalFixture
	record BaselineRecord
	start  contracts.JournalCursor
	m      Monitor
}

func newMonitorFixture(t *testing.T, frames int) *monitorFixture {
	t.Helper()
	f := newApproval(t, frames)
	doc, sig := f.proposal(t)
	head, err := f.session.Approve(t.Context(), f.dir, doc, sig, f.auth)
	if err != nil {
		t.Fatal(err)
	}
	_, cursor, err := f.session.Current()
	if err != nil {
		t.Fatal(err)
	}
	x := &monitorFixture{approvalFixture: f, record: BaselineRecord{Document: doc, Signature: sig, Authority: f.auth, Before: f.before, Expected: head}, start: cursor}
	x.restart(t, cursor)
	return x
}

func (f *monitorFixture) restart(t *testing.T, cursor contracts.JournalCursor) {
	t.Helper()
	if err := f.m.Close(); err != nil {
		t.Fatal(err)
	}
	m, err := NewMonitor(f.dir, f.record, f.log, cursor)
	if err != nil {
		t.Fatal(err)
	}
	m.state.now = func() time.Time { return f.now }
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	f.m = m
}

func (f *monitorFixture) scan(t *testing.T, proof *PackageEvidence) Observation {
	t.Helper()
	out, err := f.m.Poll(t.Context(), f.record.Expected, proof)
	if err != nil || !out.Scanned || !out.Complete || out.Head != f.record.Expected ||
		!out.NextScan.Equal(f.now.Add(ScanInterval)) || !validHash(out.ObservationSHA256) {
		t.Fatalf("invalid scan, complete=%t stale=%t: %v", out.Complete, out.Stale, err)
	}
	return out
}

type monitorHints struct {
	h   Hints
	err error
}

func (s monitorHints) drain() (Hints, error) { return s.h, s.err }
func (s monitorHints) close() error          { return nil }

// One queued batch is consumed by the first drain. A later drain during
// the same poll must not manufacture a second copy of the input.
type queuedHints struct{ monitorHints }

func (s *queuedHints) drain() (Hints, error) {
	batch := s.monitorHints
	s.monitorHints = monitorHints{}
	return batch.drain()
}

func (f *monitorFixture) hints(t *testing.T, h Hints, err error) {
	t.Helper()
	if e := f.m.state.dropWatch(); e != nil {
		t.Fatal(e)
	}
	f.m.state.watch = &queuedHints{monitorHints{h, err}}
}

func TestMonitorMissedNotificationDeadlineAndRestart(t *testing.T) {
	f := newMonitorFixture(t, 24)
	first := f.scan(t, nil)
	if !first.Stale || len(first.Changes) != 0 || first.ScanOnly {
		t.Fatal("missing initial coverage boundary")
	}
	f.hints(t, Hints{}, nil)
	captureWrite(t, f.files, "monitored.conf", []byte("synthetic-change"))
	f.now = first.NextScan.Add(-time.Nanosecond)
	idle, err := f.m.Poll(t.Context(), first.Head, nil)
	if err != nil || idle.Scanned || idle.Complete || idle.PrivateFiles() != nil || idle.Cursor != first.Cursor || idle.NextScan != first.NextScan {
		t.Fatal("idle poll claimed a comparison", err)
	}
	f.now = first.NextScan
	next := f.scan(t, nil)
	if next.Stale || !slices.Equal(next.Changes, []Change{{Index: 0, Content: true}}) || next.Manager != "unknown" ||
		next.ObservationSHA256 == first.ObservationSHA256 {
		t.Fatal("missed change not recovered at deadline")
	}
	f.now = next.NextScan.Add(time.Nanosecond)
	late := f.scan(t, nil)
	if !late.Stale || late.ObservationSHA256 != next.ObservationSHA256 {
		t.Fatal("late scan hid a gap")
	}
	f.restart(t, late.Cursor)
	restarted := f.scan(t, nil)
	if !restarted.Stale || restarted.ObservationSHA256 != next.ObservationSHA256 || len(restarted.Changes) != 1 {
		t.Fatal("restart reused coverage or learned drift")
	}
	f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_match", "fim_drift", "fim_stale", "fim_drift", "fim_stale", "fim_drift")
}

func TestMonitorLiveChanges(t *testing.T) {
	f := newMonitorFixture(t, 48)
	const path = "monitored.conf"
	first := f.scan(t, nil)
	if first.ScanOnly {
		t.Fatal("notification queue unavailable")
	}
	f.now = f.now.Add(time.Second)
	if err := f.files.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	meta := f.scan(t, nil)
	if !meta.Hints.Dirty || !slices.Equal(meta.Changes, []Change{{Metadata: true}}) {
		t.Fatal("mode drift lost")
	}
	captureWrite(t, f.files, "new.conf", []byte("synthetic-original"))
	if err := f.files.Rename("new.conf", path); err != nil {
		t.Fatal(err)
	}
	swap := f.scan(t, nil)
	if !swap.Hints.Dirty || !slices.Equal(swap.Changes, []Change{{Replaced: true}}) {
		t.Fatal("same-content replacement lost")
	}
	if err := f.files.Rename(path, "old.conf"); err != nil {
		t.Fatal(err)
	}
	missing := f.scan(t, nil)
	if !slices.Equal(missing.Changes, []Change{{Missing: true}}) {
		t.Fatal("rename away lost")
	}
	if err := f.files.Rename("old.conf", path); err != nil {
		t.Fatal(err)
	}
	f.now = missing.NextScan
	back := f.scan(t, nil)
	if back.ObservationSHA256 != swap.ObservationSHA256 || back.ScanOnly {
		t.Fatal("failed to restore watches")
	}
	if err := f.files.Remove(path); err != nil {
		t.Fatal(err)
	}
	removed := f.scan(t, nil)
	if removed.ObservationSHA256 != missing.ObservationSHA256 {
		t.Fatal("deletion lost")
	}
	if _, _, err := capture(t.Context(), f.dir, f.auth.Scope.Paths, f.auth.Scope.Root); !errors.Is(err, ErrCaptureUnavailable) {
		t.Fatal("missing file became approvable")
	}
}

func TestMonitorLossAndIncompleteRecovery(t *testing.T) {
	f := newMonitorFixture(t, 32)
	first := f.scan(t, nil)
	f.hints(t, Hints{Overflow: true, Invalidated: true}, nil)
	f.now = f.now.Add(time.Second)
	second := f.scan(t, nil)
	if !second.Hints.Overflow || !second.Hints.Invalidated || second.Stale || second.ScanOnly {
		t.Fatal("loss was hidden")
	}
	f.hints(t, Hints{}, ErrCaptureUnavailable)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	out, err := f.m.Poll(ctx, first.Head, nil)
	if !errors.Is(err, context.Canceled) || out.Complete || !out.Scanned || !out.Hints.Invalidated || !out.ScanOnly ||
		out.PrivateFiles() != nil || out.ObservationSHA256 != "" || !out.NextScan.IsZero() {
		t.Fatal("cancellation advanced coverage", err)
	}
	f.hints(t, Hints{}, nil)
	retry := f.scan(t, nil)
	if retry.ObservationSHA256 != first.ObservationSHA256 {
		t.Fatal("retry did not reconcile")
	}
	f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_match",
		"fim_overflow", "fim_invalidated", "fim_match", "fim_invalidated", "fim_scan_only", "fim_incomplete", "fim_match")
}

func TestMonitorNeverConflatesUnsafeOrPartialWithMissing(t *testing.T) {
	f := newMonitorFixture(t, 24)
	if err := f.files.Rename("monitored.conf", "stored"); err != nil {
		t.Fatal(err)
	}
	if err := f.files.Symlink("stored", "monitored.conf"); err != nil {
		t.Fatal(err)
	}
	out, err := f.m.Poll(t.Context(), f.record.Expected, nil)
	if !errors.Is(err, ErrCaptureUnavailable) || out.Complete || len(out.Changes) != 0 || !out.ScanOnly || !out.Stale {
		t.Fatal("unsafe link treated as missing", err)
	}
	if err := f.files.Remove("monitored.conf"); err != nil {
		t.Fatal(err)
	}
	captureWrite(t, f.files, "a", []byte("fixture"))
	read := func(ctx context.Context, proc int, p capturePin, budget *int) (File, error) {
		captureWrite(t, f.files, "monitored.conf", []byte("reappeared"))
		return readCapture(ctx, proc, p, budget)
	}
	got, files, err := captureSelection(t.Context(), f.dir, []string{"a", "monitored.conf"}, f.auth.Scope.Root, read, true)
	if !errors.Is(err, ErrCaptureChanged) || files != nil || got != (Root{}) {
		t.Fatal("reappearing selection yielded a partial observation", err)
	}
	f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_scan_only", "fim_incomplete")
}

func TestMonitorAttributionNeverApproves(t *testing.T) {
	for _, manager := range []string{"deb", "rpm", "apk"} {
		t.Run(manager, func(t *testing.T) {
			f := newMonitorFixture(t, 20)
			captureWrite(t, f.files, "monitored.conf", []byte("package-update"))
			first := f.scan(t, nil)
			if first.Manager != "unknown" || first.TransactionSHA256 != "" {
				t.Fatal("inferred attribution")
			}
			proof := packageFixture(t, f.auth.Scope, first.Head, first.ObservationSHA256, f.now, manager)
			f.now = first.NextScan
			second := f.scan(t, proof)
			if second.Manager != manager || second.TransactionSHA256 != proof.TransactionSHA256 ||
				len(second.Changes) != 1 || first.ObservationSHA256 != second.ObservationSHA256 {
				t.Fatal("missing authenticated attribution or drift")
			}
			captureWrite(t, f.files, "monitored.conf", []byte("different-update"))
			f.now = second.NextScan
			third := f.scan(t, proof)
			if third.Manager != "unknown" || third.TransactionSHA256 != "" || len(third.Changes) != 1 {
				t.Fatal("reused evidence for another change")
			}
			snap, err := f.log.Snapshot()
			if err != nil || bytes.Contains(snap.Data, []byte("monitored.conf")) || bytes.Contains(snap.Data, proof.Document) {
				t.Fatal("private evidence in journal", err)
			}
			scan, err := contracts.ReadEventJournalSegment(snap.Data, contracts.JournalReadContext{
				Start: auditFixtureCursor(), MaxBytes: contracts.MaxJournalScanBytes, MaxFrames: contracts.MaxJournalScanFrames}, third.Cursor)
			if err != nil || len(scan.Records) != 6 {
				t.Fatal("inconsistent audit", err)
			}
			for i, r := range scan.Records[3:] {
				e, err := contracts.DecodeEvent(r.Payload)
				attr := contracts.Field{State: contracts.Unavailable}
				if i == 1 {
					attr = contracts.Field{State: contracts.Present, Value: manager + "." + proof.TransactionSHA256}
				}
				if err != nil || e.Context.Attribution != attr || e.ObservationCode.Value != "fim_drift" ||
					e.EvidenceRef.Value != []Observation{first, second, third}[i].ObservationSHA256 ||
					e.ActionRef.State != contracts.Unavailable || e.ControlRef.State != contracts.Unavailable {
					t.Fatal("invalid audit attribution or implied action", err)
				}
			}
		})
	}
}

func TestMonitorAuditFailureAndCopy(t *testing.T) {
	f := newMonitorFixture(t, 3)
	copyMonitor := f.m
	out, err := f.m.Poll(t.Context(), f.record.Expected, nil)
	if !errors.Is(err, ErrAudit) || out.Complete || out.PrivateFiles() != nil || out.Cursor != (contracts.JournalCursor{}) {
		t.Fatal("uncertain append returned usable state", err)
	}
	if _, err := copyMonitor.Poll(t.Context(), f.record.Expected, nil); !errors.Is(err, ErrMonitor) {
		t.Fatal("copy retried uncertain append")
	}
	f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale")
	if err := f.m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := copyMonitor.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMonitorClockAndHeadContinuity(t *testing.T) {
	for _, mode := range []string{"head", "rollback", "long-scan", "mid-scan-rollback"} {
		t.Run(mode, func(t *testing.T) {
			f := newMonitorFixture(t, 16)
			initial := f.scan(t, nil)
			cur := initial.Head
			switch mode {
			case "head":
				cur.Generation++
			case "rollback":
				f.now = f.now.Add(-time.Second)
			default:
				f.now = initial.NextScan
				end := f.now.Add(ScanInterval)
				if mode == "mid-scan-rollback" {
					end = f.now.Add(-time.Second)
				}
				f.m.state.now = func() time.Time { at := f.now; f.now = end; return at }
			}
			out, err := f.m.Poll(t.Context(), cur, nil)
			if !errors.Is(err, ErrStale) || out.Complete || !out.Stale || !out.NextScan.IsZero() {
				t.Fatal("wrong continuity result", err)
			}
			if mode != "long-scan" {
				if _, err := f.m.Poll(t.Context(), initial.Head, nil); !errors.Is(err, ErrMonitor) {
					t.Fatal("discontinuity did not stop monitor")
				}
			}
			f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_match", "fim_stale", "fim_incomplete")
		})
	}
}

func TestMonitorAuthenticatesBeforeUseAndSerializesPolls(t *testing.T) {
	f := newMonitorFixture(t, 20)
	bad := f.record
	bad.Expected.Generation++
	if _, err := NewMonitor(f.dir, bad, f.log, f.start); !errors.Is(err, ErrHistory) {
		t.Fatal("wrong baseline accepted", err)
	}
	bad = f.record
	bad.Signature = nil
	if _, err := NewMonitor(f.dir, bad, f.log, f.start); !errors.Is(err, ErrApproval) {
		t.Fatal("unsigned baseline accepted", err)
	}
	badCursor := f.start
	badCursor.Identity.NodeID = "other"
	if _, err := NewMonitor(f.dir, f.record, f.log, badCursor); !errors.Is(err, ErrAudit) {
		t.Fatal("different journal identity accepted", err)
	}
	_, other := captureFixture(t)
	if _, err := NewMonitor(other, f.record, f.log, f.start); !errors.Is(err, ErrCaptureScope) {
		t.Fatal("another root accepted", err)
	}
	f.record.Authority.Scope.Paths[0] = "wrong"
	f.record.Authority.PublicKey[0] ^= 1
	f.record.Document[0] ^= 1
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			out, err := f.m.Poll(t.Context(), f.record.Expected, nil)
			if err != nil || out.Cursor.NextSequence != f.start.NextSequence+2 || len(out.Changes) != 0 {
				t.Error("mutable caller state or poll collision", err)
			}
		})
	}
	wg.Wait()
	f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_match")
}

func TestMonitorDeadlineOnEitherClock(t *testing.T) {
	f := newMonitorFixture(t, 24)
	first := f.scan(t, nil)
	f.hints(t, Hints{}, nil)
	f.now = f.now.Add(55 * time.Second)
	f.m.state.due.raw = first.NextScan.Add(-10 * time.Second)
	if got := f.scan(t, nil); !got.Stale {
		t.Fatal("wall time hid an elapsed deadline")
	}
	f.now = f.now.Add(61 * time.Second)
	f.m.state.due.raw = f.now.Add(time.Second)
	if got := f.scan(t, nil); !got.Stale {
		t.Fatal("suspension hid an overdue UTC deadline")
	}
}

func TestMonitorQueuePressureRecoversSelection(t *testing.T) {
	f := newMonitorFixture(t, 24)
	f.scan(t, nil)
	captureWrite(t, f.files, "before", []byte("noise"))
	// Two directory entries per rename, each with a header and name.
	// Exceed the local drain budget without changing kernel settings.
	for range 300 {
		if err := f.files.Rename("before", "after"); err != nil {
			t.Fatal(err)
		}
		if err := f.files.Rename("after", "before"); err != nil {
			t.Fatal(err)
		}
	}
	captureWrite(t, f.files, "monitored.conf", []byte("behind the backlog"))
	got := f.scan(t, nil)
	if !got.Hints.Overflow || !got.Hints.Invalidated || got.ScanOnly || !slices.Equal(got.Changes, []Change{{Content: true}}) {
		t.Fatal("queue pressure suppressed a change")
	}
	f.observations(t, "baseline_proposed", "baseline_approved", "fim_stale", "fim_match", "fim_overflow", "fim_invalidated", "fim_drift")
}

// Independently encoded with compact JSON and signed with OpenSSL using
// the public synthetic package seed. The approved path is now absent.
func TestMonitorIndependentPackageVector(t *testing.T) {
	_, _, a, _, head := goldenApproval(t)
	got := observationDigest(head, []File{{Path: "example.conf"}})
	if got != "3fd6694c365e7cd52b26081ce6e43e50f80d6cbf2c3330e15601def42acf9ec0" {
		t.Fatal("missing entry encoding changed")
	}
	proof := packageFixture(t, a.Scope, head, got, a.From.Add(time.Hour), "deb")
	if fingerprint(proof.Document) != "c12918f691707433ba6e7268e7076625d33d08aca9763a858901807749a2fdf1" ||
		fingerprint(proof.Signature) != "fffc1ab2190e442127f22c3d7eb2ffbfd8c863464abdd84fd0de1aa078f71276" {
		t.Fatal("package document or signing domain changed")
	}
}
