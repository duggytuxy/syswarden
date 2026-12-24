package integrity

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	contracts "syswarden-core/contracts/v5"
)

type auditFixtureEntry struct {
	at        time.Time
	code, ref string
}

// Generate a valid chain for each alternate history. A failure should
// exercise decision verification, not just detect corrupt frame bytes.
func auditFixtureGroup(t *testing.T, start contracts.JournalCursor, entries ...auditFixtureEntry) ([]byte, contracts.JournalCursor) {
	t.Helper()
	var data []byte
	for _, entry := range entries {
		payload, err := encodeIntegrityEvent(start, entry.at, entry.code, entry.ref, contracts.Field{State: contracts.Unavailable})
		if err != nil {
			t.Fatal(err)
		}
		frame, next, err := contracts.EncodeEventJournalFrame(payload, start)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, frame...)
		start = next
	}
	return data, start
}

func TestIntegrityBaselineAuditRequiresExactDecisions(t *testing.T) {
	f := newMonitorFixture(t, 12)
	snap, err := f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if pos, err := VerifyBaselineAudit(f.record, snap.Start, snap.End, snap.Data); err != nil || pos.cursor != f.start {
		t.Fatal("lost acknowledged approval", err)
	}
	refuse := func(start, end contracts.JournalCursor, data []byte) {
		t.Helper()
		if pos, err := VerifyBaselineAudit(f.record, start, end, data); err == nil || pos != (AuditPosition{}) {
			t.Fatal("invalid baseline history yielded a position")
		}
	}
	refuse(snap.Start, snap.End, snap.Data[:len(snap.Data)-1])
	p := auditFixtureEntry{f.now, "baseline_proposed", fingerprint(f.record.Document)}
	a := auditFixtureEntry{f.now, "baseline_approved", f.record.Expected.RecordSHA256}
	for _, entries := range [][]auditFixtureEntry{
		{a}, {a, p}, {p, p, a},
		{{f.now, p.code, a.ref}, a}, {p, {f.now, a.code, p.ref}},
		{{f.now.Add(-time.Nanosecond), p.code, p.ref}, a},
		{{f.now.Add(time.Second), p.code, p.ref}, a},
		{p, {f.now.Add(ApprovalLifetime), a.code, a.ref}},
	} {
		data, end := auditFixtureGroup(t, snap.Start, entries...)
		refuse(snap.Start, end, data)
	}
	foreign := snap.Start
	foreign.Identity.Epoch = "other"
	data, end := auditFixtureGroup(t, foreign, p, a)
	refuse(foreign, end, data)
}

func TestIntegritySessionRejectsClockBeforeProposalDecision(t *testing.T) {
	for _, stage := range []string{"before capture", "during capture"} {
		t.Run(stage, func(t *testing.T) {
			f := newApproval(t, 4)
			at := f.now.Add(2 * time.Second)
			calls := 0
			f.session.state.now = func() time.Time {
				calls++
				if calls == 1 {
					return f.now
				}
				return at
			}
			doc, sig := f.proposal(t)
			// The clock remains inside the signed window but precedes
			// the decision that actually made the proposal available.
			reverse := func() { at = at.Add(-time.Nanosecond) }
			var ctx context.Context = t.Context()
			if stage == "before capture" {
				reverse()
			} else {
				ctx = &moveOnCheck{Context: ctx, move: reverse}
			}
			if got, err := f.session.Approve(ctx, f.dir, doc, sig, f.auth); !errors.Is(err, ErrExpired) || got != (Head{}) {
				t.Fatal("accepted out-of-order decision", err)
			}
			if got, _, err := f.session.Current(); err != nil || got != f.before {
				t.Fatal("clock reversal changed the protected head", err)
			}
			f.observations(t, "baseline_proposed", "baseline_expired")
		})
	}
}

func auditStart(t *testing.T, f *monitorFixture) (AuditPosition, int) {
	t.Helper()
	snap, err := f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	pos, err := VerifyBaselineAudit(f.record, snap.Start, f.start, snap.Data)
	if err != nil {
		t.Fatal(err)
	}
	return pos, len(snap.Data)
}

func TestIntegrityScanAuditPreservesLossAcrossRestart(t *testing.T) {
	f := newMonitorFixture(t, 24)
	pos, offset := auditStart(t, f)
	check := func(out Observation, proof *PackageEvidence) ScanAudit {
		t.Helper()
		snap, err := f.log.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		got, err := pos.VerifyScan(f.record, out.PrivateFiles(), out.Cursor, snap.Data[offset:], proof)
		if err != nil || got.Complete != out.Complete || got.Stale != out.Stale ||
			got.Overflow != out.Hints.Overflow || got.Invalidated != out.Hints.Invalidated ||
			got.ScanOnly != out.ScanOnly || !got.At.Equal(out.Finished) || got.Next.cursor != out.Cursor ||
			!slices.Equal(got.Comparison.Changes, out.Changes) {
			t.Fatal("audit changed scan coverage or result", err)
		}
		pos, offset = got.Next, len(snap.Data)
		return got
	}
	f.hints(t, Hints{Overflow: true, Invalidated: true}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	incomplete, err := f.m.Poll(ctx, f.record.Expected, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("missing cancellation", err)
	}
	lost := check(incomplete, nil)
	if lost.Complete || !lost.Stale || !lost.Overflow || !lost.Invalidated || !lost.ScanOnly || lost.Comparison.Manager != "" {
		t.Fatal("incomplete group hid loss or claimed attribution")
	}
	f.restart(t, incomplete.Cursor)
	f.now = f.now.Add(time.Second)
	out := f.scan(t, nil)
	data, end := auditFixtureGroup(t, lost.Next.cursor,
		auditFixtureEntry{out.Finished, "fim_match", out.ObservationSHA256})
	if got, err := lost.Next.VerifyScan(f.record, out.PrivateFiles(), end, data, nil); !errors.Is(err, ErrAudit) || !reflect.DeepEqual(got, ScanAudit{}) {
		t.Fatal("incomplete startup scan allowed a match without a stale warning")
	}
	first := check(out, nil)
	if !first.Stale || !first.Complete || first.Comparison.Manager != "unknown" {
		t.Fatal("restart implied uninterrupted coverage")
	}
	captureWrite(t, f.files, "monitored.conf", []byte("synthetic-change"))
	f.hints(t, Hints{Dirty: true}, nil)
	drift := f.scan(t, nil)
	check(drift, nil)
	proof := packageFixture(t, f.auth.Scope, drift.Head, drift.ObservationSHA256, f.now, "rpm")
	f.hints(t, Hints{Overflow: true}, nil)
	attributed := check(f.scan(t, proof), proof)
	if !attributed.Overflow || attributed.Comparison.Manager != "rpm" || len(attributed.Comparison.Changes) != 1 {
		t.Fatal("drift attribution obscured an overflow")
	}
}

func TestIntegrityScanAuditKeepsClockBoundary(t *testing.T) {
	f := newMonitorFixture(t, 16)
	pos, offset := auditStart(t, f)
	f.now = f.now.Add(time.Second)
	out := f.scan(t, nil)
	snap, err := f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	first, err := pos.VerifyScan(f.record, out.PrivateFiles(), out.Cursor, snap.Data[offset:], nil)
	if err != nil {
		t.Fatal(err)
	}
	offset = len(snap.Data)
	f.now = f.now.Add(-time.Nanosecond)
	incomplete, err := f.m.Poll(t.Context(), f.record.Expected, nil)
	if !errors.Is(err, ErrStale) {
		t.Fatal("clock reversal did not stop the monitor", err)
	}
	snap, err = f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	lost, err := first.Next.VerifyScan(f.record, nil, incomplete.Cursor, snap.Data[offset:], nil)
	if err != nil || !lost.Stale || lost.Complete || !lost.At.Equal(f.now) {
		t.Fatal("lost the clock reversal warning", err)
	}
	data, end := auditFixtureGroup(t, lost.Next.cursor,
		auditFixtureEntry{first.At, "fim_match", out.ObservationSHA256})
	if got, err := lost.Next.VerifyScan(f.record, out.PrivateFiles(), end, data, nil); !errors.Is(err, ErrAudit) || !reflect.DeepEqual(got, ScanAudit{}) {
		t.Fatal("clock reversal allowed a restart without a stale warning")
	}
	// A genuine warning can predate the last successful comparison.
	// It must not move the earliest acceptable comparison time back.
	restart := func(at time.Time) (ScanAudit, error) {
		data, end := auditFixtureGroup(t, lost.Next.cursor,
			auditFixtureEntry{at, "fim_stale", f.record.Expected.RecordSHA256},
			auditFixtureEntry{at, "fim_match", out.ObservationSHA256})
		return lost.Next.VerifyScan(f.record, out.PrivateFiles(), end, data, nil)
	}
	if got, err := restart(f.now); !errors.Is(err, ErrAudit) || !reflect.DeepEqual(got, ScanAudit{}) {
		t.Fatal("accepted a comparison before the previous scan")
	}
	if got, err := restart(first.At); err != nil || !got.Complete || !got.Stale {
		t.Fatal("refused a restart after clock recovery", err)
	}
}

func TestIntegrityScanAuditRefusesAmbiguousGroups(t *testing.T) {
	f := newMonitorFixture(t, 16)
	pos, offset := auditStart(t, f)
	out := f.scan(t, nil)
	snap, err := f.log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	files := out.PrivateFiles()
	refuse := func(at AuditPosition, data []byte, end contracts.JournalCursor) {
		t.Helper()
		if got, err := at.VerifyScan(f.record, files, end, data, nil); err == nil || !reflect.DeepEqual(got, ScanAudit{}) {
			t.Fatal("incomplete or conflicting group released a result")
		}
	}
	group := snap.Data[offset:]
	refuse(pos, group[:len(group)-1], out.Cursor)
	refuse(AuditPosition{}, group, out.Cursor)
	ok, err := pos.VerifyScan(f.record, files, out.Cursor, group, nil)
	if err != nil {
		t.Fatal(err)
	}
	refuse(ok.Next, group, out.Cursor)
	ref := f.record.Expected.RecordSHA256
	stale := auditFixtureEntry{f.now, "fim_stale", ref}
	match := auditFixtureEntry{f.now, "fim_match", out.ObservationSHA256}
	overflow := auditFixtureEntry{f.now, "fim_overflow", ref}
	for _, entries := range [][]auditFixtureEntry{
		{stale}, {match}, {stale, overflow}, {overflow, stale, match}, {stale, overflow, overflow, match},
		{stale, match, match}, {stale, {f.now, "fim_incomplete", ref}},
		{{f.now.Add(time.Nanosecond), stale.code, ref}, match},
		{{f.now, stale.code, match.ref}, match}, {stale, {f.now, "fim_drift", match.ref}},
	} {
		data, end := auditFixtureGroup(t, pos.cursor, entries...)
		refuse(pos, data, end)
	}
}
