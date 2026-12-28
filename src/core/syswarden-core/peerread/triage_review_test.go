package peerread

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func checkTriage(t *testing.T, r *Reader, rows []Row, trust Trust, at, until time.Time, want error) {
	t.Helper()
	before := slices.Clone(rows)
	got, end, err := r.TriageWindow(rows, trust.Scope, trust.Revision)
	if got != at || end != until || err != want {
		t.Fatalf("triage returned (%v, %v, %v), want (%v, %v, %v)", got, end, err, at, until, want)
	}
	if !slices.Equal(rows, before) {
		t.Fatal("triage modified the supplied rows")
	}
}

func refuseTriage(t *testing.T, r *Reader, rows []Row, trust Trust, want error) {
	t.Helper()
	checkTriage(t, r, rows, trust, time.Time{}, time.Time{}, want)
}

func TestTriageWindowHistoricalBatch(t *testing.T) {
	// Advance trusted time explicitly while holding elapsed time fixed
	// at the one-nanosecond boundary. Separate tests advance both clocks.
	synctest.Test(t, triageWindowHistoricalBatch)
}

func triageWindowHistoricalBatch(t *testing.T) {
	f := setup(t, 5)
	r := f.reader(t)
	read(t, r, 5)
	f.now = f.now.Add(time.Second)
	f.report(t, 0, 2, f.now)
	id := func(i int) v5.NodeIdentity { return f.auth.Peers[i].Member.Identity }
	s, err := v5.DecodeNodeSnapshot(f.reports[id(0)].Document)
	if err != nil {
		t.Fatal(err)
	}
	s.Reachability = "unreachable"
	s.LastSuccessfulContact = v5.Field{State: v5.Missing}
	s.ObservedAt.State, s.ClockQuality.State, s.AgentVersion.State = v5.Stale, v5.Stale, v5.Stale
	f.signSnapshot(t, 0, s)
	delete(f.reports, id(1))
	f.auth.Peers[3] = Peer{Member: v5.NodeStateInventoryMember{Identity: id(3)}}
	f.reports[id(4)] = Report{}
	rows := read(t, r, 5)
	if rows[0].entry.CurrentReachability != "unreachable" || rows[0].CurrentUntil().IsZero() ||
		!rows[1].Cached() || rows[1].entry.Reason != "disconnected" ||
		!rows[2].Cached() || rows[2].entry.Reason != "replay" ||
		!matchesUnavailable(rows[3], id(3), "missing_report") ||
		!matchesUnavailable(rows[4], id(4), "report_rejected") {
		t.Fatal("expected a mixed batch of historical observations")
	}
	trust := f.auth.Trust
	deadline := f.now.Add(MaxAge)
	r.fetch = func(context.Context, v5.NodeIdentity) (Report, error) {
		t.Error("triage fetched a report")
		return Report{}, ErrDisconnected
	}
	lookups, clocks := 0, 0
	r.current = func() (Authorization, error) {
		lookups++
		if lookups == 1 {
			refuseTriage(t, r, rows, trust, ErrBusy)
			refuseReview(t, r, rows[1], trust, ErrBusy)
			feedRequest{publisher: rows[0], consumer: rows[1], trust: trust}.deny(t, r, ErrBusy)
			if out, err := r.Refresh(t.Context()); err != ErrBusy || out != nil {
				t.Fatal("refresh overlapped triage", err)
			}
		}
		return f.current()
	}
	r.now = func() time.Time {
		clocks++
		return f.now
	}
	f.now = rows[0].CurrentUntil()
	checkTriage(t, r, rows, trust, f.now, deadline, nil)
	if lookups != 1 || clocks != 1 {
		t.Fatal("triage did not use exactly one authorization and clock lookup")
	}
	f.now = deadline.Add(-time.Nanosecond)
	checkTriage(t, r, rows, trust, f.now, deadline, nil)
	if lookups != 2 || clocks != 2 {
		t.Fatal("a repeated review reused a prior authorization")
	}
	f.now = deadline
	refuseTriage(t, r, rows, trust, ErrAuthority)
}

func TestTriageWindowExactBatchAndScope(t *testing.T) {
	f := setup(t, 3)
	r, other := f.reader(t), f.reader(t)
	trust := f.auth.Trust
	read(t, r, 3)
	read(t, other, 3)
	// All batches below have identical public fields and assessment times.
	prior := read(t, r, 3)
	foreign := read(t, other, 3)
	rows := read(t, r, 3)
	for name, bad := range map[string][]Row{
		"nil": nil, "empty": {}, "prefix": rows[:2], "suffix": rows[1:],
		"omission": {rows[0], rows[2]}, "extra": append(slices.Clone(rows), rows[0]),
		"duplicate": {rows[0], rows[0], rows[2]}, "reordered": {rows[1], rows[0], rows[2]},
		"zero": {rows[0], {}, rows[2]}, "prior": prior, "foreign": foreign,
		"prior row": {rows[0], prior[1], rows[2]}, "foreign row": {rows[0], rows[1], foreign[2]},
	} {
		t.Run(name, func(t *testing.T) {
			refuseTriage(t, r, bad, trust, ErrAuthority)
		})
	}
	for name, change := range map[string]func([]Row, *Trust){
		"entry":        func(b []Row, _ *Trust) { b[1].entry.Reason = "changed" },
		"cache":        func(b []Row, _ *Trust) { b[1].cached = false },
		"deadline":     func(b []Row, _ *Trust) { b[1].until = f.now },
		"stamp":        func(b []Row, _ *Trust) { b[1].assessment = nil },
		"scope name":   func(_ []Row, tr *Trust) { tr.Scope.Ref = "other" },
		"scope digest": func(_ []Row, tr *Trust) { tr.Scope.SHA256 = strings.Repeat("b", 64) },
		"revision":     func(_ []Row, tr *Trust) { tr.Revision++ },
	} {
		t.Run(name, func(t *testing.T) {
			bad, requested := slices.Clone(rows), trust
			change(bad, &requested)
			refuseTriage(t, r, bad, requested, ErrAuthority)
		})
	}
	// Caller mistakes do not invalidate an otherwise authorized batch.
	exact := slices.Clone(rows)
	rows[0] = Row{}
	checkTriage(t, r, exact, trust, f.now, f.now.Add(MaxAge), nil)
}

func TestTriageWindowRefreshAndExpiry(t *testing.T) {
	// Advance trusted time explicitly while holding elapsed time fixed
	// at the one-nanosecond boundary. Separate tests advance both clocks.
	synctest.Test(t, triageWindowRefreshAndExpiry)
}

func triageWindowRefreshAndExpiry(t *testing.T) {
	f := setup(t, 1)
	f.auth.Trust.ValidUntil = f.now.Add(8*time.Second + time.Nanosecond)
	f.report(t, 0, 1, f.now)
	r, trust := f.reader(t), f.auth.Trust
	refuseTriage(t, nil, nil, trust, ErrConfig)
	refuseTriage(t, &Reader{}, nil, trust, ErrConfig)
	refuseTriage(t, r, nil, trust, ErrAuthority)
	empty := setup(t, 1)
	empty.auth.Peers = nil
	emptyReader := empty.reader(t)
	refuseTriage(t, emptyReader, read(t, emptyReader, 0), empty.auth.Trust, ErrAuthority)

	rows := read(t, r, 1)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := r.Refresh(ctx); err != context.Canceled || out != nil {
		t.Fatal("canceled refresh returned rows", err)
	}
	refuseTriage(t, r, rows, trust, ErrAuthority)
	rows = read(t, r, 1)
	r.current = func() (Authorization, error) {
		refuseTriage(t, r, rows, trust, ErrBusy)
		return Authorization{}, ErrDisconnected
	}
	denied(t, r)
	r.current = f.current
	refuseTriage(t, r, rows, trust, ErrAuthority)
	rows = read(t, r, 1)
	f.now = trust.ValidUntil.Add(-time.Nanosecond)
	checkTriage(t, r, rows, trust, f.now, trust.ValidUntil, nil)
	f.now = trust.ValidUntil
	refuseTriage(t, r, rows, trust, ErrAuthority)
}

func TestTriageWindowAuthorityLoss(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *fixture, *Reader){
		"lookup": func(_ *testing.T, _ *fixture, r *Reader) {
			r.current = func() (Authorization, error) { return Authorization{}, ErrDisconnected }
		},
		"revocation": func(t *testing.T, f *fixture, _ *Reader) {
			members := f.auth.Snapshot.Registry.Members()
			members[0].Status = "revoked"
			f.registry(t, members)
		},
		"clock rollback": func(_ *testing.T, f *fixture, _ *Reader) { f.now = f.now.Add(-time.Nanosecond) },
		"revision":       func(_ *testing.T, f *fixture, _ *Reader) { f.auth.Trust.Revision++ },
		"scope":          func(_ *testing.T, f *fixture, _ *Reader) { f.auth.Trust.Scope.Ref = "other" },
		"membership":     func(_ *testing.T, f *fixture, _ *Reader) { f.auth.Peers = f.auth.Peers[:2] },
		"order":          func(_ *testing.T, f *fixture, _ *Reader) { slices.Reverse(f.auth.Peers) },
		"selection":      func(_ *testing.T, f *fixture, _ *Reader) { f.auth.Peers[2].Sequence++ },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, 3)
			r := f.reader(t)
			rows := read(t, r, 3)
			prior, now := f.auth, f.now
			prior.Peers = slices.Clone(prior.Peers)
			change(t, f, r)
			refuseTriage(t, r, rows, prior.Trust, ErrAuthority)
			f.auth, f.now, r.current = prior, now, f.current
			refuseTriage(t, r, rows, prior.Trust, ErrAuthority)
			refuseReview(t, r, rows[0], prior.Trust, ErrAuthority)
		})
	}
}
