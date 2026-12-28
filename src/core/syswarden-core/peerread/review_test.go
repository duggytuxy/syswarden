package peerread

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func requireReview(t *testing.T, r *Reader, row Row, trust Trust, now, deadline time.Time) {
	t.Helper()
	at, until, err := r.ReviewWindow(row, trust.Scope.SHA256, trust.Revision)
	if err != nil || at != now || until != deadline {
		t.Fatal("incorrect historical review interval", err)
	}
}

func refuseReview(t *testing.T, r *Reader, row Row, trust Trust, want error) {
	t.Helper()
	at, until, err := r.ReviewWindow(row, trust.Scope.SHA256, trust.Revision)
	if !errors.Is(err, want) || !at.IsZero() || !until.IsZero() {
		t.Fatal("invalid review returned a window or the wrong error", err)
	}
}

func TestReviewWindowDeadlines(t *testing.T) {
	// Advance trusted time explicitly while holding elapsed time fixed
	// at the one-nanosecond boundary. Separate tests advance both clocks.
	synctest.Test(t, reviewWindowDeadlines)
}

func reviewWindowDeadlines(t *testing.T) {
	f := setup(t, 1)
	r := f.reader(t)
	calls := 0
	r.current = func() (Authorization, error) {
		calls++
		if calls == 2 {
			f.now = f.now.Add(500 * time.Millisecond)
		}
		return f.auth, nil
	}
	row := read(t, r, 1)[0]
	r.fetch = func(context.Context, v5.NodeIdentity) (Report, error) {
		t.Error("review fetched a new report")
		return Report{}, ErrDisconnected
	}
	deadline := f.now.Add(90 * time.Second)
	f.now = f.now.Add(time.Second)
	requireReview(t, r, row, f.auth.Trust, f.now, deadline)
	f.now = deadline.Add(-time.Nanosecond)
	requireReview(t, r, row, f.auth.Trust, f.now, deadline)
	if calls != 4 || row.CurrentUntil().After(f.now) {
		t.Fatal("review skipped reauthorization or extended live reachability")
	}
	f.now = deadline
	refuseReview(t, r, row, f.auth.Trust, ErrAuthority)

	f = setup(t, 1)
	f.auth.Trust.ValidUntil = f.now.Add(8*time.Second + time.Nanosecond)
	f.report(t, 0, 1, f.now)
	r = f.reader(t)
	row = read(t, r, 1)[0]
	deadline = f.auth.Trust.ValidUntil
	f.now = deadline.Add(-time.Nanosecond)
	requireReview(t, r, row, f.auth.Trust, f.now, deadline)
	f.now = deadline
	refuseReview(t, r, row, f.auth.Trust, ErrAuthority)
}

func TestReviewWindowLatestReaderAndRow(t *testing.T) {
	f := setup(t, 2)
	f.auth.Peers[1] = Peer{Member: v5.NodeStateInventoryMember{Identity: f.auth.Peers[1].Member.Identity}}
	r := f.reader(t)
	rows := read(t, r, 2)
	first, missing := rows[0], rows[1]
	rows[0] = Row{}
	trust := f.auth.Trust
	requireReview(t, r, first, trust, f.now, f.now.Add(MaxAge))
	other := f.reader(t)
	read(t, other, 2)
	refuseReview(t, other, first, trust, ErrAuthority)
	refuseReview(t, r, Row{}, trust, ErrAuthority)
	changed := first
	changed.entry.CurrentReachability = "unknown"
	refuseReview(t, r, changed, trust, ErrAuthority)
	changed = first
	changed.cached = true
	refuseReview(t, r, changed, trust, ErrAuthority)
	changed = first
	changed.until = changed.until.Add(time.Second)
	refuseReview(t, r, changed, trust, ErrAuthority)
	wrong := trust
	wrong.Scope.SHA256 = strings.Repeat("b", 64)
	refuseReview(t, r, first, wrong, ErrAuthority)
	wrong = trust
	wrong.Revision++
	refuseReview(t, r, first, wrong, ErrAuthority)

	// The missing row has identical public fields and the same assessment
	// time in both batches. Only the exact latest copy may be reviewed.
	rows = read(t, r, 2)
	refuseReview(t, r, missing, trust, ErrAuthority)
	if !rows[0].Cached() || rows[0].entry.ReportState != v5.Stale || rows[1].entry.ReportState != v5.Unavailable {
		t.Fatal("expected historical and missing rows")
	}
	for _, row := range rows {
		requireReview(t, r, row, trust, f.now, f.now.Add(MaxAge))
		if !row.CurrentUntil().IsZero() || row.entry.CurrentReachability != "unknown" {
			t.Fatal("historical review implied current reachability")
		}
	}
}

func TestReviewWindowAuthorityLoss(t *testing.T) {
	for name, change := range map[string]func(*fixture, *Reader){
		"rollback": func(f *fixture, _ *Reader) { f.now = f.now.Add(-time.Nanosecond) },
		"revoked": func(f *fixture, _ *Reader) {
			members := f.auth.Snapshot.Registry.Members()
			members[0].Status = "revoked"
			f.registry(t, members)
		},
		"lookup": func(_ *fixture, r *Reader) {
			r.current = func() (Authorization, error) { return Authorization{}, ErrDisconnected }
		},
		"revision":           func(f *fixture, _ *Reader) { f.auth.Trust.Revision++ },
		"same digest":        func(f *fixture, _ *Reader) { f.auth.Trust.Scope.Ref = "other" },
		"grant":              func(f *fixture, _ *Reader) { f.auth.Trust.ValidUntil = f.now.Add(time.Minute) },
		"order":              func(f *fixture, _ *Reader) { slices.Reverse(f.auth.Peers) },
		"membership":         func(f *fixture, _ *Reader) { f.auth.Peers = f.auth.Peers[:1] },
		"neighbor selection": func(f *fixture, _ *Reader) { f.auth.Peers[1].Sequence++ },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, 2)
			r := f.reader(t)
			row := read(t, r, 2)[0]
			prior, now := f.auth, f.now
			prior.Peers = slices.Clone(prior.Peers)
			change(f, r)
			refuseReview(t, r, row, f.auth.Trust, ErrAuthority)
			f.auth, f.now, r.current = prior, now, f.current
			refuseReview(t, r, row, prior.Trust, ErrAuthority)
		})
	}
}

func TestReviewWindowFailedRefresh(t *testing.T) {
	f := setup(t, 1)
	r := f.reader(t)
	row := read(t, r, 1)[0]
	refuseReview(t, nil, row, f.auth.Trust, ErrConfig)
	refuseReview(t, &Reader{}, row, f.auth.Trust, ErrConfig)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if rows, err := r.Refresh(ctx); !errors.Is(err, context.Canceled) || rows != nil {
		t.Fatal("canceled refresh returned rows", err)
	}
	refuseReview(t, r, row, f.auth.Trust, ErrAuthority)
	row = read(t, r, 1)[0]
	r.current = func() (Authorization, error) {
		refuseReview(t, r, row, f.auth.Trust, ErrBusy)
		return Authorization{}, ErrDisconnected
	}
	denied(t, r)
	r.current = f.current
	refuseReview(t, r, row, f.auth.Trust, ErrAuthority)
}

func TestSelectionWithdrawalRetiresOnlyAffectedCache(t *testing.T) {
	for _, boundary := range []string{"review", "batch", "canceled refresh"} {
		t.Run(boundary, func(t *testing.T) {
			f := setup(t, 2)
			r := f.reader(t)
			rows := read(t, r, 2)
			prior := f.auth.Peers[1]
			id := prior.Member.Identity
			f.auth.Peers[1] = Peer{Member: v5.NodeStateInventoryMember{Identity: id}}
			switch boundary {
			case "review":
				refuseReview(t, r, rows[0], f.auth.Trust, ErrAuthority)
			case "batch":
				at, until, err := r.TriageWindow(rows, f.auth.Trust.Scope, f.auth.Trust.Revision)
				if err != ErrAuthority || !at.IsZero() || !until.IsZero() {
					t.Fatal("selection withdrawal left the batch reviewable", err)
				}
			case "canceled refresh":
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				r.current = func() (Authorization, error) {
					cancel()
					return f.current()
				}
				if got, err := r.Refresh(ctx); !errors.Is(err, context.Canceled) || got != nil {
					t.Fatal("canceled refresh disclosed rows", err)
				}
				r.current = f.current
			}
			f.auth.Peers[1] = prior
			refuseReview(t, r, rows[1], f.auth.Trust, ErrAuthority)
			// Restoring the old selection and valid signature must not
			// revive withdrawn fields or forget the accepted sequence.
			rows = read(t, r, 2)
			if !matchesUnavailable(rows[1], id, "replay") || !rows[0].Cached() || rows[0].entry.ReportState != v5.Stale {
				t.Fatal("withdrawal revived retired data or lost an eligible neighbor")
			}
			f.now = f.now.Add(time.Second)
			f.report(t, 1, 2, f.now)
			if row := read(t, r, 2)[1]; row.Cached() || row.entry.ReportState != v5.Present {
				t.Fatal("new authenticated report failed to recover")
			}
		})
	}
}

func TestAmbiguousPeerFailureWithholdsHistory(t *testing.T) {
	f := setup(t, 5)
	r := f.reader(t)
	read(t, r, 5)
	r.fetch = func(_ context.Context, id v5.NodeIdentity) (Report, error) {
		switch id {
		case f.auth.Peers[0].Member.Identity:
			return Report{}, errors.Join(ErrDisconnected, ErrAuthority)
		case f.auth.Peers[1].Member.Identity:
			return Report{}, errors.Join(context.DeadlineExceeded, ErrAuthority)
		case f.auth.Peers[2].Member.Identity:
			return f.reports[id], ErrDisconnected
		case f.auth.Peers[3].Member.Identity:
			return Report{Signature: []byte{1}}, context.DeadlineExceeded
		default:
			return Report{}, ErrDisconnected
		}
	}
	rows := read(t, r, 5)
	for i, row := range rows[:4] {
		if !matchesUnavailable(row, f.auth.Peers[i].Member.Identity, "report_rejected") {
			t.Fatal("ambiguous failure disclosed historical fields", i)
		}
	}
	if !rows[4].Cached() || rows[4].entry.ReportState != v5.Stale {
		t.Fatal("clean disconnect lost its historical fallback")
	}
	r.fetch = f.fetch
	for i, row := range read(t, r, 5)[:4] {
		if !matchesUnavailable(row, f.auth.Peers[i].Member.Identity, "replay") {
			t.Fatal("retry revived rejected fields", i)
		}
	}
}
