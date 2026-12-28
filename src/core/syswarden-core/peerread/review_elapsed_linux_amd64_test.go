package peerread

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestPeerHistoricalReviewExpiresAcrossReadersAndClockStalls(t *testing.T) {
	for _, scenario := range []string{"age", "short grant", "advanced", "resolver delay", "reused rows"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := setup(t, 2)
				until := f.now.Add(MaxAge)
				if scenario == "short grant" {
					until = f.now.Add(8*time.Second + time.Nanosecond)
					f.auth.Trust.ValidUntil = until
					for i := range f.auth.Peers {
						f.report(t, i, 1, f.now)
					}
				}
				r := replayTestStore(t).open(t, f)
				rows, trust := read(t, r, 2), f.auth.Trust
				if scenario == "reused rows" {
					before := slices.Clone(rows)
					r.current = func() (Authorization, error) {
						slices.Reverse(rows)
						return f.current()
					}
					at, end, err := r.TriageWindow(rows, trust.Scope, trust.Revision)
					if err != ErrAuthority || !at.IsZero() || !end.IsZero() {
						t.Fatal("disclosed a window for a changed population")
					}
					r.current = f.current
					checkTriage(t, r, before, trust, f.now, until, nil)
					return
				}
				if scenario == "advanced" {
					f.now = until.Add(-2 * time.Second)
				}
				requireReview(t, r, rows[0], trust, f.now, until)
				time.Sleep(until.Sub(f.now) - time.Nanosecond)
				checkTriage(t, r, rows, trust, f.now, until, nil)
				if scenario == "resolver delay" {
					r.current = func() (Authorization, error) {
						time.Sleep(time.Nanosecond)
						return f.current()
					}
				} else {
					time.Sleep(time.Nanosecond)
				}
				refuseTriage(t, r, rows, trust, ErrAuthority)
				refuseReview(t, r, rows[1], trust, ErrAuthority)
				if len(r.review.rows) != 0 {
					t.Fatal("expired batch retained for another review")
				}
			})
		})
	}
}

func TestPeerWindowIncludesAuthorizationDelayAfterClockAdvance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setup(t, 2)
		r := replayTestStore(t).open(t, f)
		rows, trust := read(t, r, 2), f.auth.Trust
		f.now = f.now.Add(MaxAge - time.Second)
		r.now = func() time.Time {
			observed := f.now
			time.Sleep(time.Second)
			return observed
		}
		refuseTriage(t, r, rows, trust, ErrAuthority)
		if len(r.review.rows) != 0 {
			t.Fatal("review survived the last second of its grant")
		}
	})
}
