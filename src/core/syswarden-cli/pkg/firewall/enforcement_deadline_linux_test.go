//go:build linux

package firewall

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// Model the interval between a caller deadline and delivery of its
// cancellation. Deliberately keep Done open through the observation.
type enforcementDeadline struct {
	context.Context
	at time.Time
}

func (d enforcementDeadline) Deadline() (time.Time, bool) { return d.at, true }

func TestEnforcementCallerDeadline(t *testing.T) {
	for _, tc := range []struct {
		name           string
		until, elapsed time.Duration
		commands       int
	}{
		{"already expired", 0, 0, 0},
		{"one tick left", time.Second, time.Second - time.Nanosecond, 3},
		{"exact boundary", time.Second, time.Second, 1},
		{"late cancellation", time.Second, time.Second + time.Nanosecond, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newEnforcementFixture(t)
				ctx := enforcementDeadline{t.Context(), time.Now().Add(tc.until)}
				f.onRead = func() { time.Sleep(tc.elapsed) }
				if tc.elapsed < tc.until {
					f.check(ctx, 7, "matched", "matched")
				} else {
					f.check(ctx, 0, "unknown", "unknown")
				}
				if len(f.commands) != tc.commands {
					t.Fatalf("ran %d commands, want %d", len(f.commands), tc.commands)
				}
				if ctx.Err() != nil {
					t.Fatal("fixture delivered cancellation early")
				}
			})
		})
	}
}

func TestEnforcementDeadlineAtGenerationCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newEnforcementFixture(t)
		ctx := enforcementDeadline{t.Context(), time.Now().Add(time.Second)}
		calls := 0
		factory := func(string) (nftCommandRunner, error) { return f, nil }
		witness := func(context.Context) (*nftListReadback, error) {
			calls++
			if calls == 2 {
				time.Sleep(time.Second)
			}
			return &f.before, nil
		}
		sample, err := observeFirewallStructureWith(ctx, f.lock, factory, witness)
		unknown := FirewallStructure{Input: "unknown", Ingress: "unknown", Forward: "unknown"}
		if calls != 2 || err != errEnforcementUnavailable || sample != unknown {
			t.Fatal("an expired final generation check published an observation")
		}
	})
}

// Separate explicit caller cancellation from delivery to its children.
// Withhold the callback until the reader returns. No deadline has elapsed.
type deferredObserverCancel struct {
	context.Context
	delivery context.Context
}

func (d deferredObserverCancel) Value(any) any { return nil }
func (d deferredObserverCancel) AfterFunc(f func()) func() bool {
	return context.AfterFunc(d.delivery, f)
}

func TestEnforcementParentCancellationBeforeChild(t *testing.T) {
	f := newEnforcementFixture(t)
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	delivery, release := context.WithCancel(t.Context())
	defer release()
	f.onRead = cancel
	f.check(deferredObserverCancel{parent, delivery}, 0, "unknown", "unknown")
	if len(f.commands) != 1 || parent.Err() != context.Canceled {
		t.Fatal("continued reading after the caller cancelled")
	}
}
