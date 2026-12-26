package feedreview

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func interruptedAttempt(t *testing.T) (*testLedger, PublisherLease, InterruptedAttempt, PublisherLease) {
	t.Helper()
	l, owner := leaseFixture()
	return interruptTransfer(t, l, owner)
}

func interruptTransfer(t *testing.T, l *testLedger, owner PublisherLease) (*testLedger, PublisherLease, InterruptedAttempt, PublisherLease) {
	t.Helper()
	l.failWrite = 2
	var record InterruptedAttempt
	outcome, err := AcquireOnce(t.Context(), l, owner, fixedClock, func(_ context.Context, s FeedSource, _ Conditions) (FetchResponse, VerifiedFeed) {
		record = InterruptedAttempt{
			Reservation: l.checkpoint, ResponseSource: s, FinishedAt: acquisitionNow,
			Status: http.StatusTooManyRequests, RetryAfter: []string{"120"},
		}
		return FetchResponse{Source: s, Status: record.Status, RetryAfter: record.RetryAfter}, VerifiedFeed{}
	})
	if err == nil || outcome != "" || record.Reservation != l.checkpoint || l.checkpoint.ReservedAt != acquisitionNow {
		t.Fatal("lost the exact pending attempt after final write failure")
	}
	next := owner
	next.Epoch++
	next.PublisherSHA256 = reviewRef("replacement").SHA256
	return l, owner, record, next
}

func TestFeedAcquireRecoveryBindsReservedCache(t *testing.T) {
	for name, edit := range map[string]func(*FeedCache){
		"missing":     func(c *FeedCache) { *c = FeedCache{} },
		"lost bytes":  func(c *FeedCache) { c.Bytes = nil },
		"corrupt":     func(c *FeedCache) { c.Bytes[0] ^= 1 },
		"proof":       func(c *FeedCache) { c.Proof.SHA256 = fingerprint([]byte("other")) },
		"observation": func(c *FeedCache) { c.Proof.ObservedAt++ },
		"expiry":      func(c *FeedCache) { c.Proof.ExpiresAt++ },
		"tag":         func(c *FeedCache) { c.ETag = `"another"` },
		"date":        func(c *FeedCache) { c.LastModified = acquisitionDate(acquisitionNow - 1) },
		"restored": func(c *FeedCache) {
			c.Bytes = []byte("prior generation")
			c.Proof.SHA256 = fingerprint(c.Bytes)
			c.Proof.ObservedAt--
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, _, record, next := interruptedAttempt(t)
			original := l.caches[next.Source]
			changed := original.clone()
			edit(&changed)
			// A new fetch could be planned from this state.
			// It cannot stand in for the cache that was actually reserved.
			acquisitionPlan(t, Acquisition{Gate: l.checkpoint.Gate, Cache: changed}, next.Source, acquisitionNow)
			l.caches[next.Source] = changed.clone()
			writes := l.writes
			if err := RecoverInterruptedAcquisition(t.Context(), l, record, next, fixedClock); !errors.Is(err, ErrUnavailable) ||
				l.writes != writes || l.checkpoint != record.Reservation || !changed.same(l.caches[next.Source]) {
				t.Fatal("changed cache released the pending transfer")
			}
			l.caches[next.Source] = original.clone()
			if err := RecoverInterruptedAcquisition(t.Context(), l, record, next, fixedClock); err != nil ||
				!l.checkpoint.quiescent() || !original.same(l.caches[next.Source]) || l.checkpoint.Gate.RetryAt != acquisitionNow+120 {
				t.Fatal("exact cache failed recovery or lost backoff", err)
			}
		})
	}
}

func TestFeedAcquireRecoveryBindsUnconditionalRequest(t *testing.T) {
	for _, name := range []string{"initial", "lost", "damaged", "expired"} {
		t.Run(name, func(t *testing.T) {
			l, owner := leaseFixture()
			c := l.caches[owner.Source].clone()
			switch name {
			case "initial":
				c = FeedCache{}
			case "lost":
				c.Bytes = nil
			case "damaged":
				c.Bytes[0] ^= 1
			case "expired":
				c.Proof.ExpiresAt = acquisitionNow
			}
			l.caches[owner.Source] = c.clone()
			_, _, record, next := interruptTransfer(t, l, owner)
			if err := RecoverInterruptedAcquisition(t.Context(), l, record, next, fixedClock); err != nil ||
				!l.checkpoint.quiescent() || !c.same(l.caches[owner.Source]) {
				t.Fatal("recovery changed the reserved cache", err)
			}
			state := Acquisition{Gate: l.checkpoint.Gate, Cache: l.caches[owner.Source]}
			if acquisitionPlan(t, state, next.Source, acquisitionNow+120).Conditions() != (Conditions{}) {
				t.Fatal("recovery made unverified cache eligible for conditional reuse")
			}
		})
	}
}

func TestFeedAcquireRejectsIncompleteReservation(t *testing.T) {
	l, owner, record, next := interruptedAttempt(t)
	l.checkpoint.ReservedCacheSHA256 = OriginCheckpoint{}.ReservedCacheSHA256
	record.Reservation = l.checkpoint
	if !errors.Is(RecoverInterruptedAcquisition(t.Context(), l, record, next, fixedClock), ErrUnavailable) {
		t.Fatal("missing cache binding accepted")
	}
	l.checkpoint.clearReservation()
	l.checkpoint.ReservedCacheSHA256[0] = 1
	writes := l.writes
	if !errors.Is(HandoffPublisher(t.Context(), l, l.checkpoint, next, fixedClock), ErrUnavailable) {
		t.Fatal("partial reservation permitted handoff")
	}
	_, err := AcquireOnce(t.Context(), l, owner, fixedClock, func(context.Context, FeedSource, Conditions) (FetchResponse, VerifiedFeed) {
		t.Fatal("partial reservation permitted transport")
		return FetchResponse{}, VerifiedFeed{}
	})
	if !errors.Is(err, ErrUnavailable) || writes != l.writes {
		t.Fatal("partial reservation allowed a new attempt")
	}
}

func TestFeedAcquireRecoverInterruptedHandoff(t *testing.T) {
	l, old, record, next := interruptedAttempt(t)
	cache := l.caches[old.Source].clone()
	now := acquisitionNow + 20
	clock := func() int64 { return now }
	if HandoffPublisher(t.Context(), l, l.checkpoint, next, clock) == nil {
		t.Fatal("ordinary handoff discarded an unresolved attempt")
	}
	if err := RecoverInterruptedAcquisition(t.Context(), l, record, next, clock); err != nil {
		t.Fatal(err)
	}
	after := l.checkpoint
	if after.Pending != (FeedSource{}) || after.ReservedAt != 0 || after.Revision != record.Reservation.Revision+1 ||
		after.PublisherSHA256 != next.PublisherSHA256 || after.Epoch != next.Epoch || after.Gate.Failures != 1 ||
		after.Gate.CheckedAt != acquisitionNow || after.Gate.RetryAt != acquisitionNow+120 || !cache.same(l.caches[old.Source]) {
		t.Fatal("incorrect recovery state")
	}
	if RecoverInterruptedAcquisition(t.Context(), l, record, next, clock) == nil || l.checkpoint != after {
		t.Fatal("replayed attempt changed the new owner's gate")
	}
	requests := 0
	fetch := func(_ context.Context, s FeedSource, _ Conditions) (FetchResponse, VerifiedFeed) {
		requests++
		return FetchResponse{Source: s, Status: http.StatusNotModified}, VerifiedFeed{}
	}
	other := next
	other.Source.SourceSHA256 = reviewRef("another source").SHA256
	now = acquisitionNow + 119
	for _, owner := range []PublisherLease{next, other} {
		if _, err := AcquireOnce(t.Context(), l, owner, clock, fetch); !errors.Is(err, ErrCoolingDown) {
			t.Fatal("recovery bypassed the origin delay")
		}
	}
	now++
	if _, err := AcquireOnce(t.Context(), l, old, clock, fetch); !errors.Is(err, ErrUnavailable) || requests != 0 {
		t.Fatal("former publisher regained authority")
	}
	if result, err := AcquireOnce(t.Context(), l, next, clock, fetch); err != nil || result != "reused" || requests != 1 {
		t.Fatal("successor lost the cache or deadline")
	}
}

func TestFeedAcquireRecoveryPreservesFailures(t *testing.T) {
	for _, name := range []string{"server date", "suspended", "duplicate delay", "unverified success", "rejected validators", "sixth failure"} {
		t.Run(name, func(t *testing.T) {
			l, _, record, next := interruptedAttempt(t)
			want := l.caches[next.Source].clone()
			switch name {
			case "server date":
				record.Status = http.StatusServiceUnavailable
				record.Date = acquisitionDate(acquisitionNow - 30)
				record.RetryAfter = []string{acquisitionDate(acquisitionNow + 90)}
			case "suspended":
				record.RetryAfter = []string{"86401"}
			case "duplicate delay":
				record.RetryAfter = []string{"90", "120"}
			case "unverified success":
				record.Status, record.RetryAfter = http.StatusOK, nil
			case "rejected validators":
				record.Status, record.RetryAfter = http.StatusPreconditionFailed, nil
				want.ETag, want.LastModified = "", ""
			case "sixth failure":
				l.checkpoint.Gate.Failures, l.checkpoint.Gate.RetryAt = 5, acquisitionNow
				record.Reservation = l.checkpoint
			}
			if err := RecoverInterruptedAcquisition(t.Context(), l, record, next, fixedClock); err != nil {
				t.Fatal(err)
			}
			gate := l.checkpoint.Gate
			suspend := name == "suspended" || name == "duplicate delay" || name == "sixth failure"
			if !want.same(l.caches[next.Source]) || gate.Failures != record.Reservation.Gate.Failures+1 ||
				gate.Suspended != suspend || gate.RetryAt < acquisitionNow+30 ||
				(name == "server date" && gate.RetryAt != acquisitionNow+120) ||
				(name == "suspended" && gate.RetryAt != acquisitionNow+86401) {
				t.Fatal("interruption refreshed bytes or shortened backoff")
			}
		})
	}
}

func TestFeedAcquireRecoveryRejectsAmbiguousAttempts(t *testing.T) {
	for _, name := range []string{"no attempt", "initial revision", "stale revision", "unknown response", "wrong source", "before reservation", "future",
		"missing start", "pending cooldown", "wrong epoch", "cancelled", "lost write", "lost acknowledgement"} {
		t.Run(name, func(t *testing.T) {
			l, _, record, next := interruptedAttempt(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "no attempt":
				l.checkpoint.Pending = FeedSource{}
				record.Reservation = l.checkpoint
			case "initial revision":
				l.checkpoint.Revision = 1
				record.Reservation = l.checkpoint
			case "stale revision":
				l.checkpoint.Revision++
			case "unknown response":
				record.Status = 0
			case "wrong source":
				next.Source.RepresentationSHA256 = reviewRef("another").SHA256
			case "before reservation":
				record.FinishedAt--
			case "future":
				record.FinishedAt++
			case "missing start":
				l.checkpoint.ReservedAt = 0
				record.Reservation = l.checkpoint
			case "pending cooldown":
				l.checkpoint.Gate.Failures, l.checkpoint.Gate.RetryAt = 1, acquisitionNow+60
				record.Reservation = l.checkpoint
			case "wrong epoch":
				next.Epoch++
			case "cancelled":
				cancel()
			case "lost write":
				l.failWrite = l.writes + 1
			case "lost acknowledgement":
				l.failRead = l.reads + 2
			}
			before := l.checkpoint
			if err := RecoverInterruptedAcquisition(ctx, l, record, next, fixedClock); !errors.Is(err, ErrUnavailable) {
				t.Fatal("ambiguous recovery reported success")
			}
			if name == "lost acknowledgement" {
				if l.checkpoint.Epoch != next.Epoch || l.checkpoint.Gate.RetryAt != acquisitionNow+120 ||
					RecoverInterruptedAcquisition(ctx, l, record, next, fixedClock) == nil {
					t.Fatal("lost receipt repeated the handoff or lost the cooldown")
				}
			} else if l.checkpoint != before {
				t.Fatal("failed recovery changed the reservation")
			}
		})
	}
}

func TestFeedAcquireRecoveryChecksResponseSource(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusOK, http.StatusNotModified, http.StatusPreconditionFailed} {
		for _, cause := range []string{"unknown", "origin", "credentials", "other representation"} {
			t.Run(http.StatusText(status)+"/"+cause, func(t *testing.T) {
				l, _, record, next := interruptedAttempt(t)
				record.Status = status
				switch cause {
				case "unknown":
					record.ResponseSource = FeedSource{}
				case "origin":
					record.ResponseSource.Scope.OriginSHA256 = reviewRef("another origin").SHA256
				case "credentials":
					record.ResponseSource.Scope.CredentialScopeSHA256 = reviewRef("other credentials").SHA256
				case "other representation":
					record.ResponseSource.RepresentationSHA256 = reviewRef("another representation").SHA256
				}
				cache := l.caches[next.Source].clone()
				writes := l.writes
				err := RecoverInterruptedAcquisition(t.Context(), l, record, next, fixedClock)
				if !cache.same(l.caches[next.Source]) {
					t.Fatal("foreign response changed the reserved cache")
				}
				if status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable {
					if !errors.Is(err, ErrUnavailable) || l.writes != writes || l.checkpoint != record.Reservation {
						t.Fatal("unconfirmed response cleared the pending transfer")
					}
					return
				}
				gate := l.checkpoint.Gate
				if err != nil || !l.checkpoint.quiescent() || gate.Failures != 1 || gate.Scope != next.Source.Scope {
					t.Fatal("lost the requested origin during recovery", err)
				}
				if cause == "other representation" {
					if gate.Suspended || gate.RetryAt != acquisitionNow+120 {
						t.Fatal("confirmed origin lost its shared server deadline")
					}
					return
				}
				if !gate.Suspended || gate.RetryAt != 0 {
					t.Fatal("unconfirmed origin supplied a retry deadline")
				}
				later := func() int64 { return acquisitionNow + 600 }
				next.Source.SourceSHA256 = reviewRef("another source").SHA256
				_, err = AcquireOnce(t.Context(), l, next, later, func(context.Context, FeedSource, Conditions) (FetchResponse, VerifiedFeed) {
					t.Fatal("unresolved suspension permitted transport")
					return FetchResponse{}, VerifiedFeed{}
				})
				if !errors.Is(err, ErrSuspended) {
					t.Fatal("successor lost the suspension")
				}
			})
		}
	}
}

func TestFeedAcquireCombinedRetryFieldsPreserveSuspension(t *testing.T) {
	deadline := acquisitionDate(acquisitionNow + 600)
	for _, tc := range []struct {
		name, field string
		suspend     bool
	}{
		{"two delays", "120, 600", true},
		{"date and delay", deadline + ", 120", true},
		{"two dates", deadline + ", " + acquisitionDate(acquisitionNow+720), true},
		{"broken line", "120\r\n 600", true},
		{"single date", deadline, false},
		{"single delay", "600", false},
	} {
		for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
			t.Run(http.StatusText(status)+"/"+tc.name, func(t *testing.T) {
				l, owner := leaseFixture()
				cache := l.caches[owner.Source].clone()
				requests := 0
				fetch := func(_ context.Context, s FeedSource, _ Conditions) (FetchResponse, VerifiedFeed) {
					requests++
					return FetchResponse{Source: s, Failed: true, Status: status, RetryAfter: []string{tc.field}}, VerifiedFeed{}
				}
				result, err := AcquireOnce(t.Context(), l, owner, fixedClock, fetch)
				gate := l.checkpoint.Gate
				if err != nil || requests != 1 || gate.Suspended != tc.suspend || !cache.same(l.caches[owner.Source]) ||
					(tc.suspend && result != "suspended") || (!tc.suspend && (result != "retry" || gate.RetryAt != acquisitionNow+600)) {
					t.Fatal("incorrect retry decision for an incomplete transport response", err)
				}
				recovered, _, record, next := interruptedAttempt(t)
				record.Status, record.RetryAfter = status, []string{tc.field}
				if err := RecoverInterruptedAcquisition(t.Context(), recovered, record, next, fixedClock); err != nil ||
					recovered.checkpoint.Gate != gate || !cache.same(recovered.caches[next.Source]) {
					t.Fatal("recovered response changed the cooldown or prior cache", err)
				}
				next.Source.SourceSHA256 = reviewRef("another source").SHA256
				at := func() int64 { return acquisitionNow + 599 }
				want := ErrCoolingDown
				if tc.suspend {
					want = ErrSuspended
					at = func() int64 { return acquisitionNow + 1000 }
				}
				if _, err := AcquireOnce(t.Context(), recovered, next, at, fetch); !errors.Is(err, want) || requests != 1 {
					t.Fatal("another feed escaped the shared retry restriction")
				}
			})
		}
	}
}
