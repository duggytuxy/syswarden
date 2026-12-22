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
	l.failWrite = 2
	var record InterruptedAttempt
	outcome, err := AcquireOnce(t.Context(), l, owner, fixedClock, func(_ context.Context, s FeedSource, _ Conditions) (FetchResponse, VerifiedFeed) {
		record = InterruptedAttempt{
			Reservation: l.checkpoint, FinishedAt: acquisitionNow,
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
