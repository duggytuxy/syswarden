package feedreview

import (
	"bytes"
	"context"
	"math"

	v5 "syswarden-core/contracts/v5"
)

// PublisherLease comes from the current authenticated publisher policy.
// ExpiresAt is exclusive. A consumer has no lease. The origin ledger is
// independent of this input and must fence publisher replacement.
type PublisherLease struct {
	Source               FeedSource
	PublisherSHA256      string
	Epoch                uint64
	ValidFrom, ExpiresAt int64
}

// OriginCheckpoint is shared by every feed in one credential and origin
// scope. Only an external enrollment may initialize a checkpoint. Changing
// publisher must retain the cooldown and resolve any pending request first.
type OriginCheckpoint struct {
	Gate            Cooldown
	PublisherSHA256 string
	Epoch, Revision uint64
	Pending         FeedSource
}

// AcquisitionLedger must authenticate reads and atomically compare the
// complete origin checkpoint before committing the next one and the named
// cache. Every cache mutation must also advance the shared revision. Return
// success only after durable commit. Never clear pending state on timeout.
type AcquisitionLedger interface {
	Read(FeedSource) (OriginCheckpoint, FeedCache, bool)
	Swap(FeedSource, OriginCheckpoint, OriginCheckpoint, FeedCache) bool
}

// FetchOne represents exactly one independently authorized transport
// attempt and local validation. The adapter must not retry or redirect.
// Report any Retry-After fields even if validation or cancellation failed.
type FetchOne func(context.Context, FeedSource, Conditions) (FetchResponse, VerifiedFeed)

func (l PublisherLease) current(c OriginCheckpoint, now int64) bool {
	return l.Source.Scope == c.Gate.Scope && l.Epoch != 0 && l.Epoch == c.Epoch &&
		approvalPin(l.PublisherSHA256) && l.PublisherSHA256 == c.PublisherSHA256 &&
		l.ValidFrom > 0 && l.ValidFrom <= now && now < l.ExpiresAt && l.ExpiresAt <= acquisitionLastSecond
}

func (c FeedCache) clone() FeedCache {
	c.Bytes = bytes.Clone(c.Bytes)
	return c
}

func (c FeedCache) same(other FeedCache) bool {
	return c.Proof == other.Proof && c.ETag == other.ETag &&
		c.LastModified == other.LastModified && bytes.Equal(c.Bytes, other.Bytes)
}

// AcquireOnce fences one attempt across competing sources and publisher
// instances. Interrupted or uncertain writes require independent recovery.
// A returned decision never authorizes activation or distribution.
func AcquireOnce(ctx context.Context, ledger AcquisitionLedger, lease PublisherLease, clock func() int64, fetch FetchOne) (string, error) {
	if ctx == nil || ctx.Err() != nil || ledger == nil || fetch == nil || clock == nil ||
		!approvalPin(lease.Source.SourceSHA256) || !approvalPin(lease.Source.RepresentationSHA256) ||
		!approvalPin(lease.Source.Scope.OriginSHA256) || !approvalPin(lease.Source.Scope.CredentialScopeSHA256) {
		return "", ErrUnavailable
	}
	source := lease.Source
	previous, cache, ok := ledger.Read(source)
	if !ok || previous.Revision == 0 || previous.Revision > math.MaxUint64-2 ||
		previous.Pending != (FeedSource{}) || len(cache.Bytes) > v5.MaxFeedPartBytes {
		return "", ErrUnavailable
	}
	// No mutable cache bytes are shared across ledger, clock and transport calls.
	state := Acquisition{Gate: previous.Gate, Cache: cache.clone()}
	start := clock()
	if !lease.current(previous, start) || ctx.Err() != nil {
		return "", ErrUnavailable
	}
	plan, err := state.Plan(source, start)
	if err != nil {
		return "", err
	}
	pending := previous
	pending.Revision++
	pending.Pending = source
	if ctx.Err() != nil || !ledger.Swap(source, previous, pending, state.Cache.clone()) {
		return "", ErrUnavailable
	}
	// Observe the reservation again before releasing a transport request.
	seen, reserved, ok := ledger.Read(source)
	if !ok || seen != pending || !reserved.same(state.Cache) {
		return "", ErrUnavailable
	}
	ready := clock()
	if ready < start || !lease.current(seen, ready) || ctx.Err() != nil || !reserved.same(state.Cache) {
		return "", ErrUnavailable
	}
	// A slow reservation may have outlived the cached representation.
	if ready != start {
		plan, err = state.Plan(source, ready)
		if err != nil {
			return "", err
		}
	}
	response, proof := fetch(ctx, source, plan.Conditions())
	if len(response.Bytes) > v5.MaxFeedPartBytes {
		response.Bytes = nil
		response.Failed = true
	} else {
		response.Bytes = bytes.Clone(response.Bytes)
	}
	if len(response.RetryAfter) == 1 {
		response.RetryAfter = []string{response.RetryAfter[0]}
	}
	end := clock()
	if end < ready || !lease.current(pending, end) {
		// A stale publisher cannot clear its reservation, even on a 200.
		return "", ErrUnavailable
	}
	if ctx.Err() != nil {
		response.Failed = true
	}
	next, outcome := plan.Finish(end, response, proof)
	complete := pending
	complete.Revision++
	complete.Pending = FeedSource{}
	complete.Gate = next.Gate
	expected := next.Cache.clone()
	if !ledger.Swap(source, pending, complete, next.Cache) {
		return "", ErrUnavailable
	}
	// An expired lease cannot release a success after a slow final write.
	final, stored, ok := ledger.Read(source)
	if !ok || final != complete || !stored.same(expected) {
		return "", ErrUnavailable
	}
	delivered := clock()
	if delivered < end || !lease.current(complete, delivered) || ctx.Err() != nil || !stored.same(expected) ||
		((outcome == "changed" || outcome == "reused" || outcome == "unchanged") && delivered >= expected.Proof.ExpiresAt) {
		return "", ErrUnavailable
	}
	return outcome, nil
}

// HandoffPublisher commits an independently approved replacement against
// the exact quiescent origin checkpoint. The caller must fence the former
// publisher and authenticate both the checkpoint and successor lease. Never
// use this operation to clear a reservation, suspension or retry deadline.
// An error after Swap requires reconciliation before another attempt.
func HandoffPublisher(ctx context.Context, ledger AcquisitionLedger, expected OriginCheckpoint, successor PublisherLease, clock func() int64) error {
	source := successor.Source
	if ctx == nil || ctx.Err() != nil || ledger == nil || clock == nil ||
		expected.Pending != (FeedSource{}) || expected.Revision == 0 || expected.Revision > math.MaxUint64-3 ||
		expected.Epoch == 0 || expected.Epoch == math.MaxUint64 || successor.Epoch != expected.Epoch+1 ||
		!approvalPin(expected.PublisherSHA256) || expected.PublisherSHA256 == successor.PublisherSHA256 ||
		!approvalPin(source.SourceSHA256) || !approvalPin(source.RepresentationSHA256) ||
		!approvalPin(source.Scope.OriginSHA256) || !approvalPin(source.Scope.CredentialScopeSHA256) {
		return ErrUnavailable
	}
	next := expected
	next.Epoch, next.PublisherSHA256 = successor.Epoch, successor.PublisherSHA256
	next.Revision++
	start := clock()
	if !successor.current(next, start) || expected.Gate.CheckedAt < 0 || expected.Gate.CheckedAt > start {
		return ErrUnavailable
	}
	seen, cache, ok := ledger.Read(source)
	if !ok || seen != expected || len(cache.Bytes) > v5.MaxFeedPartBytes {
		return ErrUnavailable
	}
	snapshot := cache.clone()
	at := clock()
	if at < start || !successor.current(next, at) || ctx.Err() != nil || !cache.same(snapshot) {
		return ErrUnavailable
	}
	// The gate may be cooling down or suspended. Validate the selected
	// cache independently without making any transport request.
	state := Acquisition{Gate: next.Gate, Cache: snapshot}
	if _, err := state.Plan(source, at); err != nil {
		if err != ErrCoolingDown && err != ErrSuspended {
			return ErrUnavailable
		}
		state.Gate = Cooldown{Scope: next.Gate.Scope}
		if _, err := state.Plan(source, at); err != nil {
			return ErrUnavailable
		}
	}
	if !ledger.Swap(source, expected, next, snapshot.clone()) {
		return ErrUnavailable
	}
	final, stored, ok := ledger.Read(source)
	end := clock()
	if !ok || final != next || end < at || !successor.current(next, end) || ctx.Err() != nil || !stored.same(snapshot) {
		return ErrUnavailable
	}
	return nil
}
