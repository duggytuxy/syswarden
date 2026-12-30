package feedreview

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"net/netip"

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
	Gate                Cooldown
	PublisherSHA256     string
	Epoch, Revision     uint64
	Pending             FeedSource
	ReservedAt          int64
	ReservedCacheSHA256 [sha256.Size]byte
}

func (c OriginCheckpoint) quiescent() bool {
	return c.Pending == (FeedSource{}) && c.ReservedAt == 0 && c.ReservedCacheSHA256 == [sha256.Size]byte{}
}

func (c *OriginCheckpoint) clearReservation() {
	c.Pending, c.ReservedAt, c.ReservedCacheSHA256 = FeedSource{}, 0, [sha256.Size]byte{}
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
		c.LastModified == other.LastModified && c.RejectedETagSHA256 == other.RejectedETagSHA256 &&
		bytes.Equal(c.Bytes, other.Bytes)
}

// Plan already checked the proof against the pending source and constrained
// all metadata fields to single lines. Bind the actual bytes separately from
// their claimed digest, including a damaged or missing object on a full fetch.
func (p FetchAttempt) reservedCacheDigest() [sha256.Size]byte {
	c := p.prior.Cache
	h := sha256.New()
	// Preserve the original digest for existing pending reservations.
	if c.RejectedETagSHA256 == "" {
		fmt.Fprintln(h, "syswarden.feed-reserved-cache.v1")
	} else {
		fmt.Fprintln(h, "syswarden.feed-reserved-cache.v2")
		fmt.Fprintln(h, c.RejectedETagSHA256)
	}
	fmt.Fprintf(h, "%s\n%d\n%d\n%s\n%s\n", c.Proof.SHA256, c.Proof.ObservedAt, c.Proof.ExpiresAt, c.ETag, c.LastModified)
	h.Write(c.Bytes)
	return [sha256.Size]byte(h.Sum(nil))
}

// AcquireOnce fences one attempt across competing sources and publisher
// instances. Interrupted or uncertain writes require independent recovery.
// A returned decision never authorizes activation or distribution.
func AcquireOnce(ctx context.Context, ledger AcquisitionLedger, lease PublisherLease, clock func() int64, fetch FetchOne) (string, error) {
	return acquireOnce(ctx, ledger, lease, clock, fetch, acquisitionChecks{})
}

type acquisitionChecks struct {
	validate        func([]byte) bool
	maxEntryChanges int
	addresses       addressBudget
	changed         func(VerifiedFeed, int, int64)
}

// NetworkAcquisitionPolicy selects one already canonical feed representation.
// The trusted source catalog must bind the family and both explicit limits.
// Network checks supplement independent validation of origin and provenance.
type NetworkAcquisitionPolicy struct {
	Source       FeedSource
	Family       string
	Entries      FeedEntryRange
	MaxAddresses string
	// Optional inclusive ceiling on added plus removed canonical entries.
	// Bind this limit in the reviewed source catalog alongside the totals.
	MaxEntryChanges int `json:",omitempty"`
	// Optional inclusive ceiling on added plus removed addresses.
	// Empty disables the check. Zero allows only unchanged coverage.
	MaxAddressChanges string `json:",omitempty"`
	// Independent replacement limits. An empty field leaves that direction
	// unrestricted, while an explicit zero forbids any change in it.
	MaxAddedAddresses   string `json:",omitempty"`
	MaxRemovedAddresses string `json:",omitempty"`
	// Minimum share of the previous coverage that must survive a
	// replacement, in basis points. Zero keeps the original behavior.
	MinRetainedBasisPoints int `json:",omitempty"`
	// Optional publisher exclusions must be independently approved and
	// included in the catalog binding. Never send local networks upstream.
	ProtectedSHA256 string         `json:",omitempty"`
	Protected       []netip.Prefix `json:"-"`
}

// AcquireOnce applies the distribution reader's public network checks before
// accepting a body or reusing the reserved cache. A 304 has no new body to
// validate. Malformed cached data requires an unconditional retry after backoff.
func (p NetworkAcquisitionPolicy) AcquireOnce(ctx context.Context, ledger AcquisitionLedger, lease PublisherLease, clock func() int64, fetch FetchOne) (string, error) {
	return p.acquire(ctx, ledger, lease, clock, fetch, nil)
}

func (p NetworkAcquisitionPolicy) acquire(ctx context.Context, ledger AcquisitionLedger, lease PublisherLease, clock func() int64, fetch FetchOne,
	changed func(VerifiedFeed, int, int64)) (string, error) {
	if p.Source != lease.Source || p.Entries == (FeedEntryRange{}) || p.MaxAddresses == "" ||
		p.MaxEntryChanges < 0 || p.MaxEntryChanges > 2*maxFeedNetworks ||
		p.MinRetainedBasisPoints < 0 || p.MinRetainedBasisPoints > 10000 {
		return "", ErrUnavailable
	}
	var selected Selection
	switch p.Family {
	case "ipv4":
		selected.IPv4, selected.EntryLimits.IPv4, selected.AddressLimits.IPv4 = true, p.Entries, p.MaxAddresses
	case "ipv6":
		selected.IPv6, selected.EntryLimits.IPv6, selected.AddressLimits.IPv6 = true, p.Entries, p.MaxAddresses
	default:
		return "", ErrUnavailable
	}
	limits := addressBudget{total: p.MaxAddressChanges, added: p.MaxAddedAddresses, removed: p.MaxRemovedAddresses, retained: p.MinRetainedBasisPoints}
	if !validAddressChanges(limits.total, p.Family) || !validAddressChanges(limits.added, p.Family) || !validAddressChanges(limits.removed, p.Family) || !selected.EntryLimits.valid(selected.IPv4, selected.IPv6) ||
		!selected.AddressLimits.valid(selected.IPv4, selected.IPv6, selected.EntryLimits) {
		return "", ErrUnavailable
	}
	protected, ok := snapshotProtected(p.ProtectedSHA256, p.Protected)
	if !ok {
		return "", ErrUnavailable
	}
	validate := func(body []byte) bool {
		return selected.validFeedNetworks([]v5.FeedPart{{Family: p.Family}}, [][]byte{body}, maxFeedNetworks, protected)
	}
	return acquireOnce(ctx, ledger, lease, clock, fetch, acquisitionChecks{
		validate: validate, maxEntryChanges: p.MaxEntryChanges, addresses: limits, changed: changed,
	})
}

// Compare two already validated, numerically ordered bodies in linear time
// without expanding prefixes. A changed prefix at the same address counts
// as a removal and an addition. No entry can appear twice within a body.
func withinEntryChanges(old, next []byte, remaining int) bool {
	for len(old) != 0 && len(next) != 0 {
		a, oldRest, _ := bytes.Cut(old, []byte{'\n'})
		b, nextRest, _ := bytes.Cut(next, []byte{'\n'})
		if bytes.Equal(a, b) {
			old, next = oldRest, nextRest
			continue
		}
		left, _, _ := bytes.Cut(a, []byte{'/'})
		right, _, _ := bytes.Cut(b, []byte{'/'})
		first, err := netip.ParseAddr(string(left))
		second, otherErr := netip.ParseAddr(string(right))
		if err != nil || otherErr != nil {
			return false
		}
		order := first.Compare(second)
		if order <= 0 {
			old = oldRest
			remaining--
		}
		if order >= 0 {
			next = nextRest
			remaining--
		}
		if remaining < 0 {
			return false
		}
	}
	return bytes.Count(old, []byte{'\n'})+bytes.Count(next, []byte{'\n'}) <= remaining
}

type addressBudget struct {
	total, added, removed string
	retained              int
}

// Compare validated disjoint prefixes without expanding ranges. For an
// overlap, record the intersection once and advance only the smaller
// range. Each input prefix is consumed exactly once.
func (limits addressBudget) accepts(old, next []byte) bool {
	var before, after, commonSize, size, zero big.Int
	var a, b netip.Prefix
	read := func(body *[]byte, prefix *netip.Prefix) bool {
		if prefix.IsValid() || len(*body) == 0 {
			return true
		}
		line, rest, found := bytes.Cut(*body, []byte{'\n'})
		network, err := parseFeedNetwork(string(line))
		if !found || err != nil {
			return false
		}
		*prefix, *body = network, rest
		return true
	}
	for len(old) != 0 || len(next) != 0 || a.IsValid() || b.IsValid() {
		if !read(&old, &a) || !read(&next, &b) {
			return false
		}
		common := a.Overlaps(b)
		advance := &a
		if !a.IsValid() || (common && b.Bits() > a.Bits()) || (!common && b.IsValid() && b.Addr().Less(a.Addr())) {
			advance = &b
		}
		size.SetBit(&zero, advance.Addr().BitLen()-advance.Bits(), 1)
		if advance == &a {
			before.Add(&before, &size)
		} else {
			after.Add(&after, &size)
		}
		if common {
			commonSize.Add(&commonSize, &size)
		}
		*advance = netip.Prefix{}
	}
	// Compare the intersection to the old coverage before either count
	// is reused. New addresses cannot make up for lost ones. With no
	// prior addresses the floor is zero. Absolute limits still apply.
	if limits.retained != 0 {
		kept := new(big.Int).Mul(&commonSize, big.NewInt(10000))
		required := new(big.Int).Mul(&before, big.NewInt(int64(limits.retained)))
		if kept.Cmp(required) < 0 {
			return false
		}
	}
	removed := before.Sub(&before, &commonSize)
	added := after.Sub(&after, &commonSize)
	within := func(count *big.Int, ceiling string) bool {
		if count.Sign() < 0 {
			return false
		}
		if ceiling == "" {
			return true
		}
		limit, ok := new(big.Int).SetString(ceiling, 10)
		return ok && count.Cmp(limit) <= 0
	}
	return within(removed, limits.removed) && within(added, limits.added) && within(new(big.Int).Add(added, removed), limits.total)
}

func acquireOnce(ctx context.Context, ledger AcquisitionLedger, lease PublisherLease, clock func() int64, fetch FetchOne, checks acquisitionChecks) (string, error) {
	if ctx == nil || ctx.Err() != nil || ledger == nil || fetch == nil || clock == nil ||
		!approvalPin(lease.Source.SourceSHA256) || !approvalPin(lease.Source.RepresentationSHA256) ||
		!approvalPin(lease.Source.Scope.OriginSHA256) || !approvalPin(lease.Source.Scope.CredentialScopeSHA256) {
		return "", ErrUnavailable
	}
	source := lease.Source
	previous, cache, ok := ledger.Read(source)
	if !ok || previous.Revision == 0 || previous.Revision > math.MaxUint64-2 ||
		!previous.quiescent() || len(cache.Bytes) > v5.MaxFeedPartBytes {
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
	// An expired object can still establish the historical baseline for
	// a full request. A lost or damaged object cannot become an empty list.
	if (checks.maxEntryChanges != 0 || checks.addresses != (addressBudget{})) && state.Cache.Proof != (VerifiedFeed{}) &&
		(fingerprint(state.Cache.Bytes) != state.Cache.Proof.SHA256 || !checks.validate(state.Cache.Bytes)) {
		return "", ErrUnavailable
	}
	pending := previous
	pending.Revision++
	pending.Pending = source
	pending.ReservedAt = start
	pending.ReservedCacheSHA256 = plan.reservedCacheDigest()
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
	excessive := false
	if checks.validate != nil && !response.Failed && response.Source == source && ctx.Err() == nil {
		switch response.Status {
		case http.StatusOK:
			response.Failed = !checks.validate(response.Bytes)
			if !response.Failed {
				excessive = checks.maxEntryChanges != 0 &&
					!withinEntryChanges(state.Cache.Bytes, response.Bytes, checks.maxEntryChanges) ||
					checks.addresses != (addressBudget{}) &&
						!checks.addresses.accepts(state.Cache.Bytes, response.Bytes)
			}
		case http.StatusNotModified:
			response.Failed = !checks.validate(state.Cache.Bytes)
		}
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
	if excessive && outcome == "changed" {
		// Only an otherwise verified replacement can raise a change
		// alert. Keep the prior proof and the normal retry ceiling.
		next, outcome = state, "review_required"
		next.Gate = state.Gate.failure(end, response)
		if next.Gate.Suspended {
			outcome = "suspended"
		}
	}
	complete := pending
	complete.Revision++
	complete.clearReservation()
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
	if outcome == "changed" && checks.changed != nil {
		checks.changed(expected.Proof, len(expected.Bytes), delivered)
	}
	return outcome, nil
}

// HandoffPublisher commits an independently approved replacement against
// the exact quiescent origin checkpoint. The caller must fence the former
// publisher and authenticate both the checkpoint and successor lease. Never
// use this operation to clear a reservation, suspension or retry deadline.
// An error after Swap requires reconciliation before another attempt.
func HandoffPublisher(ctx context.Context, ledger AcquisitionLedger, expected OriginCheckpoint, successor PublisherLease, clock func() int64) error {
	if !expected.quiescent() {
		return ErrUnavailable
	}
	return handoffPublisher(ctx, ledger, expected, successor, clock, nil)
}

// InterruptedAttempt is an independently authenticated record of a terminal
// HTTP response bound to the exact pending reservation. Include every retry
// field even if the body was lost. ResponseSource is independently observed,
// never inferred from the request. A timeout is insufficient evidence.
type InterruptedAttempt struct {
	Reservation    OriginCheckpoint
	ResponseSource FeedSource
	FinishedAt     int64
	Status         int
	Date           string
	RetryAfter     []string
	RetryUncertain bool // preserve ambiguous clocks or incomplete retry fields
}

// RecoverInterruptedAcquisition requires an externally fenced former
// publisher, a trusted attempt record and a successor authorized for the
// pending source. Apply failure backoff and replace the owner atomically.
// Never import interrupted bytes or clear a reservation on missing evidence.
func RecoverInterruptedAcquisition(ctx context.Context, ledger AcquisitionLedger, record InterruptedAttempt, successor PublisherLease, clock func() int64) error {
	pending := record.Reservation
	// AcquireOnce increments a nonzero predecessor to reserve the attempt.
	if pending.Revision < 2 || pending.Pending != successor.Source || pending.ReservedAt <= 0 ||
		record.FinishedAt < pending.ReservedAt || record.Status < 200 || record.Status > 599 {
		return ErrUnavailable
	}
	// Only a rate limit can affect another feed in the same scope.
	// Finish suspends the requested scope when attribution is uncertain.
	if record.ResponseSource != pending.Pending &&
		record.Status != http.StatusTooManyRequests && record.Status != http.StatusServiceUnavailable {
		return ErrUnavailable
	}
	if len(record.RetryAfter) == 1 {
		record.RetryAfter = []string{record.RetryAfter[0]}
	}
	return handoffPublisher(ctx, ledger, pending, successor, clock, &record)
}

func handoffPublisher(ctx context.Context, ledger AcquisitionLedger, expected OriginCheckpoint, successor PublisherLease, clock func() int64, record *InterruptedAttempt) error {
	source := successor.Source
	if ctx == nil || ctx.Err() != nil || ledger == nil || clock == nil ||
		expected.Revision == 0 || expected.Revision > math.MaxUint64-3 ||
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
	if !successor.current(next, start) || expected.Gate.CheckedAt < 0 || expected.Gate.CheckedAt > start ||
		(record != nil && record.FinishedAt > start) {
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
	state := Acquisition{Gate: next.Gate, Cache: snapshot}
	if record != nil {
		// Check the original reservation against the old gate. Treat even
		// a 200 as a failed transfer and retain the original observation.
		plan, err := state.Plan(source, expected.ReservedAt)
		if err != nil || plan.reservedCacheDigest() != expected.ReservedCacheSHA256 {
			return ErrUnavailable
		}
		recovered, _ := plan.Finish(record.FinishedAt, FetchResponse{
			Source: record.ResponseSource, Failed: true, Status: record.Status,
			Date: record.Date, RetryAfter: record.RetryAfter, RetryUncertain: record.RetryUncertain,
		}, VerifiedFeed{})
		next.Gate, snapshot = recovered.Gate, recovered.Cache
		next.clearReservation()
	} else if _, err := state.Plan(source, at); err != nil {
		// A quiescent gate may be cooling down or suspended. Validate
		// the selected cache separately before preserving the gate.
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
