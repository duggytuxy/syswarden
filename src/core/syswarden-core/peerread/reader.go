package peerread

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// Fetch reads only the selected peer from the collector. Adapters must bound
// allocation before returning, honor cancellation and transfer ownership of
// the result. Only ErrDisconnected and context.DeadlineExceeded with no
// returned bytes or joined errors qualify for historical fallback.
type Fetch func(context.Context, v5.NodeIdentity) (Report, error)

// Reader belongs to one viewer and registry lineage. Never copy a Reader.
// Its continuity checks supplement independent durable replay protection.
type Reader struct {
	current   func() (Authorization, error)
	now       func() time.Time
	fetch     Fetch
	timeout   time.Duration
	busy      atomic.Bool
	mu        sync.Mutex
	running   map[v5.NodeIdentity]bool
	resolving map[v5.NodeIdentity]bool

	lastTime   time.Time
	trust      Trust
	checkpoint v5.NodeRegistryCheckpoint
	population []v5.NodeIdentity
	seen       map[v5.NodeIdentity]Peer
	cache      map[v5.NodeIdentity]v5.NodeStateInventoryEntry
	review     reviewBatch
	replay     *replayLease
}

// Keep one private copy of the last returned rows and the exact selections
// authorized at delivery. Both slices are bounded by MaxPeers.
type reviewBatch struct {
	rows  []Row
	peers []Peer
	// A later trusted clock reading can shorten, but never restart,
	// the elapsed-time budget shared by every review of this batch.
	expires time.Time
}

// New requires fast local trust and clock lookups. Current must independently
// authenticate and authorize full disclosure before acquisition and delivery.
func New(current func() (Authorization, error), now func() time.Time, fetch Fetch, timeout time.Duration) (*Reader, error) {
	if current == nil || now == nil || fetch == nil || timeout <= 0 || timeout > MaxRefresh {
		return nil, ErrConfig
	}
	return &Reader{
		current: current, now: now, fetch: fetch, timeout: timeout,
		running:   make(map[v5.NodeIdentity]bool),
		resolving: make(map[v5.NodeIdentity]bool),
		seen:      make(map[v5.NodeIdentity]Peer),
	}, nil
}

// A new authority revision invalidates every cached field. Never evict
// sequence history to admit a different identity or a replacement epoch.
func (r *Reader) bind(a Authorization, between []v5.NodeRegistryCheckpoint) error {
	t, old := a.Trust, r.trust
	checkpoint := a.Snapshot.Checkpoint
	if t.Revision < old.Revision {
		return ErrAuthority
	}
	if old.Revision == 0 || checkpoint == r.checkpoint {
		// A path cannot establish a first pin or change an existing one.
		if len(between) != 0 {
			return ErrAuthority
		}
	} else if v5.CheckNodeRegistryReadPath(r.checkpoint, between, checkpoint) != nil {
		return ErrAuthority
	}
	ids := make([]v5.NodeIdentity, len(a.Peers))
	needed := len(r.seen)
	for i, p := range a.Peers {
		ids[i] = p.Member.Identity
		if _, ok := r.seen[ids[i]]; !ok {
			needed++
		}
	}
	if needed > v5.MaxNodeAdmissionMembers {
		return ErrAuthority
	}
	if t.Revision == old.Revision {
		if t != old || !slices.Equal(ids, r.population) {
			return ErrAuthority
		}
		// A review or canceled refresh can observe a withdrawn selection
		// without ever projecting new rows. Retire only that peer's fields
		// now and retain its replay history even if the old pin returns.
		for i, p := range a.Peers {
			if p != r.seen[ids[i]] {
				delete(r.cache, ids[i])
			}
		}
	} else {
		r.trust, r.population, r.checkpoint = t, ids, checkpoint
		r.cache = nil
	}
	return nil
}

// Refresh returns a point-in-time authorized population in selection order.
// Caller cancellation and authority loss disclose no rows. Individual faults
// keep the affected identities visible without blocking successful results.
func (r *Reader) Refresh(ctx context.Context) ([]Row, error) {
	return r.RefreshWithCheckpoints(ctx, nil)
}

// RefreshWithCheckpoints requires all intermediate registry records in
// ascending order when the trusted head has advanced more than one step.
// The caller cannot select either endpoint. Once the new pin is accepted,
// retry delivery with Refresh. Never reuse this path to refresh a lease.
func (r *Reader) RefreshWithCheckpoints(ctx context.Context, between []v5.NodeRegistryCheckpoint) ([]Row, error) {
	if r == nil || r.current == nil {
		return nil, ErrConfig
	}
	if !r.busy.CompareAndSwap(false, true) {
		return nil, ErrBusy
	}
	defer r.busy.Store(false)
	r.review = reviewBatch{}
	if ctx == nil {
		return nil, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	a, keys, _, err := r.authorize()
	if err != nil || r.bind(a, between) != nil {
		r.cache = nil
		return nil, ErrAuthority
	}
	results := r.acquire(ctx, a, keys.collector)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Include time spent resolving and validating the trusted sample.
	sampled := time.Now()
	latest, _, now, err := r.authorize()
	stamp := &assessmentStamp{at: now, sampled: sampled}
	if err != nil || r.bind(latest, nil) != nil || a.Trust != latest.Trust {
		r.cache = nil
		return nil, ErrAuthority
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A concurrent receipt for one node must not suppress healthy neighbors.
	// The ordered identities are pinned by bind, only selection can differ.
	for i, p := range latest.Peers {
		if p != a.Peers[i] {
			results[i] = result{reason: "selection_changed"}
		}
	}
	rows, err := r.project(a, results, now)
	if ctx.Err() != nil {
		r.cache = nil
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if r.replay != nil {
		if !r.commitReplay(latest, rows, now) {
			r.cache = nil
			return nil, ErrAuthority
		}
		if err := ctx.Err(); err != nil {
			r.cache = nil
			return nil, err
		}
	}
	for i := range rows {
		rows[i].assessment = stamp
	}
	budget := min(MaxAge, latest.Trust.ValidUntil.Sub(now))
	r.review = reviewBatch{rows: slices.Clone(rows), peers: latest.Peers, expires: stamp.sampled.Add(budget)}
	return rows, nil
}

// ReviewWindow reauthorizes one exact row of the latest refresh for local
// historical review. It returns the trusted review time and exclusive review
// deadline. It never fetches a report or extends CurrentUntil. Stale, absent
// and expired reports cannot establish current reachability.
func (r *Reader) ReviewWindow(row Row, scopeSHA256 string, revision uint64) (assessedAt, validUntil time.Time, err error) {
	return r.reviewWindow(func(batch []Row) bool {
		return slices.Contains(batch, row)
	}, func(t Trust, _ peerKeys) bool {
		return scopeSHA256 == t.Scope.SHA256 && revision == t.Revision
	})
}

// TriageWindow reauthorizes the entire latest nonempty refresh in selection
// order for historical review. The exclusive deadline bounds disclosure only.
// No report is fetched or made current, including cached or unavailable rows.
func (r *Reader) TriageWindow(rows []Row, scope v5.RateReference, revision uint64) (at, until time.Time, err error) {
	return r.reviewWindow(func(batch []Row) bool {
		return slices.Equal(batch, rows)
	}, func(t Trust, _ peerKeys) bool {
		return scope == t.Scope && revision == t.Revision
	})
}

// Check the requested rows against one batch and one current authorization.
// Every row in a batch shares the same assessment stamp and review deadline.
func (r *Reader) reviewWindow(matches func([]Row) bool, permits func(Trust, peerKeys) bool) (time.Time, time.Time, error) {
	if r == nil || r.current == nil {
		return time.Time{}, time.Time{}, ErrConfig
	}
	if !r.busy.CompareAndSwap(false, true) {
		return time.Time{}, time.Time{}, ErrBusy
	}
	defer r.busy.Store(false)
	if len(r.review.rows) == 0 || r.review.rows[0].assessment == nil || !matches(r.review.rows) {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	previous := r.trust
	sampled := time.Now()
	a, keys, now, err := r.authorize()
	if err != nil || r.bind(a, nil) != nil || a.Trust != previous {
		r.review = reviewBatch{}
		r.cache = nil
		return time.Time{}, time.Time{}, ErrAuthority
	}
	until := r.review.rows[0].assessment.at.Add(MaxAge)
	if a.Trust.ValidUntil.Before(until) {
		until = a.Trust.ValidUntil
	}
	if !now.Before(until) || !slices.Equal(a.Peers, r.review.peers) {
		r.review = reviewBatch{}
		return time.Time{}, time.Time{}, ErrAuthority
	}
	// A resolver may reuse the caller's row storage during a lookup.
	// Recheck after the callback, then account for time spent on replay
	// persistence, idle time and authorization even if UTC has stalled.
	allowed := matches(r.review.rows) && permits(a.Trust, keys)
	if cutoff := sampled.Add(until.Sub(now)); cutoff.Before(r.review.expires) {
		r.review.expires = cutoff
	}
	if !time.Now().Before(r.review.expires) {
		r.review = reviewBatch{}
		return time.Time{}, time.Time{}, ErrAuthority
	}
	if !allowed {
		return time.Time{}, time.Time{}, ErrAuthority
	}
	return now, until, nil
}

type result struct {
	document []byte
	reason   string
}

func (r *Reader) acquire(parent context.Context, a Authorization, key *ecdsa.PublicKey) []result {
	ctx, cancel := context.WithTimeout(parent, MaxRefresh)
	defer cancel()
	out := make([]result, len(a.Peers))
	var next atomic.Uint32
	var workers sync.WaitGroup
	for range min(len(a.Peers), MaxParallel) {
		workers.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= len(a.Peers) {
					return
				}
				p := a.Peers[i]
				switch {
				case p.Sequence == 0:
					out[i].reason = "missing_report"
				case ctx.Err() != nil:
					out[i].reason = "timeout"
				default:
					out[i] = r.read(ctx, a.Trust, p, key)
				}
			}
		})
	}
	workers.Wait()
	return out
}

func (r *Reader) read(parent context.Context, t Trust, p Peer, key *ecdsa.PublicKey) result {
	id := p.Member.Identity
	ctx, cancel := context.WithTimeout(parent, r.timeout)
	defer cancel()
	// A noncooperative adapter retains its slot until it really exits. Late
	// returns can never update the cache or enqueue work behind a new read.
	r.mu.Lock()
	if len(r.running) >= MaxParallel || r.running[id] {
		r.mu.Unlock()
		return result{reason: "busy"}
	}
	r.running[id] = true
	r.mu.Unlock()
	done := make(chan result, 1)
	go func() {
		v := result{reason: "timeout"}
		if ctx.Err() == nil {
			reply, err := r.fetch(ctx, id)
			var joined interface{ Unwrap() []error }
			switch {
			case err == nil:
				v = verify(t, p, key, reply)
			case len(reply.Document) != 0 || len(reply.Signature) != 0 || errors.As(err, &joined):
				// A transport error can accompany a separate authorization
				// failure. Never treat that combination as a clean outage.
				v.reason = "report_rejected"
			case errors.Is(err, ErrDisconnected):
				v.reason = "disconnected"
			case !errors.Is(err, context.DeadlineExceeded):
				v.reason = "report_rejected"
			}
		}
		r.mu.Lock()
		delete(r.running, id)
		r.mu.Unlock()
		done <- v
	}()
	select {
	case v := <-done:
		if ctx.Err() == nil {
			return v
		}
	case <-ctx.Done():
	}
	return result{reason: "timeout"}
}

func verify(t Trust, p Peer, key *ecdsa.PublicKey, reply Report) result {
	rejected := result{reason: "report_rejected"}
	if len(reply.Document) == 0 || len(reply.Document) > v5.MaxDocumentBytes ||
		len(reply.Signature) == 0 || len(reply.Signature) > maxSignature {
		return rejected
	}
	// Check exact received bytes here. The inventory independently verifies
	// canonical content, identity, collector, report ID and freshness.
	sum := sha256.Sum256(reply.Document)
	if hex.EncodeToString(sum[:]) != p.Member.Selection.SHA256 {
		return rejected
	}
	digest, err := statementDigest(t, p)
	if err != nil || !ecdsa.VerifyASN1(key, digest[:], reply.Signature) {
		return rejected
	}
	return result{document: slices.Clone(reply.Document)}
}
