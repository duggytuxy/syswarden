package peerread

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"time"

	v5 "syswarden-core/contracts/v5"
)

const (
	replaySchema   = "syswarden.private-peer-replay.v1"
	MaxReplayBytes = 5 << 20
)

// ReplayCustody belongs to one viewer and registry lineage. Hold an
// exclusive lease across refresh and delivery. Head reads the independent
// current digest, returning zero only for an explicitly authorized first
// enrollment. Commit must atomically compare the previous head, durably
// retain the exact private bytes and advance independent custody. An error
// or lost acknowledgement requires reconciliation before reopening.
// Use bounded local operations. Neither callback may fetch from a peer.
type ReplayCustody struct {
	Head   func() ([sha256.Size]byte, error)                            `json:"-"`
	Commit func(previous, next [sha256.Size]byte, private []byte) error `json:"-"`
}

type replayLease struct {
	ReplayCustody
	expected [sha256.Size]byte
	failed   bool
}

func (l *replayLease) held() bool {
	if l.failed {
		return false
	}
	got, err := l.Head()
	l.failed = err != nil || got != l.expected
	return !l.failed
}

// This record never stores report contents or reusable viewer rows.
// Population order is significant. Historical selections survive removal,
// epoch changes and collector rotation in deterministic identity order.
type replayRecord struct {
	Schema     string
	AssessedAt time.Time
	Trust      Trust
	Checkpoint v5.NodeRegistryCheckpoint
	Generation v5.NodeRegistryGeneration
	Population replayPopulation
	Seen       replaySelections
}

// Bound the number of decoded elements before allocation. The record
// byte limit alone would allow many empty objects in either array.
type replayPopulation []v5.NodeIdentity
type replaySelections []Peer

func (p *replayPopulation) UnmarshalJSON(raw []byte) error {
	return decodeReplayList(raw, (*[]v5.NodeIdentity)(p), MaxPeers)
}

func (p *replaySelections) UnmarshalJSON(raw []byte) error {
	return decodeReplayList(raw, (*[]Peer)(p), v5.MaxNodeAdmissionMembers)
}

func decodeReplayList[T any](raw []byte, list *[]T, limit int) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('[') {
		return ErrAuthority
	}
	items := make([]T, 0)
	for decoder.More() {
		if len(items) >= limit {
			return ErrAuthority
		}
		var item T
		if decoder.Decode(&item) != nil {
			return ErrAuthority
		}
		items = append(items, item)
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim(']') {
		return ErrAuthority
	}
	*list = items
	return nil
}

func comparePeers(a, b Peer) int {
	x, y := a.Member.Identity, b.Member.Identity
	return cmp.Or(cmp.Compare(x.ClusterID, y.ClusterID), cmp.Compare(x.NodeID, y.NodeID), cmp.Compare(x.Epoch, y.Epoch))
}

func (r *Reader) replayBytes(generation v5.NodeRegistryGeneration) ([]byte, error) {
	selections := make([]Peer, 0, len(r.seen))
	for _, p := range r.seen {
		selections = append(selections, p)
	}
	slices.SortFunc(selections, comparePeers)
	return json.Marshal(replayRecord{Schema: replaySchema, AssessedAt: r.lastTime, Trust: r.trust,
		Checkpoint: r.checkpoint, Generation: generation, Population: r.population, Seen: selections})
}

// NewRecorded requires the exact private record for an existing enrollment.
// Pass nil only at authorized enrollment. A restarted reader has no cache
// or review batch. The next refresh still requires current authorization,
// any intervening registry records and a fresh signed report per peer.
func NewRecorded(current func() (Authorization, error), now func() time.Time, fetch Fetch, timeout time.Duration,
	custody ReplayCustody, previous []byte) (*Reader, error) {
	if custody.Head == nil || custody.Commit == nil {
		return nil, ErrConfig
	}
	r, err := New(current, now, fetch, timeout)
	if err != nil {
		return nil, err
	}
	r.replay = &replayLease{ReplayCustody: custody}
	if previous != nil {
		if len(previous) == 0 || len(previous) > MaxReplayBytes {
			return nil, ErrAuthority
		}
		previous = bytes.Clone(previous)
		r.replay.expected = sha256.Sum256(previous)
	}
	// Authenticate the exact bounded bytes before parsing any state.
	if !r.replay.held() || previous != nil && !r.restoreReplay(previous) {
		return nil, ErrAuthority
	}
	return r, nil
}

func (r *Reader) restoreReplay(raw []byte) bool {
	var record replayRecord
	if json.Unmarshal(raw, &record) != nil || record.Schema != replaySchema || !utcTime(record.AssessedAt) {
		return false
	}
	t, cp, generation := record.Trust, record.Checkpoint, record.Generation
	// Resolve policy from the exact generation committed by this checkpoint.
	// An unrelated, well-formed policy reference cannot establish continuity.
	generationRef, err := generation.Reference()
	if err != nil || generationRef != cp.Generation || generation.AuthorityID != cp.AuthorityID || generation.LineageID != cp.LineageID {
		return false
	}
	ref, err := cp.Reference()
	key, _ := parsePeerKey(t.CollectorKey)
	if err != nil || key == nil || t.Revision == 0 || cp.State != "active" || t.Expected.Checkpoint != ref ||
		t.Expected.AuthorityID != cp.AuthorityID || t.Expected.LineageID != cp.LineageID || t.Expected.Generation != cp.Generation ||
		!utcTime(t.ValidFrom) || !utcTime(t.ValidUntil) || record.AssessedAt.Before(t.ValidFrom) || !record.AssessedAt.Before(t.ValidUntil) ||
		len(t.CollectorID) == 0 || len(t.CollectorID) > v5.MaxIdentifierBytes || t.MaxReportAge <= 0 || t.MaxReportAge > MaxAge {
		return false
	}
	inventoryContext := v5.NodeStateInventoryContext{Scope: t.Scope, Membership: cp.Snapshot, Policy: generation.Policy, Now: record.AssessedAt, MaxReportAge: t.MaxReportAge}
	members := make([]v5.NodeStateInventoryMember, len(record.Population))
	for i, id := range record.Population {
		members[i].Identity = id
	}
	inventory, err := v5.ResolveNodeStateInventory(inventoryContext, members, nil)
	if err != nil || len(inventory.Entries()) != len(members) {
		return false
	}
	// Validate historical selections separately. Two epochs of a node may
	// appear in replay history but never in one current population.
	for _, p := range record.Seen {
		if p.Sequence == 0 || !utcTime(p.IssuedAt) || p.IssuedAt.After(record.AssessedAt) || p.Member.Selection == (v5.NodeStateSelection{}) {
			return false
		}
		if _, err := v5.ResolveNodeStateInventory(inventoryContext, []v5.NodeStateInventoryMember{p.Member}, nil); err != nil {
			return false
		}
		r.seen[p.Member.Identity] = p
	}
	r.trust, r.checkpoint, r.population, r.lastTime = t, cp, record.Population, record.AssessedAt
	canonical, err := r.replayBytes(generation)
	return err == nil && bytes.Equal(canonical, raw)
}

func (r *Reader) commitReplay(latest Authorization, rows []Row, at time.Time) bool {
	lease := r.replay
	raw, err := r.replayBytes(latest.Snapshot.Generation)
	if err != nil || len(raw) > MaxReplayBytes {
		lease.failed = true
		return false
	}
	next := sha256.Sum256(raw)
	if next != lease.expected {
		if lease.Commit(lease.expected, next, raw) != nil || sha256.Sum256(raw) != next {
			lease.failed = true
			return false
		}
		lease.expected = next
	}
	// Persistence may outlive authorization or report freshness. Check the
	// committed head, original membership and exact selections again before
	// returning any rows. Keep the original assessment for the review limit.
	a, _, now, err := r.authorize()
	if err != nil || r.bind(a, nil) != nil || a.Trust != latest.Trust || !slices.Equal(a.Peers, latest.Peers) || !now.Before(at.Add(MaxAge)) {
		return false
	}
	for i, row := range rows {
		if row.entry.ReportState == v5.Present && !now.Before(row.until) {
			rows[i] = stale(row.entry, "report_expired", false)
		}
	}
	return true
}
