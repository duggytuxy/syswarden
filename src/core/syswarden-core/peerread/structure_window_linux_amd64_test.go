package peerread

import (
	"crypto/sha256"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// SyntheticStructureBatch passes the same recorded inputs to the external
// console test. Registry order and sorted fleet order deliberately differ.
type SyntheticStructureBatch struct {
	Reader        *Reader
	Rows          []Row
	View          v5.FleetStateView
	Samples       []StructureSample
	Revision      uint64
	Scope, Policy v5.RateReference
	f             *fixture
	store         *replayFixture
}

func NewSyntheticStructureBatch(t *testing.T, change string) SyntheticStructureBatch {
	t.Helper()
	f := setup(t, 3)
	waits := syntheticStructureWaits(change)
	f.auth.Trust.MaxReportAge = 11 * time.Second
	switch change {
	case "firewall first", "expired wait":
		f.auth.Trust.MaxReportAge = 35 * time.Second
	case "same cutoff":
		f.auth.Trust.MaxReportAge = v5.NativeTopologyLifetime
	}
	store := replayTestStore(t)
	reader := store.open(t, f)
	var em []v5.NodeExposureInventoryMember
	var bm []v5.BunkerWebInventoryMember
	var nm []v5.NodeStateInventoryMember
	var reports []v5.NodeStateInventoryReport
	for i, peer := range f.auth.Peers {
		id := peer.Member.Identity
		em = append(em, v5.NodeExposureInventoryMember{Identity: id})
		bm = append(bm, v5.BunkerWebInventoryMember{Identity: id})
		snap, err := v5.DecodeNodeSnapshot(f.reports[id].Document)
		if err != nil {
			t.Fatal(err)
		}
		snap.ClockQuality.Value = "synchronized"
		// Registry order is the reverse of the selected fleet order.
		if wait := waits[len(waits)-1-i]; wait.capture > 0 {
			snap.CollectedAt = f.now.Add(-wait.collection).Format(time.RFC3339Nano)
			snap.LastSuccessfulContact.Value = snap.CollectedAt
			if wait.expired {
				f.auth.Peers[i].IssuedAt = f.now.Add(-31 * time.Second)
			}
		}
		snap.ObservedAt.Value = snap.CollectedAt
		if i == 0 && change == "earlier match" {
			snap.ValidUntil = f.now.Add(9 * time.Second).Format(time.RFC3339)
		}
		if i == 0 && change == "skew" {
			snap.ObservedAt.Value = f.now.Add(-2 * time.Second).Format(time.RFC3339)
		}
		// Registry index zero becomes the final position after sorting.
		if i == 0 && (change == "different ages" || change == "older match") {
			snap.ObservedAt.Value = f.now.Add(-880 * time.Millisecond).Format(time.RFC3339Nano)
		}
		if change == "close ages" {
			observed := f.now.Add(-400 * time.Millisecond)
			if i == 0 {
				observed = observed.Add(-time.Nanosecond)
			}
			snap.ObservedAt.Value = observed.Format(time.RFC3339Nano)
		}
		switch change {
		case "close captures":
			// Different signed instants in the same challenge millisecond.
			f.auth.Peers[i].IssuedAt = peer.IssuedAt.Add(time.Microsecond)
			if i == 0 {
				f.auth.Peers[i].IssuedAt = f.auth.Peers[i].IssuedAt.Add(time.Nanosecond)
			}
		case "immediate captures":
			f.auth.Peers[i].IssuedAt = f.now
		}
		f.signSnapshot(t, i, snap)
		nm = append(nm, f.auth.Peers[i].Member)
		if i == 1 {
			delete(f.reports, id)
			continue
		}
		reports = append(reports, v5.NodeStateInventoryReport{Identity: id, Document: f.reports[id].Document})
	}
	n := f.auth.inventory(f.now)
	switch change {
	case "policy":
		n.Policy = ref("changed")
	case "membership":
		n.Membership = ref("changed")
	case "scope":
		n.Scope = ref("changed")
	case "unrecorded":
		reader = f.reader(t)
	case "different selection":
		nm[0].Selection.SnapshotID = "other"
	}
	e := v5.NodeExposureInventoryContext{Scope: n.Scope, Membership: n.Membership, Policy: n.Policy, Now: f.now,
		MaxReportAge: time.Minute, MaxClassificationAge: time.Minute}
	b := v5.BunkerWebInventoryContext{Scope: n.Scope, Membership: n.Membership, Policy: n.Policy, Now: f.now,
		MaxReportAge: time.Minute, MaxRegistrationAge: time.Minute, MaxModeAge: time.Minute}
	exposure, err := v5.ResolveNodeExposureInventory(e, em, nil)
	if err != nil {
		t.Fatal(err)
	}
	partner, err := v5.ResolveBunkerWebInventory(b, bm, nil)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := v5.ResolveNodeStateInventory(n, nm, reports)
	if err != nil {
		t.Fatal(err)
	}
	binding := v5.FleetContextBinding{Exposure: e, BunkerWeb: b}
	fc, err := v5.ComposeFleetContext(binding, exposure, partner)
	if err != nil {
		t.Fatal(err)
	}
	state, err := v5.ComposeFleetState(v5.FleetStateBinding{Context: binding, NodeState: n}, fc, nodes)
	if err != nil {
		t.Fatal(err)
	}
	view, err := state.Select("all")
	if err != nil {
		t.Fatal(err)
	}
	batch := SyntheticStructureBatch{Reader: reader, Rows: read(t, reader, 3), View: view, Scope: n.Scope, Policy: n.Policy,
		Revision: f.auth.Trust.Revision, f: f, store: store}
	for i, entry := range view.Entries() {
		s := StructureSample{Identity: entry.NodeState.Identity}
		if i != 1 || change == "disconnected claim" {
			r := v5.NativeDeclared{Schema: v5.NativeDeclaredSchema, Scope: v5.NativeDeclaredScope, Generation: 7,
				CapturedUnixMS: f.now.UnixMilli(), Input: "matched", Ingress: "matched", Forward: "matched", Declared: "matched"}
			if i == 0 {
				r.Forward = "mismatch"
			}
			if wait := waits[i]; wait.capture > 0 {
				r.CapturedUnixMS = f.now.Add(-wait.capture).UnixMilli()
				if i == 2 && !wait.matched {
					r.Ingress = "missing"
				}
			}
			switch change {
			case "different ages", "same ages", "close ages", "close captures", "immediate captures":
				if i == 2 {
					r.Ingress = "missing"
				}
				if change == "different ages" && i == 0 {
					r.CapturedUnixMS -= 720
				}
				if change == "close ages" {
					r.CapturedUnixMS -= 400
				}
			}
			if change == "early" {
				r.CapturedUnixMS -= 1001
			}
			if change == "late" {
				r.CapturedUnixMS++
			}
			s.Wire, err = v5.EncodeNativeDeclared(r)
			if err != nil {
				t.Fatal(err)
			}
			s.Digest = sha256.Sum256(s.Wire)
			s.EarliestUnixMS = f.auth.Peers[len(waits)-1-i].IssuedAt.UnixMilli()
		}
		batch.Samples = append(batch.Samples, s)
	}
	return batch
}

func TestRecordedStructureWindowBindsEntireSelection(t *testing.T) {
	for _, test := range []string{"valid", "replay", "cached", "partial", "order", "digest", "clock", "early", "late", "expired",
		"stalled", "stalled viewer", "skew", "membership", "scope", "policy", "different selection", "disconnected claim", "unrecorded", "revision", "custody", "gap", "reused rows"} {
		t.Run(test, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := NewSyntheticStructureBatch(t, test)
				now := b.f.now
				deadline := now.Add(20 * time.Second)
				switch test {
				case "reused rows":
					b.Reader.current = func() (Authorization, error) {
						slices.Reverse(b.Rows)
						return b.f.current()
					}
				case "replay":
					read(t, b.Reader, 3)
				case "cached":
					b.Rows = read(t, b.Reader, 3)
				case "partial":
					b.Rows, b.Samples = b.Rows[1:], b.Samples[1:]
				case "order":
					slices.Reverse(b.Rows)
				case "digest":
					b.Samples[0].Digest[0] ^= 1
				case "clock":
					b.Samples[0].EarliestUnixMS++
				case "expired":
					b.f.now = now.Add(10 * time.Second)
				case "stalled":
					time.Sleep(10 * time.Second)
				case "stalled viewer":
					deadline = now.Add(2 * time.Second)
					time.Sleep(2 * time.Second)
				case "revision":
					b.Revision++
				case "custody":
					b.store.head[0] ^= 1
				case "gap":
					b.Samples[1].Wire = b.Samples[0].Wire
				}
				at, until, err := b.Reader.StructureWindow(b.Rows, b.View, b.Revision, b.Samples, deadline)
				if test == "valid" {
					if err != nil || !at.Equal(now) || !until.Equal(now.Add(10*time.Second)) {
						t.Fatal("lost a healthy peer or extended trust", at, until, err)
					}
				} else if err != ErrAuthority || !at.IsZero() || !until.IsZero() {
					t.Fatal("unbound window", at, until, err)
				}
			})
		})
	}
}
