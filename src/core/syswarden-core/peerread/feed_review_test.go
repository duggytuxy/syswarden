package peerread

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

type feedRequest struct {
	publisher, consumer    Row
	trust                  Trust
	distribution, approval [91]byte
}

func feedKey(t *testing.T) [91]byte {
	t.Helper()
	var f fixture
	f.rotate(t)
	return f.auth.Trust.CollectorKey
}

func feedPair(t *testing.T, f *fixture, r *Reader) feedRequest {
	t.Helper()
	rows := read(t, r, len(f.auth.Peers))
	return feedRequest{rows[0], rows[1], f.auth.Trust, feedKey(t), feedKey(t)}
}

func (q feedRequest) check(t *testing.T, r *Reader, at, until time.Time, want error) {
	t.Helper()
	got, end, err := r.FeedWindow(q.publisher, q.consumer, q.trust.Scope, q.trust.Revision, q.distribution, q.approval)
	if err != want || got != at || end != until {
		t.Fatal("incorrect feed review interval or error", err)
	}
}

func (q feedRequest) deny(t *testing.T, r *Reader, want error) {
	t.Helper()
	q.check(t, r, time.Time{}, time.Time{}, want)
}

func TestFeedWindowAtomicReview(t *testing.T) {
	// Advance trusted time explicitly while holding elapsed time fixed
	// at the one-nanosecond boundary. Separate tests advance both clocks.
	synctest.Test(t, feedWindowAtomicReview)
}

func feedWindowAtomicReview(t *testing.T) {
	f := setup(t, 2)
	r := f.reader(t)
	q := feedPair(t, f, r)
	q.deny(t, nil, ErrConfig)
	q.deny(t, &Reader{}, ErrConfig)
	r.fetch = func(context.Context, v5.NodeIdentity) (Report, error) {
		t.Error("review fetched a report")
		return Report{}, ErrDisconnected
	}
	calls := 0
	r.current = func() (Authorization, error) {
		calls++
		if calls == 1 {
			q.deny(t, r, ErrBusy)
			refuseReview(t, r, q.consumer, q.trust, ErrBusy)
			if rows, err := r.Refresh(t.Context()); err != ErrBusy || rows != nil {
				t.Fatal("refresh overlapped feed review", err)
			}
		}
		return f.auth, nil
	}
	deadline := f.now.Add(MaxAge)
	f.now = deadline.Add(-time.Nanosecond)
	q.check(t, r, f.now, deadline, nil)
	if calls != 1 || q.publisher.CurrentUntil().After(f.now) || q.consumer.CurrentUntil().After(f.now) {
		t.Fatal("review split authority checks or renewed report freshness")
	}
	f.now = deadline
	q.deny(t, r, ErrAuthority)

	f = setup(t, 2)
	f.auth.Trust.ValidUntil = f.now.Add(7*time.Second + time.Nanosecond)
	for i := range f.auth.Peers {
		f.report(t, i, 1, f.now)
	}
	r = f.reader(t)
	q = feedPair(t, f, r)
	f.now = q.trust.ValidUntil.Add(-time.Nanosecond)
	q.check(t, r, f.now, q.trust.ValidUntil, nil)
	f.now = q.trust.ValidUntil
	q.deny(t, r, ErrAuthority)
}

func TestFeedWindowExactRowsAndScope(t *testing.T) {
	f := setup(t, 2)
	f.auth.Peers[1] = Peer{Member: v5.NodeStateInventoryMember{Identity: f.auth.Peers[1].Member.Identity}}
	r, other := f.reader(t), f.reader(t)
	read(t, r, 2)
	read(t, other, 2)
	// All three batches have the same timestamp and public fields.
	foreign := read(t, other, 2)
	prior := read(t, r, 2)
	q := feedPair(t, f, r)
	if !q.publisher.Cached() || q.consumer.entry.ReportState != v5.Unavailable {
		t.Fatal("expected historical and absent reports")
	}
	for name, change := range map[string]func(*feedRequest){
		"same identity":     func(p *feedRequest) { p.consumer = p.publisher },
		"zero publisher":    func(p *feedRequest) { p.publisher = Row{} },
		"zero consumer":     func(p *feedRequest) { p.consumer = Row{} },
		"foreign publisher": func(p *feedRequest) { p.publisher = foreign[0] },
		"foreign consumer":  func(p *feedRequest) { p.consumer = foreign[1] },
		"prior publisher":   func(p *feedRequest) { p.publisher = prior[0] },
		"prior consumer":    func(p *feedRequest) { p.consumer = prior[1] },
		"changed publisher": func(p *feedRequest) { p.publisher.cached = false },
		"changed consumer":  func(p *feedRequest) { p.consumer.entry.Reason = "changed" },
		"same digest":       func(p *feedRequest) { p.trust.Scope.Ref = "another" },
		"same reference":    func(p *feedRequest) { p.trust.Scope.SHA256 = strings.Repeat("b", 64) },
		"revision":          func(p *feedRequest) { p.trust.Revision++ },
	} {
		t.Run(name, func(t *testing.T) {
			bad := q
			change(&bad)
			bad.deny(t, r, ErrAuthority)
		})
	}
	q.check(t, r, f.now, f.now.Add(MaxAge), nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if rows, err := r.Refresh(ctx); err != context.Canceled || rows != nil {
		t.Fatal("canceled refresh returned rows", err)
	}
	q.deny(t, r, ErrAuthority)
}

func TestFeedWindowAuthorityLoss(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *fixture, *Reader){
		"publisher revoked": func(t *testing.T, f *fixture, _ *Reader) {
			members := f.auth.Snapshot.Registry.Members()
			for i := range members {
				if members[i].Identity == f.auth.Peers[0].Member.Identity {
					members[i].Status = "revoked"
				}
			}
			f.registry(t, members)
		},
		"consumer replaced": func(t *testing.T, f *fixture, _ *Reader) {
			members := f.auth.Snapshot.Registry.Members()
			id := &f.auth.Peers[1].Member.Identity
			for i := range members {
				if members[i].Identity == *id {
					id.Epoch = "replacement"
					members[i].Identity = *id
				}
			}
			f.registry(t, members)
			f.auth.Trust.Revision++
		},
		"lookup": func(_ *testing.T, _ *fixture, r *Reader) {
			r.current = func() (Authorization, error) { return Authorization{}, ErrDisconnected }
		},
		"clock rollback":      func(_ *testing.T, f *fixture, _ *Reader) { f.now = f.now.Add(-time.Nanosecond) },
		"order":               func(_ *testing.T, f *fixture, _ *Reader) { slices.Reverse(f.auth.Peers) },
		"publisher selection": func(_ *testing.T, f *fixture, _ *Reader) { f.auth.Peers[0].Sequence++ },
		"consumer selection":  func(_ *testing.T, f *fixture, _ *Reader) { f.auth.Peers[1].Sequence++ },
		"neighbor selection":  func(_ *testing.T, f *fixture, _ *Reader) { f.auth.Peers[2].Sequence++ },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, 3)
			r := f.reader(t)
			q := feedPair(t, f, r)
			prior, now := f.auth, f.now
			prior.Peers = slices.Clone(prior.Peers)
			change(t, f, r)
			q.deny(t, r, ErrAuthority)
			f.auth, f.now, r.current = prior, now, f.current
			q.deny(t, r, ErrAuthority)
			refuseReview(t, r, q.publisher, q.trust, ErrAuthority)
		})
	}
}

func TestFeedWindowKeySeparation(t *testing.T) {
	f := setup(t, 2)
	transport, producer := feedKey(t), feedKey(t)
	// Retired keys on a member outside the selection remain reserved.
	id := v5.NodeIdentity{ClusterID: "cluster", NodeID: "other", Epoch: "first"}
	generation, policy := f.auth.Trust.Expected.Generation, f.auth.Snapshot.Generation.Policy
	from, until := f.now.Add(-time.Hour).Format(time.RFC3339), f.now.Format(time.RFC3339)
	tg := v5.NodeTransportGrant{
		Schema: v5.NodeTransportGrantSchema, CredentialID: "transport", Identity: id,
		Registry: generation, Policy: policy, Status: "revoked", NotBefore: from, NotAfter: until,
		Algorithm: "ecdsa-p256", PublicKeySHA256: fmt.Sprintf("%x", sha256.Sum256(transport[:])),
		CertificateSHA256: strings.Repeat("c", 64), IssuerSHA256: strings.Repeat("d", 64),
	}
	pg := v5.NodeProducerGrant{
		Schema: v5.NodeProducerGrantSchema, GrantID: "producer", Identity: id,
		Registry: generation, Policy: policy, Status: "revoked", NotBefore: from, NotAfter: until,
		SourceID: "source", PayloadSchema: "sample", KeyID: "key", Algorithm: "ecdsa-p256-sha256",
		PublicKeySHA256: fmt.Sprintf("%x", sha256.Sum256(producer[:])),
	}
	members := append(f.auth.Snapshot.Registry.Members(), v5.NodeAdmissionMember{
		Identity: id, Status: "revoked",
		Transport: []v5.NodeTransportSlot{{Grant: tg, AdmitFrom: from, AdmitUntil: until}},
		Producers: []v5.NodeProducerSlot{{Grant: pg, AdmitFrom: from, AdmitUntil: until}},
	})
	f.registry(t, members)
	for i := range f.auth.Peers {
		f.report(t, i, 1, f.now)
	}
	r := f.reader(t)
	q := feedPair(t, f, r)
	bad := q
	bad.approval = bad.distribution
	bad.deny(t, r, ErrAuthority)
	malformed := q.distribution
	clear(malformed[len(malformed)-64:])
	for name, key := range map[string][91]byte{
		"zero": {}, "invalid point": malformed, "collector": q.trust.CollectorKey,
		"transport": transport, "producer": producer,
	} {
		t.Run(name, func(t *testing.T) {
			bad := q
			bad.distribution = key
			bad.deny(t, r, ErrAuthority)
			bad = q
			bad.approval = key
			bad.deny(t, r, ErrAuthority)
		})
	}
	q.check(t, r, f.now, f.now.Add(MaxAge), nil)
}
