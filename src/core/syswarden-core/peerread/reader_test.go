package peerread

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
	"syswarden-core/fleetregistry"
)

type fixture struct {
	auth    Authorization
	key     *ecdsa.PrivateKey
	now     time.Time
	reports map[v5.NodeIdentity]Report
}

func ref(id string) v5.RateReference {
	return v5.RateReference{Ref: id, SHA256: strings.Repeat("a", 64)}
}

func (f *fixture) rotate(t *testing.T) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f.auth.Trust.CollectorKey = [91]byte(der)
	f.key = key
}

func (f *fixture) registry(t *testing.T, members []v5.NodeAdmissionMember) {
	t.Helper()
	g := v5.NodeRegistryGeneration{Schema: v5.NodeRegistryGenerationSchema, GenerationID: "generation", AuthorityID: "registry", LineageID: "lineage", Policy: ref("policy"), ClientTrust: ref("bundle"), Administration: ref("admin")}
	gr, err := g.Reference()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := v5.BuildNodeAdmissionRegistry("registry", v5.NodeAdmissionRegistryBinding{Registry: gr, Policy: g.Policy}, members)
	if err != nil {
		t.Fatal(err)
	}
	cp := v5.NodeRegistryCheckpoint{Schema: v5.NodeRegistryCheckpointSchema, CheckpointID: "first", AuthorityID: g.AuthorityID, LineageID: g.LineageID, Sequence: "1", PreviousSHA256: strings.Repeat("0", 64), Generation: gr, Snapshot: registry.Reference(), State: "active"}
	if prior := f.auth.Trust.Expected.Checkpoint; prior.Ref != "" {
		cp.CheckpointID, cp.Sequence, cp.PreviousSHA256 = "second", "2", prior.SHA256
	}
	cr, err := cp.Reference()
	if err != nil {
		t.Fatal(err)
	}
	f.auth.Trust.Expected = v5.NodeRegistryContinuityContext{AuthorityID: g.AuthorityID, LineageID: g.LineageID, Generation: gr, Checkpoint: cr}
	f.auth.Snapshot = fleetregistry.Snapshot{Generation: g, Checkpoint: cp, Registry: registry}
}

func (f *fixture) report(t *testing.T, i int, seq uint64, collected time.Time) {
	t.Helper()
	p := &f.auth.Peers[i]
	p.Sequence, p.IssuedAt = seq, collected.Add(-time.Second)
	stamp := collected.UTC().Format(time.RFC3339Nano)
	missing := v5.Field{State: v5.Missing}
	s := v5.NodeSnapshot{Schema: v5.NodeSnapshotSchema, Identity: p.Member.Identity, CollectorID: f.auth.Trust.CollectorID,
		SnapshotID: fmt.Sprintf("row.%d.%d", i, seq), CollectedAt: stamp, ValidUntil: collected.Add(time.Hour).UTC().Format(time.RFC3339Nano),
		Reachability: "reachable", LastSuccessfulContact: v5.Field{State: v5.Present, Value: stamp},
		ObservedAt:   v5.Field{State: v5.Present, Value: collected.Add(3 * time.Hour).UTC().Format(time.RFC3339Nano)},
		ClockQuality: v5.Field{State: v5.Present, Value: "unsynchronized"}, AgentVersion: v5.Field{State: v5.Partial, Value: "version"},
		PolicyRef: missing, ControlRef: missing, IntegrationRef: missing}
	f.signSnapshot(t, i, s)
}

func (f *fixture) signSnapshot(t *testing.T, i int, s v5.NodeSnapshot) {
	t.Helper()
	p := &f.auth.Peers[i]
	doc, err := v5.EncodeNodeSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := v5.NodeSnapshotSHA256(s)
	if err != nil {
		t.Fatal(err)
	}
	p.Member.Selection = v5.NodeStateSelection{SHA256: hash, CollectorID: s.CollectorID, SnapshotID: s.SnapshotID}
	digest, err := statementDigest(f.auth.Trust, *p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ecdsa.SignASN1(rand.Reader, f.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	f.reports[s.Identity] = Report{Document: doc, Signature: sig}
}

func setup(t *testing.T, n int) *fixture {
	t.Helper()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	f := &fixture{now: now, reports: make(map[v5.NodeIdentity]Report)}
	f.auth.Trust = Trust{Revision: 1, Scope: ref("read"), CollectorID: "collector", ValidFrom: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour), MaxReportAge: MaxAge}
	f.rotate(t)
	members := make([]v5.NodeAdmissionMember, n)
	for i := range members {
		id := v5.NodeIdentity{ClusterID: "cluster", NodeID: fmt.Sprintf("node.%d", n-i), Epoch: "first"}
		members[i] = v5.NodeAdmissionMember{Identity: id, Status: "active"}
		f.auth.Peers = append(f.auth.Peers, Peer{Member: v5.NodeStateInventoryMember{Identity: id}})
	}
	f.registry(t, members)
	for i := range members {
		f.report(t, i, 1, now)
	}
	return f
}

func (f *fixture) current() (Authorization, error) { return f.auth, nil }
func (f *fixture) clock() time.Time                { return f.now }
func (f *fixture) fetch(_ context.Context, id v5.NodeIdentity) (Report, error) {
	v, ok := f.reports[id]
	if !ok {
		return Report{}, ErrDisconnected
	}
	return v, nil
}

func (f *fixture) reader(t *testing.T) *Reader {
	t.Helper()
	r, err := New(f.current, f.clock, f.fetch, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func read(t *testing.T, r *Reader, n int) []Row {
	t.Helper()
	rows, err := r.Refresh(t.Context())
	if err != nil || len(rows) != n {
		t.Fatalf("rows %d, error %v", len(rows), err)
	}
	return rows
}

func denied(t *testing.T, r *Reader) {
	t.Helper()
	if rows, err := r.Refresh(t.Context()); !errors.Is(err, ErrAuthority) || rows != nil {
		t.Fatalf("authority denial returned %d rows, %v", len(rows), err)
	}
}

// Check every unavailable field while accounting for the private stamp
// attached to the row only after a successful refresh.
func matchesUnavailable(row Row, id v5.NodeIdentity, reason string) bool {
	want := unavailable(id, reason)
	want.assessment = row.assessment
	return row.assessment != nil && row == want
}

func TestFreshnessAndDisconnect(t *testing.T) {
	f := setup(t, 2)
	r := f.reader(t)
	rows := read(t, r, 2)
	first, ok := rows[0].Entry()
	if !ok || first.Identity != f.auth.Peers[0].Member.Identity || first.Selection != f.auth.Peers[0].Member.Selection ||
		first.ReportState != v5.Present || first.CurrentReachability != "reachable" || first.ClockQuality.Reported.Value != "unsynchronized" ||
		rows[0].Cached() || rows[0].CurrentUntil() != f.now.Add(89*time.Second) {
		t.Fatal("incorrect fresh projection")
	}
	first.AgentVersion.Reported.Value = "changed"
	delete(f.reports, first.Identity)
	rows = read(t, r, 2)
	for i, row := range rows {
		e, ok := row.Entry()
		if !ok || !row.Cached() || e.ReportState != v5.Stale || e.CurrentReachability != "unknown" || !row.CurrentUntil().IsZero() ||
			e.Reachability.State != v5.Stale || e.ObservedAt.State != v5.Stale || e.LastSuccessfulContact.State != v5.Stale ||
			e.AgentVersion.State != v5.Stale || e.AgentVersion.Reported != (v5.Field{State: v5.Partial, Value: "version"}) ||
			e.ControlRef.State != v5.Missing || e.CollectedAt != first.CollectedAt || e.ValidUntil != first.ValidUntil ||
			e.Reason != []string{"disconnected", "replay"}[i] {
			t.Fatalf("stale projection %d", i)
		}
	}
	f.now = f.now.Add(time.Second)
	f.report(t, 0, 2, f.now)
	if row := read(t, r, 2)[0]; row.cached || row.entry.ReportState != v5.Present {
		t.Fatal("new authenticated report did not recover")
	}
	if _, ok := (Row{}).Entry(); ok {
		t.Fatal("zero row exposed data")
	}
}

func TestExclusiveChallengeExpiryAndFutureCollectorTime(t *testing.T) {
	f := setup(t, 3)
	f.auth.Trust.MaxReportAge = 10 * time.Second
	f.report(t, 0, 1, f.now.Add(-9*time.Second))
	f.report(t, 1, 1, f.now.Add(-9*time.Second+time.Nanosecond))
	f.report(t, 2, 1, f.now.Add(time.Nanosecond))
	rows := read(t, f.reader(t), 3)
	if rows[0].entry.ReportState != v5.Stale || rows[0].entry.CurrentReachability != "unknown" || rows[0].Cached() ||
		rows[1].entry.ReportState != v5.Present || rows[1].CurrentUntil() != f.now.Add(time.Nanosecond) ||
		rows[2].entry.ReportState != v5.Rejected || rows[2].entry.ObservedAt.Reported.Value != "" {
		t.Fatal("invalid collector freshness boundary")
	}
}

func TestInvalidSourceIsolation(t *testing.T) {
	f := setup(t, 8)
	id := func(i int) v5.NodeIdentity { return f.auth.Peers[i].Member.Identity }
	mutate := func(i int, fn func(*Report)) { v := f.reports[id(i)]; fn(&v); f.reports[id(i)] = v }
	mutate(0, func(v *Report) { v.Document = f.reports[id(7)].Document })
	mutate(1, func(v *Report) { v.Signature = f.reports[id(7)].Signature })
	mutate(2, func(v *Report) { v.Document = bytes.Repeat([]byte("x"), v5.MaxDocumentBytes+1) })
	mutate(3, func(v *Report) {
		// Pin and authenticate malformed input to exercise the strict decoder.
		v.Document = []byte(`{"schema":"x","schema":"y"}`)
		p := &f.auth.Peers[3]
		p.Member.Selection.SHA256 = fmt.Sprintf("%x", sha256.Sum256(v.Document))
		digest, err := statementDigest(f.auth.Trust, *p)
		if err != nil {
			t.Fatal(err)
		}
		v.Signature, err = ecdsa.SignASN1(rand.Reader, f.key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
	})
	mutate(4, func(v *Report) { v.Signature = make([]byte, maxSignature+1) })
	mutate(5, func(v *Report) { v.Document = bytes.Replace(v.Document, []byte("version\"}"), []byte("hostile\"}"), 1) })
	f.auth.Peers[6] = Peer{Member: v5.NodeStateInventoryMember{Identity: id(6)}}
	rows := read(t, f.reader(t), 8)
	for i, row := range rows[:6] {
		if !matchesUnavailable(row, id(i), "report_rejected") {
			t.Fatalf("invalid input %d exposed fields", i)
		}
	}
	if !matchesUnavailable(rows[6], id(6), "missing_report") || rows[7].entry.ReportState != v5.Present {
		t.Fatal("neighbor affected by invalid input")
	}
}

func TestReplayAndRotation(t *testing.T) {
	f := setup(t, 1)
	r := f.reader(t)
	id := f.auth.Peers[0].Member.Identity
	read(t, r, 1)
	f.now = f.now.Add(time.Second)
	f.report(t, 0, 2, f.now)
	read(t, r, 1)
	for _, seq := range []uint64{1, 2} {
		f.now = f.now.Add(time.Second)
		f.report(t, 0, seq, f.now)
		if !matchesUnavailable(read(t, r, 1)[0], id, "replay") {
			t.Fatal("old or conflicting sequence accepted")
		}
	}
	f.now = f.now.Add(time.Second)
	f.report(t, 0, 3, f.now)
	old := f.auth.Trust
	f.rotate(t)
	f.auth.Trust.Revision++
	if !matchesUnavailable(read(t, r, 1)[0], id, "report_rejected") {
		t.Fatal("retired key accepted")
	}
	f.report(t, 0, 3, f.now)
	if read(t, r, 1)[0].entry.ReportState != v5.Present {
		t.Fatal("approved rotation failed")
	}
	delete(f.reports, id)
	rotated := f.auth.Trust
	f.auth.Trust.Revision++
	f.auth.Trust.Scope = ref("other")
	if !matchesUnavailable(read(t, r, 1)[0], id, "disconnected") {
		t.Fatal("cache crossed trust revision")
	}
	f.auth.Trust = rotated
	denied(t, r)
	f.auth.Trust = old
	denied(t, r)
}

func TestAuthorityPreflightAndRecheck(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"epoch":     func(f *fixture) { f.auth.Peers[0].Member.Identity.Epoch = "foreign" },
		"duplicate": func(f *fixture) { f.auth.Peers = append(f.auth.Peers, f.auth.Peers[0]) },
		"too many":  func(f *fixture) { f.auth.Peers = make([]Peer, MaxPeers+1) },
		"pin":       func(f *fixture) { f.auth.Trust.Expected.Checkpoint = ref("foreign") },
		"collector": func(f *fixture) { f.auth.Trust.CollectorID = "foreign" },
		"expiry":    func(f *fixture) { f.now = f.auth.Trust.ValidUntil },
		"range":     func(f *fixture) { f.auth.Trust.MaxReportAge = MaxAge + time.Nanosecond },
		"sequence":  func(f *fixture) { f.auth.Peers[0].Sequence = 0 },
		"bad key":   func(f *fixture) { f.auth.Trust.CollectorKey = [91]byte{} },
		"revocation": func(f *fixture) {
			members := f.auth.Snapshot.Registry.Members()
			members[0].Status = "revoked"
			f.registry(t, members)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, 1)
			change(f)
			r := f.reader(t)
			r.fetch = func(context.Context, v5.NodeIdentity) (Report, error) {
				t.Error("fetched outside authority")
				return Report{}, nil
			}
			denied(t, r)
		})
	}
	f := setup(t, 1)
	r := f.reader(t)
	read(t, r, 1)
	calls := 0
	r.current = func() (Authorization, error) {
		calls++
		if calls == 2 {
			return Authorization{}, errors.New("private revocation")
		}
		return f.auth, nil
	}
	denied(t, r)
	delete(f.reports, f.auth.Peers[0].Member.Identity)
	if read(t, r, 1)[0].entry.ReportState != v5.Unavailable {
		t.Fatal("cache survived authority loss")
	}
	f.now = f.now.Add(-time.Nanosecond)
	denied(t, r)
}

func TestTimeoutDoesNotFreezeHealthyPeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setup(t, 2)
		r := f.reader(t)
		slow := f.auth.Peers[0].Member.Identity
		release := make(chan struct{})
		defer close(release)
		r.fetch = func(ctx context.Context, id v5.NodeIdentity) (Report, error) {
			if id == slow {
				<-release
			}
			return f.fetch(ctx, id)
		}
		rows := read(t, r, 2)
		if !matchesUnavailable(rows[0], slow, "timeout") || rows[1].entry.ReportState != v5.Present {
			t.Fatal("timeout isolation")
		}
		if !matchesUnavailable(read(t, r, 2)[0], slow, "busy") {
			t.Fatal("duplicated a blocked call")
		}
	})
}

func TestCancelAndSingleRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setup(t, MaxParallel+1)
		r := f.reader(t)
		var calls atomic.Int32
		r.fetch = func(ctx context.Context, id v5.NodeIdentity) (Report, error) {
			calls.Add(1)
			<-ctx.Done()
			return f.fetch(ctx, id)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if rows, err := r.Refresh(ctx); err != context.Canceled || rows != nil {
				t.Error("canceled refresh exposed rows")
			}
		}()
		synctest.Wait()
		if calls.Load() != MaxParallel {
			t.Fatal("invalid concurrency bound")
		}
		if rows, err := r.Refresh(t.Context()); err != ErrBusy || rows != nil {
			t.Fatal("overlapping refresh")
		}
		cancel()
		<-done
		synctest.Wait()
		if len(r.cache) != 0 || len(r.seen) != 0 {
			t.Fatal("late result changed state")
		}
	})
}

func TestFiveHundredSelectedPeersDuringOutage(t *testing.T) {
	f := setup(t, 500)
	for _, p := range f.auth.Peers[:250] {
		delete(f.reports, p.Member.Identity)
	}
	rows := read(t, f.reader(t), 500)
	for i, row := range rows {
		if row.entry.Identity != f.auth.Peers[i].Member.Identity ||
			(i < 250 && row.entry.ReportState != v5.Unavailable) ||
			(i >= 250 && row.entry.ReportState != v5.Present) {
			t.Fatalf("incorrect row %d", i)
		}
	}
}

func TestReplacementAndRegistryRollback(t *testing.T) {
	f := setup(t, 1)
	r := f.reader(t)
	read(t, r, 1)
	prior := f.auth.Snapshot
	priorTrust := f.auth.Trust
	oldID := f.auth.Peers[0].Member.Identity
	nextID := oldID
	nextID.Epoch = "replacement"
	f.registry(t, []v5.NodeAdmissionMember{{Identity: nextID, Status: "active"}})
	f.auth.Trust.Revision++
	f.auth.Peers[0].Member.Identity = nextID
	if row := read(t, r, 1)[0]; !matchesUnavailable(row, nextID, "disconnected") {
		t.Fatal("cache crossed epochs")
	}
	f.reports[nextID] = f.reports[oldID]
	if row := read(t, r, 1)[0]; !matchesUnavailable(row, nextID, "report_rejected") {
		t.Fatal("old report crossed epochs")
	}
	f.report(t, 0, 1, f.now)
	if read(t, r, 1)[0].entry.ReportState != v5.Present {
		t.Fatal("replacement did not recover")
	}
	f.auth.Trust, f.auth.Snapshot = priorTrust, prior
	f.auth.Trust.Revision = 3
	f.auth.Peers[0].Member.Identity = oldID
	denied(t, r)
}

func TestAdjacentRegistryContinuityAcrossRotation(t *testing.T) {
	for _, conflict := range []string{"different predecessor", "reused checkpoint ID"} {
		t.Run(conflict, func(t *testing.T) {
			f := setup(t, 1)
			r := f.reader(t)
			row := read(t, r, 1)[0]
			prior := f.auth.Trust
			f.now = f.now.Add(time.Second)
			f.registry(t, f.auth.Snapshot.Registry.Members())
			f.auth.Trust.Revision++
			f.rotate(t)
			next := f.auth.Snapshot.Checkpoint
			cp := &f.auth.Snapshot.Checkpoint
			if conflict == "different predecessor" {
				cp.PreviousSHA256 = strings.Repeat("b", 64)
			} else {
				cp.CheckpointID = prior.Expected.Checkpoint.Ref
			}
			// The presented snapshot, local pin and new signature all
			// agree. Only the reader's prior checkpoint exposes the fork.
			selectCheckpoint := func() {
				t.Helper()
				pin, err := cp.Reference()
				if err != nil {
					t.Fatal(err)
				}
				f.auth.Trust.Expected.Checkpoint = pin
				f.report(t, 0, 2, f.now)
				if _, err := f.auth.validate(f.now); err != nil {
					t.Fatal("invalid standalone authorization", err)
				}
			}
			selectCheckpoint()
			r.fetch = func(context.Context, v5.NodeIdentity) (Report, error) {
				t.Error("acquired data for a conflicting checkpoint")
				return Report{}, ErrDisconnected
			}
			denied(t, r)
			refuseReview(t, r, row, prior, ErrAuthority)
			if r.trust != prior || r.cache != nil {
				t.Fatal("conflicting rotation replaced the prior pin or retained the cache")
			}
			*cp = next
			selectCheckpoint()
			r.fetch = f.fetch
			got := read(t, r, 1)[0]
			if got.Cached() || got.entry.ReportState != v5.Present || r.trust != f.auth.Trust {
				t.Fatal("the independently approved direct successor did not recover")
			}
		})
	}
}

func TestConcurrentSelectionAndScopeChange(t *testing.T) {
	f := setup(t, 2)
	r := f.reader(t)
	calls := 0
	r.current = func() (Authorization, error) {
		calls++
		switch calls {
		case 2:
			f.now = f.now.Add(time.Second)
			f.report(t, 0, 2, f.now)
		case 4:
			f.auth.Trust.Revision++
			f.auth.Trust.Scope = ref("changed")
		}
		return f.auth, nil
	}
	rows := read(t, r, 2)
	if !matchesUnavailable(rows[0], f.auth.Peers[0].Member.Identity, "selection_changed") ||
		rows[1].entry.ReportState != v5.Present {
		t.Fatal("selection change affected another node")
	}
	denied(t, r)
}

func TestUnknownErrorAndCorruptionDoNotRevealCache(t *testing.T) {
	f := setup(t, 2)
	r := f.reader(t)
	read(t, r, 2)
	r.fetch = func(_ context.Context, id v5.NodeIdentity) (Report, error) {
		v := f.reports[id]
		if id == f.auth.Peers[0].Member.Identity {
			return v, errors.New("private adapter error")
		}
		v.Document = append(bytes.Clone(v.Document), ' ')
		return v, nil
	}
	for i, row := range read(t, r, 2) {
		if !matchesUnavailable(row, f.auth.Peers[i].Member.Identity, "report_rejected") {
			t.Fatal("report error exposed cache")
		}
	}
}
