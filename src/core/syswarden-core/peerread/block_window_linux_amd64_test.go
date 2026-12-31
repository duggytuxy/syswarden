package peerread

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// SyntheticBlockReview also supplies the external console test with an
// independently signed node report and an authorized control selection.
type SyntheticBlockReview struct {
	Reader    *Reader
	Row       Row
	Binding   BlockBinding
	Selection v5.BlockSelection
	Records   v5.BlockRecords
	Policy    v5.RateReference
	At        time.Time
	f         *fixture
	store     *replayFixture
}

func NewSyntheticBlockReview(t *testing.T, change string) SyntheticBlockReview {
	t.Helper()
	rec, sel := blockFixture(t, func(b []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return bytes.TrimSpace(b)
	})
	f := setup(t, 1)
	f.now = time.Unix(1767225620, 0).UTC()
	f.auth.Trust.ValidFrom, f.auth.Trust.ValidUntil = f.now.Add(-time.Hour), f.now.Add(time.Hour)
	f.auth.Trust.Expected = v5.NodeRegistryContinuityContext{}
	id := sel.Attempt.ExpectedIdentity
	f.auth.Peers[0].Member.Identity = id
	f.registry(t, []v5.NodeAdmissionMember{{Identity: id, Status: "active"}})
	observed, err := time.Parse(time.RFC3339Nano, rec.Control.ObservedAt.Value)
	if err != nil {
		t.Fatal(err)
	}
	collected := observed.Add(time.Second)
	switch change {
	case "early":
		collected = collected.Add(time.Nanosecond)
	case "end":
		collected = observed
	case "late":
		collected = observed.Add(-time.Nanosecond)
	}
	f.report(t, 0, 1, collected)
	snap, err := v5.DecodeNodeSnapshot(f.reports[id].Document)
	if err != nil {
		t.Fatal(err)
	}
	snap.ClockQuality.Value = "synchronized"
	snap.ObservedAt.Value = snap.CollectedAt
	snap.ValidUntil = f.now.Add(12 * time.Second).Format(time.RFC3339)
	f.signSnapshot(t, 0, snap)
	store := replayTestStore(t)
	r := store.open(t, f)
	if change == "unrecorded" {
		r = f.reader(t)
	}
	row := read(t, r, 1)[0]
	if change == "cache" {
		row = read(t, r, 1)[0]
	}
	binding := BlockBinding{Scope: f.auth.Trust.Scope, Revision: f.auth.Trust.Revision, Report: f.auth.Peers[0].Member.Selection}
	return SyntheticBlockReview{r, row, binding, sel, rec, f.auth.Snapshot.Generation.Policy, f.now, f, store}
}

func TestBlockWindowRequiresTheSameCurrentCollectorChallenge(t *testing.T) {
	for _, scenario := range []string{"start", "end", "early", "late", "cache", "unrecorded", "policy", "revision", "scope", "report", "pin", "stale", "viewer", "elapsed", "custody", "refresh"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := NewSyntheticBlockReview(t, scenario)
				deadline := b.At.Add(30 * time.Second)
				switch scenario {
				case "policy":
					b.Policy.Ref = "other"
				case "revision":
					b.Binding.Revision++
				case "scope":
					b.Binding.Scope.Ref = "other"
				case "report":
					b.Binding.Report.SnapshotID = "other"
				case "pin":
					b.Selection.Pins.Control[0] ^= 1
				case "stale":
					b.Selection.MaxAge = 12 * time.Second
				case "viewer":
					deadline = b.At.Add(time.Second)
				case "elapsed":
					time.Sleep(12 * time.Second)
				case "custody":
					b.store.head[0] ^= 1
				case "refresh":
					read(t, b.Reader, 1)
				}
				at, until, err := b.Reader.BlockWindow(b.Row, b.Binding, b.Policy, b.Selection, b.Records, deadline)
				if scenario == "start" || scenario == "end" || scenario == "viewer" {
					if err != nil || !at.Equal(b.At) || until.Sub(at) != min(12*time.Second, deadline.Sub(at)) {
						t.Fatal("lost endpoint or extended read", at, until, err)
					}
				} else if err != ErrAuthority || !at.IsZero() || !until.IsZero() {
					t.Fatal("unbound window", scenario)
				}
			})
		})
	}
}
