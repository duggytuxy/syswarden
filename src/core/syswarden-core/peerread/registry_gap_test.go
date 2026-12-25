package peerread

import (
	"context"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestRefreshRequiresCompleteRegistryPath(t *testing.T) {
	f := setup(t, 1)
	r := f.reader(t)
	old := read(t, r, 1)[0]
	prior := f.auth.Trust
	f.now = f.now.Add(time.Second)
	f.registry(t, f.auth.Snapshot.Registry.Members())
	mid := f.auth.Snapshot.Checkpoint
	tip := mid
	tip.CheckpointID, tip.Sequence, tip.PreviousSHA256 = "third", "3", f.auth.Trust.Expected.Checkpoint.SHA256
	ref, err := tip.Reference()
	if err != nil {
		t.Fatal(err)
	}
	f.auth.Trust.Expected.Checkpoint = ref
	f.auth.Snapshot.Checkpoint = tip
	f.auth.Trust.Revision++
	f.rotate(t)
	f.report(t, 0, 2, f.now)
	path := []v5.NodeRegistryCheckpoint{mid}
	if rows, err := f.reader(t).RefreshWithCheckpoints(t.Context(), path); err != ErrAuthority || rows != nil {
		t.Fatal("supplied initial trust")
	}
	r.fetch = func(context.Context, v5.NodeIdentity) (Report, error) {
		t.Error("unverified checkpoint reached fetch")
		return Report{}, ErrDisconnected
	}
	denied(t, r)
	refuseReview(t, r, old, prior, ErrAuthority)
	fork := mid
	fork.CheckpointID = "another"
	for _, bad := range [][]v5.NodeRegistryCheckpoint{{fork}, {mid, mid}, {tip}} {
		if rows, err := r.RefreshWithCheckpoints(t.Context(), bad); err != ErrAuthority || rows != nil || r.cache != nil || r.trust != prior {
			t.Fatal("invalid bridge changed the trusted state")
		}
	}
	r.fetch = f.fetch
	rows, err := r.RefreshWithCheckpoints(t.Context(), path)
	if err != nil || len(rows) != 1 || rows[0].Cached() || rows[0].entry.ReportState != v5.Present || r.trust != f.auth.Trust {
		t.Fatal("verified rotation failed", err)
	}
	path[0] = fork
	if _, _, err := r.TriageWindow(rows, r.trust.Scope, r.trust.Revision); err != nil {
		t.Fatal("review after rotation", err)
	}
	if rows, err := r.RefreshWithCheckpoints(t.Context(), []v5.NodeRegistryCheckpoint{mid}); err != ErrAuthority || rows != nil {
		t.Fatal("replayed path")
	}
	read(t, r, 1)
}
