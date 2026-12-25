package peerread

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// A synthetic independent digest and a private file model the two inputs.
// Temporary file writes here do not establish durable storage or atomicity.
type replayFixture struct {
	path string
	head [sha256.Size]byte
}

func replayTestStore(t *testing.T) *replayFixture {
	t.Helper()
	return &replayFixture{path: filepath.Join(t.TempDir(), "history")}
}

func (s *replayFixture) custody() ReplayCustody {
	return ReplayCustody{
		Head: func() ([sha256.Size]byte, error) { return s.head, nil },
		Commit: func(old, next [sha256.Size]byte, raw []byte) error {
			if old != s.head || sha256.Sum256(raw) != next {
				return ErrAuthority
			}
			if err := os.WriteFile(s.path, raw, 0600); err != nil {
				return err
			}
			s.head = next
			return nil
		},
	}
}

func (s *replayFixture) data(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (s *replayFixture) open(t *testing.T, f *fixture) *Reader {
	t.Helper()
	var raw []byte
	if s.head != ([sha256.Size]byte{}) {
		raw = s.data(t)
	}
	r, err := NewRecorded(f.current, f.clock, f.fetch, time.Second, s.custody(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRecordedReplaySurvivesRestart(t *testing.T) {
	f := setup(t, 3)
	s := replayTestStore(t)
	first := s.open(t, f)
	rows := read(t, first, 3)
	oldRow := rows[0]
	old := s.data(t)
	for _, marker := range [][]byte{[]byte("reachable"), []byte("unsynchronized"), []byte("agent_version")} {
		if bytes.Contains(old, marker) {
			t.Fatal("persisted observed fields")
		}
	}
	f.now = f.now.Add(time.Second)
	f.report(t, 0, 2, f.now)
	f.report(t, 1, 2, f.now)
	resumed := s.open(t, f)
	refuseReview(t, resumed, rows[0], f.auth.Trust, ErrAuthority)
	rows = read(t, resumed, 3)
	if rows[0].entry.ReportState != v5.Present || rows[1].entry.ReportState != v5.Present ||
		!matchesUnavailable(rows[2], f.auth.Peers[2].Member.Identity, "replay") {
		t.Fatal("restart revived an old report or blocked a new one")
	}
	refuseReview(t, first, oldRow, f.auth.Trust, ErrAuthority)
	denied(t, first)
	for _, bad := range [][]byte{nil, {}, old, append(bytes.Clone(s.data(t)), '\n'), s.data(t)[:40], make([]byte, MaxReplayBytes+1)} {
		if r, err := NewRecorded(f.current, f.clock, f.fetch, time.Second, s.custody(), bad); err != ErrAuthority || r != nil {
			t.Fatal("missing or changed private history accepted")
		}
	}
	f.now = f.now.Add(time.Second)
	f.report(t, 0, 1, f.now)
	f.report(t, 1, 2, f.now)
	f.report(t, 2, 2, f.now)
	rows = read(t, s.open(t, f), 3)
	for i := range 2 {
		if !matchesUnavailable(rows[i], f.auth.Peers[i].Member.Identity, "replay") {
			t.Fatal("sequence conflict accepted after restart")
		}
	}
	if rows[2].entry.ReportState != v5.Present || rows[2].Cached() {
		t.Fatal("healthy neighbor unavailable")
	}
}

func TestRecordedReplayPreservesTrustAndOrder(t *testing.T) {
	for _, change := range []string{"clock", "scope", "population", "key", "advance", "authority", "rotation"} {
		t.Run(change, func(t *testing.T) {
			f := setup(t, 2)
			s := replayTestStore(t)
			read(t, s.open(t, f), 2)
			old := s.head
			r := s.open(t, f)
			switch change {
			case "clock":
				f.now = f.now.Add(-time.Nanosecond)
			case "scope":
				f.auth.Trust.Scope = ref("other")
			case "population":
				slices.Reverse(f.auth.Peers)
			case "key":
				f.rotate(t)
			case "advance":
				f.registry(t, f.auth.Snapshot.Registry.Members())
			case "authority":
				s.head = [sha256.Size]byte{}
			case "rotation":
				f.rotate(t)
				f.registry(t, f.auth.Snapshot.Registry.Members())
				f.auth.Trust.Revision++
				f.now = f.now.Add(time.Second)
				f.report(t, 0, 1, f.now)
				f.report(t, 1, 2, f.now)
				rows := read(t, r, 2)
				if !matchesUnavailable(rows[0], f.auth.Peers[0].Member.Identity, "replay") || rows[1].entry.ReportState != v5.Present {
					t.Fatal("collector rotation reset replay history or blocked a new report")
				}
				again := s.open(t, f)
				f.auth.Trust.Revision--
				denied(t, again)
				return
			}
			r.fetch = func(context.Context, v5.NodeIdentity) (Report, error) {
				t.Error("acquired data despite lost continuity")
				return Report{}, ErrAuthority
			}
			denied(t, r)
			if sha256.Sum256(s.data(t)) != old {
				t.Fatal("refusal changed retained replay state")
			}
		})
	}
}

func TestRecordedReplayRequiresCustodyBeforeDelivery(t *testing.T) {
	for _, change := range []string{"write", "lost acknowledgement", "missing head", "changed bytes", "revoked", "selection", "canceled", "report expired"} {
		t.Run(change, func(t *testing.T) {
			f := setup(t, 1)
			s := replayTestStore(t)
			custody := s.custody()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			commits := 0
			custody.Commit = func(old, next [sha256.Size]byte, raw []byte) error {
				commits++
				switch change {
				case "write":
					return errors.New("private storage error")
				case "missing head":
					return nil
				}
				if err := s.custody().Commit(old, next, raw); err != nil {
					return err
				}
				switch change {
				case "lost acknowledgement":
					return ErrAuthority
				case "changed bytes":
					raw[0] ^= 1
				case "revoked":
					f.auth.Trust.Revision++
				case "selection":
					f.auth.Peers[0].Sequence++
				case "canceled":
					cancel()
				case "report expired":
					f.now = f.now.Add(MaxAge - time.Second)
				}
				return nil
			}
			r, err := NewRecorded(f.current, f.clock, f.fetch, time.Second, custody, nil)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := r.Refresh(ctx)
			if commits != 1 {
				t.Fatal("incorrect commit count")
			}
			if change == "report expired" {
				if err != nil || len(rows) != 1 || rows[0].entry.ReportState != v5.Stale || rows[0].entry.CurrentReachability != "unknown" || !rows[0].CurrentUntil().IsZero() {
					t.Fatal("persistence extended report freshness", err)
				}
				return
			}
			want := ErrAuthority
			if change == "canceled" {
				want = context.Canceled
			}
			if err != want || rows != nil || r.cache != nil || len(r.review.rows) != 0 {
				t.Fatal("unconfirmed delivery disclosed rows", err)
			}
			switch change {
			case "write", "lost acknowledgement", "missing head", "changed bytes":
				denied(t, r)
				if commits != 1 {
					t.Fatal("retried uncertain write")
				}
			}
			if change == "lost acknowledgement" || change == "canceled" {
				if !matchesUnavailable(read(t, s.open(t, f), 1)[0], f.auth.Peers[0].Member.Identity, "replay") {
					t.Fatal("independently committed sequence lost after interruption")
				}
			}
		})
	}
}

func TestRecordedReplayRejectsAmbiguousRecords(t *testing.T) {
	f := setup(t, 2)
	s := replayTestStore(t)
	read(t, s.open(t, f), 2)
	raw := s.data(t)
	for _, change := range []string{"schema", "duplicate", "order", "time", "checkpoint", "population", "extra members", "extra selections", "empty selection", "noncanonical"} {
		t.Run(change, func(t *testing.T) {
			var record replayRecord
			if err := json.Unmarshal(raw, &record); err != nil {
				t.Fatal(err)
			}
			switch change {
			case "schema":
				record.Schema = "other"
			case "duplicate":
				record.Seen = append(record.Seen, record.Seen[0])
			case "order":
				slices.Reverse(record.Seen)
			case "time":
				record.Seen[0].IssuedAt = record.AssessedAt.Add(time.Nanosecond)
			case "checkpoint":
				record.Checkpoint.CheckpointID = "other"
			case "population":
				record.Population[0] = record.Population[1]
			case "extra members":
				record.Population = make(replayPopulation, MaxPeers+1)
			case "extra selections":
				record.Seen = make(replaySelections, v5.MaxNodeAdmissionMembers+1)
			case "empty selection":
				record.Seen[0].Member.Selection = v5.NodeStateSelection{}
			}
			bad, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			if change == "noncanonical" {
				bad = append(bad, '\n')
			}
			s.head = sha256.Sum256(bad)
			if r, err := NewRecorded(f.current, f.clock, f.fetch, time.Second, s.custody(), bad); err != ErrAuthority || r != nil {
				t.Fatal("invalid replay record accepted")
			}
		})
	}
}

func TestRecordedReplayBoundsArraysDuringDecode(t *testing.T) {
	// Even a full array of empty objects fits well below the byte limit.
	// The decoder must reject the first excess element without retaining
	// a partially decoded list or relying on later membership validation.
	for _, tc := range []struct {
		name   string
		limit  int
		decode func([]byte) (int, error)
	}{
		{"population", MaxPeers, func(raw []byte) (int, error) {
			var ids replayPopulation
			err := json.Unmarshal(raw, &ids)
			return len(ids), err
		}},
		{"selections", v5.MaxNodeAdmissionMembers, func(raw []byte) (int, error) {
			var peers replaySelections
			err := json.Unmarshal(raw, &peers)
			return len(peers), err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			array := func(n int) []byte {
				raw := append([]byte("["), bytes.Repeat([]byte("{},"), n-1)...)
				return append(raw, []byte("{}]")...)
			}
			if got, err := tc.decode(array(tc.limit)); err != nil || got != tc.limit {
				t.Fatal("rejected maximum replay array", err)
			}
			for _, bad := range [][]byte{array(tc.limit + 1), array(tc.limit * 4), []byte("null")} {
				if got, err := tc.decode(bad); err != ErrAuthority || got != 0 {
					t.Fatal("unbounded replay array was decoded", err)
				}
			}
		})
	}
}

func TestRecordedReplayBindsRegistryGeneration(t *testing.T) {
	f := setup(t, 1)
	store := replayTestStore(t)
	read(t, store.open(t, f), 1)
	raw := store.data(t)
	for _, change := range []string{"policy", "policy digest", "authority", "lineage"} {
		t.Run(change, func(t *testing.T) {
			var record replayRecord
			if err := json.Unmarshal(raw, &record); err != nil || record.Generation != f.auth.Snapshot.Generation {
				t.Fatal("missing registry generation", err)
			}
			switch change {
			case "policy":
				record.Generation.Policy.Ref = "other"
			case "policy digest":
				record.Generation.Policy.SHA256 = record.Checkpoint.Snapshot.SHA256
			case "authority", "lineage":
				// Recompute both references so only the explicit authority
				// or lineage comparison detects the mismatch.
				if change == "authority" {
					record.Generation.AuthorityID = "other"
				} else {
					record.Generation.LineageID = "other"
				}
				generation, err := record.Generation.Reference()
				if err != nil {
					t.Fatal(err)
				}
				record.Checkpoint.Generation = generation
				record.Trust.Expected.Generation = generation
				record.Trust.Expected.Checkpoint, err = record.Checkpoint.Reference()
				if err != nil {
					t.Fatal(err)
				}
			}
			bad, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			store.head = sha256.Sum256(bad)
			if reader, err := NewRecorded(f.current, f.clock, f.fetch, time.Second, store.custody(), bad); err != ErrAuthority || reader != nil {
				t.Fatal("accepted replay state from a different registry generation")
			}
		})
	}
}
