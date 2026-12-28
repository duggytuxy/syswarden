package peerread

import (
	"context"
	"crypto/sha256"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestStructureReviewRequiresCurrentRecordedPeer(t *testing.T) {
	for _, test := range []string{"mixed", "unreadable", "at challenge", "short grant", "before challenge", "after collection",
		"wrong peer", "wrong report", "wrong scope", "wrong revision", "unsynchronized", "cached", "unrecorded", "invalid wire", "substitution",
		"forward denied", "revoked", "lost custody", "canceled", "expired", "stalled clock", "renewed"} {
		t.Run(test, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := setup(t, 2)
				id := f.auth.Peers[0].Member.Identity
				snap, err := v5.DecodeNodeSnapshot(f.reports[id].Document)
				if err != nil {
					t.Fatal(err)
				}
				snap.ObservedAt.Value = snap.CollectedAt
				if test != "unsynchronized" {
					snap.ClockQuality.Value = "synchronized"
				}
				f.signSnapshot(t, 0, snap)
				store := replayTestStore(t)
				reader := store.open(t, f)
				if test == "unrecorded" {
					reader = f.reader(t)
				}
				row := read(t, reader, 2)[0]
				if test == "cached" {
					row = read(t, reader, 2)[0]
				}
				receipt := v5.NativeDeclared{Schema: v5.NativeDeclaredSchema, Scope: v5.NativeDeclaredScope, CapturedUnixMS: f.now.UnixMilli(),
					Generation: 1, Input: "matched", Ingress: "matched", Forward: "missing", Declared: "matched"}
				switch test {
				case "unreadable":
					receipt.Generation = 0
					receipt.Input, receipt.Ingress, receipt.Forward, receipt.Declared = "unknown", "unknown", "unknown", "unknown"
				case "at challenge":
					receipt.CapturedUnixMS = row.issuedAt.UnixMilli()
				case "before challenge":
					receipt.CapturedUnixMS = row.issuedAt.UnixMilli() - 1
				case "after collection":
					receipt.CapturedUnixMS++
					f.now = f.now.Add(time.Second)
				}
				raw, err := v5.EncodeNativeDeclared(receipt)
				if err != nil {
					t.Fatal(err)
				}
				if test == "invalid wire" {
					raw = append(raw, ' ')
				}
				g := StructureAccess{Scope: f.auth.Trust.Scope, PeerRevision: f.auth.Trust.Revision, Identity: id, Report: f.auth.Peers[0].Member.Selection,
					Digest: sha256.Sum256(raw), ValidFrom: f.now, ValidUntil: f.now.Add(30 * time.Second), ReadStructure: true, IncludeForward: true, IncludeDeclared: true}
				until := f.now.Add(29 * time.Second)
				switch test {
				case "short grant":
					g.ValidUntil = f.now.Add(time.Second)
					until = g.ValidUntil
				case "wrong peer":
					g.Identity = f.auth.Peers[1].Member.Identity
				case "wrong report":
					g.Report = f.auth.Peers[1].Member.Selection
				case "wrong scope":
					g.Scope.Ref += "other"
				case "wrong revision":
					g.PeerRevision++
				case "substitution":
					g.Digest[0] ^= 1
				case "forward denied":
					g.IncludeForward = false
				}
				calls := 0
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				got, err := reader.ReviewStructure(ctx, row, raw, func() (StructureAccess, error) {
					calls++
					if calls == 2 {
						switch test {
						case "revoked":
							g.IncludeDeclared = false
						case "lost custody":
							store.head[0] ^= 1
						case "canceled":
							cancel()
						case "expired":
							f.now = until
						case "stalled clock":
							time.Sleep(29 * time.Second)
						case "renewed":
							f.report(t, 0, 2, f.now.Add(time.Second))
						}
					}
					return g, nil
				})
				switch test {
				case "mixed", "unreadable", "at challenge", "short grant":
					if err != nil || calls != 2 || !got.RecheckAt.Equal(until) {
						t.Fatal("incorrect live window", got, err)
					}
					if test == "unreadable" {
						if got.Finding != "unknown" || got.Input != "" {
							t.Fatal("unreadable receipt released layers")
						}
					} else if got.Finding != "missing" || got.Forward != "missing" || got.Status != "matched" {
						t.Fatal("omitted independent loss", got)
					}
				default:
					if got != (v5.NativeStructureReview{}) || err != ErrAuthority {
						t.Fatal("unauthorized peer supplied a finding", got, err)
					}
				}
			})
		})
	}
}
