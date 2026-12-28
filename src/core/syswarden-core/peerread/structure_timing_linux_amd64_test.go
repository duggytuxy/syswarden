package peerread

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestStructureTimelinesRemainBoundToRecordedChallenge(t *testing.T) {
	for _, test := range []string{"valid", "no receipt", "denied", "early", "late", "skew", "cached", "custody", "unrecorded", "expiry", "stall", "changed receipt"} {
		t.Run(test, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := NewSyntheticStructureBatch(t, test)
				now := b.View.AssessedAt()
				limit := now.Add(5 * time.Second)
				switch test {
				case "valid":
					r, err := v5.DecodeNativeDeclared(b.Samples[0].Wire)
					if err != nil {
						t.Fatal(err)
					}
					r.CapturedUnixMS -= 720
					b.Samples[0].Wire, err = v5.EncodeNativeDeclared(r)
					if err != nil {
						t.Fatal(err)
					}
					b.Samples[0].Digest = sha256.Sum256(b.Samples[0].Wire)
				case "no receipt":
					b.Samples[0] = StructureSample{Identity: b.Samples[0].Identity}
				case "cached":
					b.Rows = read(t, b.Reader, 3)
				case "custody":
					b.store.head[0] ^= 1
				case "expiry":
					b.f.now = limit
				case "stall":
					time.Sleep(5 * time.Second)
				case "changed receipt":
					b.Samples[2].Wire[0] ^= 1
				}
				at, until, times, err := b.Reader.StructureTimelines(b.Rows, b.View, b.Revision, b.Samples, limit, test != "denied")
				if test != "valid" && test != "no receipt" {
					if err != ErrAuthority || !at.IsZero() || !until.IsZero() || times != nil {
						t.Fatal("partial timing disclosure")
					}
					return
				}
				if err != nil || !at.Equal(now) || !until.Equal(limit) || len(times) != 3 ||
					times[1] != (StructureTimeline{Source: "No report"}) || times[2] != (StructureTimeline{Source: "Supplied"}) {
					t.Fatal("wrong refresh deadline or gap alignment", err, times)
				}
				if test == "no receipt" {
					if times[0] != (StructureTimeline{Source: "No receipt"}) {
						t.Fatal("withheld sample reported a clock")
					}
					return
				}
				first := times[0]
				if first.Source != "Supplied" || !first.Challenge.Equal(now.Add(-time.Second)) ||
					!first.Capture.Equal(now.Add(-720*time.Millisecond)) || !first.Observation.Equal(now) || !first.Collection.Equal(now) {
					t.Fatal("receipt and node clocks conflated", first)
				}
				if data, err := json.Marshal(first); err != nil || string(data) != "{}" {
					t.Fatal("private fields serialized")
				}
			})
		})
	}
}
