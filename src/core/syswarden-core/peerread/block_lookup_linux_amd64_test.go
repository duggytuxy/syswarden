package peerread

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestPeerBlockLookupRequiresCurrentAuthorityBeforeReading(t *testing.T) {
	for _, scenario := range []string{"current", "cache", "unrecorded", "early", "denied", "invalid", "custody", "timeout", "refresh", "revoked", "changed", "elapsed", "deadline"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := NewSyntheticBlockReview(t, scenario)
				deadline := b.At.Add(time.Second)
				noRead := false
				switch scenario {
				case "cache", "unrecorded", "denied":
					noRead = true
				case "invalid":
					noRead = true
					b.Selection.Pins = v5.BlockPins{}
				case "custody":
					noRead = true
					b.store.head[0] ^= 1
				case "elapsed":
					noRead = true
					time.Sleep(time.Second)
				case "deadline":
					b.Selection.AttemptUntil = b.At.Unix() + 1
				}
				var reads atomic.Int32
				checks := 0
				allow := func(at time.Time) bool {
					checks++
					return scenario != "denied" && (scenario != "revoked" || checks == 1) && at.Equal(b.At)
				}
				got, err := b.Reader.LookupBlock(t.Context(), b.Row, b.Binding, b.Policy, b.Selection, deadline, allow,
					func(ctx context.Context, pins v5.BlockPins) (v5.BlockRecords, error) {
						reads.Add(1)
						end, ok := ctx.Deadline()
						if !ok || time.Until(end) > min(time.Second, b.Reader.timeout) || pins != b.Selection.Pins {
							t.Error("unbounded lookup or wrong records")
						}
						records := b.Records
						switch scenario {
						case "timeout":
							<-ctx.Done()
						case "refresh":
							if _, err := b.Reader.Refresh(ctx); err != nil {
								t.Error(err)
							}
						case "changed":
							records.Decision.ReasonCode.Value = "different"
						}
						return records, nil
					})
				if noRead != (reads.Load() == 0) || reads.Load() > 1 {
					t.Fatal("wrong number of private reads")
				}
				if scenario == "current" || scenario == "deadline" {
					if err != nil || got != b.Records || checks != 2 {
						t.Fatal("lost authorized records", err)
					}
				} else if err != ErrAuthority || got != (v5.BlockRecords{}) {
					t.Fatal("ineligible records released")
				}
			})
		})
	}
}
