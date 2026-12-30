package alertview

import (
	"encoding/json"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestFirewallCutoffUsesEarliestChallengeMillisecond(t *testing.T) {
	start := time.Unix(1800000000, 0).UTC()
	challenge := start.Add(999 * time.Microsecond)
	end := start.Add(v5.NativeTopologyLifetime)
	capture := end.Add(-time.Millisecond)
	at := capture.Add(500 * time.Microsecond)
	for _, change := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		got, err := ProjectStructureTiming(challenge, capture, challenge, at, at, end.Add(change))
		if change > 0 {
			if err != ErrInvalidView || got != (StructureTiming{}) {
				t.Fatal("extended the deadline by rounding the challenge up")
			}
			continue
		}
		if err != nil || got.FirewallAtCutoff != (change == 0) || got.WindowUsed != "29.999s" || got.CaptureAge != "under 1ms" || got.ReviewLeft != "under 1ms" {
			t.Fatal("capture or rounded display replaced the trusted acquisition window", got, err)
		}
		if data, err := json.Marshal(got); err != nil || string(data) != "{}" {
			t.Fatal("private timing serialized")
		}
	}
}
