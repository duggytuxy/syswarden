package alertview

import (
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestBlockTimingSeparatesEvidenceAndReview(t *testing.T) {
	at := time.Unix(1767225620, 100_000_000).UTC()
	r := v5.BlockReview{Current: "effective", ObservedAt: at.Add(-7900 * time.Millisecond).Format(time.RFC3339Nano),
		EvidenceUntil: at.Add(15*time.Second + time.Nanosecond), Limits: v5.BlockEvidenceLimits{Report: true}}
	for _, current := range []string{"effective", "absent"} {
		r.Current = current
		got, err := ProjectBlockTiming(r, at, at.Add(2*time.Second-time.Nanosecond))
		if err != nil || got != (BlockTiming{ObservationAge: "7s", EvidenceLeft: "15s", ReviewLeft: "1s"}) {
			t.Fatal(current, got, err)
		}
		got, err = ProjectBlockTiming(r, r.EvidenceUntil.Add(-time.Nanosecond), r.EvidenceUntil)
		if err != nil || got.EvidenceLeft != "under 1s" || got.ReviewLeft != "under 1s" {
			t.Fatal("fractional review extended or lost", got, err)
		}
	}
	for _, scenario := range []string{"stale", "gap", "future", "viewer expired", "evidence expired", "late access"} {
		x, now, end := r, at, r.EvidenceUntil
		switch scenario {
		case "stale":
			x.Current = "unverified"
		case "gap":
			x.Gap = "chronology"
		case "future":
			x.ObservedAt = at.Add(time.Nanosecond).Format(time.RFC3339Nano)
		case "viewer expired":
			end = now
		case "evidence expired":
			now = end
		case "late access":
			end = end.Add(time.Nanosecond)
		}
		if got, err := ProjectBlockTiming(x, now, end); err == nil || got != (BlockTiming{}) {
			t.Fatal(scenario, got)
		}
	}
}
