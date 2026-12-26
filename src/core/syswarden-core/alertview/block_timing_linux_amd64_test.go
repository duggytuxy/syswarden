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

func TestBlockTimingRequiresCoherentControlExpiry(t *testing.T) {
	at := time.Unix(1767225620, 100_000_000).UTC()
	r := v5.BlockReview{Current: "effective", ObservedAt: at.Add(-time.Second).Format(time.RFC3339Nano),
		EvidenceUntil: at.Add(15 * time.Second), Limits: v5.BlockEvidenceLimits{Report: true}}
	for _, spec := range []struct {
		offset time.Duration
		want   string
	}{
		{15 * time.Second, "15s"},
		{time.Minute - time.Nanosecond, "59s"},
		{24 * time.Hour, "24h0m0s"},
		{24*time.Hour + time.Nanosecond, "over 24h"},
	} {
		r.ExpiresAt = at.Add(spec.offset).Format(time.RFC3339Nano)
		r.Limits.Effect = spec.offset == 15*time.Second
		got, err := ProjectBlockTiming(r, at, at.Add(2*time.Second))
		if err != nil || got.ControlLeft != spec.want || got.EvidenceLeft != "15s" || got.ReviewLeft != "2s" {
			t.Fatal("deadlines conflated", got, err)
		}
	}
	r.ExpiresAt = r.EvidenceUntil.Format(time.RFC3339Nano)
	r.Limits.Effect = true
	got, err := ProjectBlockTiming(r, r.EvidenceUntil.Add(-time.Nanosecond), r.EvidenceUntil)
	if err != nil || got.ControlLeft != "under 1s" {
		t.Fatal("last instant of simultaneous expiry", got, err)
	}
	for _, change := range []func(*v5.BlockReview){
		func(x *v5.BlockReview) { x.Current = "absent" },
		func(x *v5.BlockReview) { x.Limits.Effect = false },
		func(x *v5.BlockReview) { x.ExpiresAt = "" },
		func(x *v5.BlockReview) { x.ExpiresAt = "unknown" },
		func(x *v5.BlockReview) { x.ExpiresAt = x.EvidenceUntil.Add(-time.Nanosecond).Format(time.RFC3339Nano) },
		func(x *v5.BlockReview) { x.ExpiresAt = x.EvidenceUntil.Add(time.Nanosecond).Format(time.RFC3339Nano) },
	} {
		x := r
		change(&x)
		if got, err := ProjectBlockTiming(x, at, r.EvidenceUntil); err != ErrInvalidView || got != (BlockTiming{}) {
			t.Fatal("disputed expiry retained a duration", got)
		}
	}
}
