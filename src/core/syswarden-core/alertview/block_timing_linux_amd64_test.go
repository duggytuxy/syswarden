package alertview

import (
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestBlockTimingSeparatesEvidenceAndReview(t *testing.T) {
	at := time.Unix(1767225620, 100_000_000).UTC()
	r := v5.BlockReview{Current: "effective", ExpiryRelation: "no_deadline", ObservedAt: at.Add(-7900 * time.Millisecond).Format(time.RFC3339Nano),
		RecordedAt:    at.Add(-8900 * time.Millisecond).Format(time.RFC3339Nano),
		CollectedAt:   at.Format(time.RFC3339Nano),
		EvidenceUntil: at.Add(15*time.Second + time.Nanosecond), Limits: v5.BlockEvidenceLimits{Report: true}}
	for _, current := range []string{"effective", "absent"} {
		r.Current = current
		got, err := ProjectBlockTiming(r, at, at.Add(2*time.Second-time.Nanosecond))
		if err != nil || got != (BlockTiming{ObservationAge: "7s", EvidenceLeft: "15s", ReviewLeft: "1s",
			OutcomeToObservation: "1s", ObservationToCollection: "7s", CollectionToAssessment: "0s"}) {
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
	r := v5.BlockReview{Current: "effective", ExpiryRelation: "no_deadline", ObservedAt: at.Add(-time.Second).Format(time.RFC3339Nano),
		RecordedAt:    at.Add(-2 * time.Second).Format(time.RFC3339Nano),
		CollectedAt:   at.Format(time.RFC3339Nano),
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

func TestBlockTimingSeparatesVerifierCollectionFromAssessment(t *testing.T) {
	at := time.Unix(1767225620, 0).UTC()
	observed := at.Add(-5 * time.Second)
	r := v5.BlockReview{Current: "effective", ExpiryRelation: "no_deadline", ObservedAt: observed.Format(time.RFC3339Nano),
		RecordedAt:    observed.Add(-time.Second).Format(time.RFC3339Nano),
		EvidenceUntil: at.Add(15 * time.Second), Limits: v5.BlockEvidenceLimits{Age: true}}
	for _, spec := range []struct {
		when          time.Time
		before, after string
	}{
		{observed, "0s", "5s"},
		{observed.Add(time.Nanosecond), "under 1s", "4s"},
		{observed.Add(2 * time.Second), "2s", "3s"},
		{at.Add(-time.Nanosecond), "4s", "under 1s"},
		{at, "5s", "0s"},
	} {
		r.CollectedAt = spec.when.Format(time.RFC3339Nano)
		got, err := ProjectBlockTiming(r, at, r.EvidenceUntil)
		if err != nil || got.ObservationToCollection != spec.before || got.CollectionToAssessment != spec.after ||
			got.ObservationAge != "5s" || got.EvidenceLeft != "15s" {
			t.Fatal("wrong collection intervals", got, err)
		}
	}
	for _, change := range []func(*v5.BlockReview){
		func(x *v5.BlockReview) { x.CollectedAt = "" },
		func(x *v5.BlockReview) { x.CollectedAt = observed.Add(-time.Nanosecond).Format(time.RFC3339Nano) },
		func(x *v5.BlockReview) { x.CollectedAt = at.Add(time.Nanosecond).Format(time.RFC3339Nano) },
		func(x *v5.BlockReview) { x.CollectedAt = "2026-01-01T00:00:20+00:00" },
		func(x *v5.BlockReview) { x.ObservedAt = "2026-01-01T00:00:15.0Z" },
		func(x *v5.BlockReview) { x.Limits = v5.BlockEvidenceLimits{} },
	} {
		x := r
		change(&x)
		if got, err := ProjectBlockTiming(x, at, r.EvidenceUntil); err != ErrInvalidView || got != (BlockTiming{}) {
			t.Fatal("inconsistent evidence disclosed timing", got)
		}
	}
}

func TestBlockTimingExplainsAttemptDeadline(t *testing.T) {
	at := time.Unix(1767225620, 0).UTC()
	deadline := at.Add(-time.Second)
	review := v5.BlockReview{Current: "effective", ObservedAt: deadline.Format(time.RFC3339),
		RecordedAt:  deadline.Add(-time.Second).Format(time.RFC3339Nano),
		CollectedAt: at.Format(time.RFC3339), EvidenceUntil: at.Add(time.Minute),
		Limits: v5.BlockEvidenceLimits{Age: true}, AttemptDeadline: deadline}
	for _, state := range []string{"effective", "absent"} {
		review.Current, review.ExpiryRelation = state, "no_expiry"
		if state == "absent" {
			review.ExpiryRelation = "absent"
		}
		got, err := ProjectBlockTiming(review, at, at.Add(time.Second))
		advice := "The control was active at or after the attempt deadline. Review ownership and any renewal before cleanup."
		if state == "absent" {
			advice = "The control was absent at or after the attempt deadline. Other owners may still block this address."
		}
		if err != nil || got.AttemptDeadline != deadline.Format(time.RFC3339) || got.AttemptAdvice != advice {
			t.Fatal("wrong owner guidance", got, err)
		}
	}
	for _, change := range []func(*v5.BlockReview){
		func(x *v5.BlockReview) { x.AttemptDeadline = at.Add(time.Second) },
		func(x *v5.BlockReview) { x.AttemptDeadline = x.EvidenceUntil },
		func(x *v5.BlockReview) { x.AttemptDeadline = deadline.Add(-time.Nanosecond) },
		func(x *v5.BlockReview) { x.ObservedAt = deadline.Add(-time.Nanosecond).Format(time.RFC3339Nano) },
		func(x *v5.BlockReview) { x.Limits.Attempt = true },
		func(x *v5.BlockReview) { x.Limits.Attempt, x.AttemptDeadline = true, time.Time{} },
	} {
		x := review
		change(&x)
		if got, err := ProjectBlockTiming(x, at, at.Add(time.Second)); err != ErrInvalidView || got != (BlockTiming{}) {
			t.Fatal("inconsistent attempt guidance")
		}
	}
	review.AttemptDeadline, review.Limits.Attempt = review.EvidenceUntil, true
	got, err := ProjectBlockTiming(review, at, at.Add(time.Second))
	if err != nil || got.AttemptAdvice != "This observation precedes the attempt deadline. Check again at or after the deadline." {
		t.Fatal("lost a pending attempt check", err)
	}
}

func TestBlockTimingBindsOutcomeToVerifierObservation(t *testing.T) {
	at := time.Unix(1767225620, 0).UTC()
	observed := at.Add(-12 * time.Second)
	review := v5.BlockReview{Outcome: "verified", ExpiryRelation: "no_deadline", ObservedAt: observed.Format(time.RFC3339),
		CollectedAt:   at.Add(-10 * time.Second).Format(time.RFC3339),
		EvidenceUntil: observed.Add(time.Minute), Limits: v5.BlockEvidenceLimits{Age: true}}
	for _, current := range []string{"effective", "absent"} {
		review.Current = current
		for _, test := range []struct {
			delay time.Duration
			want  string
		}{
			{0, "0s"}, {time.Nanosecond, "under 1s"}, {5 * time.Second, "5s"},
			{24 * time.Hour, "24h0m0s"}, {24*time.Hour + time.Nanosecond, "over 24h"},
		} {
			review.RecordedAt = observed.Add(-test.delay).Format(time.RFC3339Nano)
			got, err := ProjectBlockTiming(review, at, at.Add(30*time.Second))
			if err != nil || got.OutcomeToObservation != test.want || got.ObservationAge != "12s" ||
				got.ObservationToCollection != "2s" || got.ReviewLeft != "30s" || got.EvidenceLeft != "48s" {
				t.Fatal("outcome changed observation age or remaining evidence", got, err)
			}
		}
	}
	for _, stamp := range []string{"", "2026-01-01T00:00:08.0Z", "1969-12-31T23:59:59Z", observed.Add(time.Nanosecond).Format(time.RFC3339Nano)} {
		review.RecordedAt = stamp
		if got, err := ProjectBlockTiming(review, at, review.EvidenceUntil); err != ErrInvalidView || got != (BlockTiming{}) {
			t.Fatal("disputed outcome timing disclosed", got)
		}
	}
	review.Outcome, review.AttemptDeadline, review.ExpiryRelation = "expired", observed, "absent"
	review.RecordedAt = observed.Add(-time.Nanosecond).Format(time.RFC3339Nano)
	if got, err := ProjectBlockTiming(review, at, review.EvidenceUntil); err != ErrInvalidView || got != (BlockTiming{}) {
		t.Fatal("premature expiry became a measured interval")
	}
}

func TestBlockTimingSeparatesExpiryDifferenceFromEvidence(t *testing.T) {
	at := time.Unix(1767225620, 0).UTC()
	deadline := at.Add(100 * time.Second)
	r := v5.BlockReview{Current: "effective", AttemptDeadline: deadline,
		RecordedAt: at.Add(-17 * time.Second).Format(time.RFC3339), ObservedAt: at.Add(-12 * time.Second).Format(time.RFC3339),
		CollectedAt: at.Add(-10 * time.Second).Format(time.RFC3339), EvidenceUntil: at.Add(48 * time.Second),
		Limits: v5.BlockEvidenceLimits{Age: true}}
	for _, test := range []struct {
		offset               time.Duration
		relation, difference string
	}{
		{-time.Nanosecond, "earlier", "under 1s earlier"},
		{0, "aligned", "0s"},
		{time.Nanosecond, "later", "under 1s later"},
		{time.Minute - time.Nanosecond, "later", "59s later"},
		{24*time.Hour + time.Nanosecond, "later", "over 24h later"},
	} {
		r.ExpiresAt = deadline.Add(test.offset).Format(time.RFC3339Nano)
		r.ExpiryRelation = test.relation
		for _, delay := range []time.Duration{0, 5 * time.Second} {
			got, err := ProjectBlockTiming(r, at.Add(delay), at.Add(30*time.Second))
			if err != nil || got.ExpiryDifference != test.difference || got.EvidenceLeft != (48*time.Second-delay).String() ||
				got.ReviewLeft != (30*time.Second-delay).String() {
				t.Fatal("comparison changed with assessment or replaced a deadline", got, err)
			}
		}
		r.ExpiryRelation = "no_deadline"
		if got, err := ProjectBlockTiming(r, at, r.EvidenceUntil); err != ErrInvalidView || got != (BlockTiming{}) {
			t.Fatal("disputed comparison displayed")
		}
	}
	r.AttemptDeadline = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	r.ExpiryRelation = "earlier"
	if got, err := ProjectBlockTiming(r, at, r.EvidenceUntil); err != nil || got.ExpiryDifference != "over 24h earlier" {
		t.Fatal("distant deadline changed the sign", got, err)
	}
}
