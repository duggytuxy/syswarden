package alertview

import (
	"slices"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestBlockHistorySeparatesObservationsFromUpcomingDeadlines(t *testing.T) {
	at := time.Unix(1767225620, 0).UTC()
	deadline := at.Add(time.Second)
	r := v5.BlockReview{
		Current: "effective", Outcome: "failed", RecordedAt: at.Add(-3 * time.Second).Format(time.RFC3339),
		ObservedAt: at.Add(-2 * time.Second).Format(time.RFC3339), CollectedAt: at.Add(-time.Second).Format(time.RFC3339),
		AttemptDeadline: deadline, EvidenceUntil: deadline, ExpiryRelation: "aligned", ExpiresAt: deadline.Format(time.RFC3339),
		Limits: v5.BlockEvidenceLimits{Attempt: true, Effect: true},
	}
	_, rows, err := ProjectBlockHistory(r, at, deadline)
	if err != nil || len(rows) != 4 || rows[0].UTC != r.RecordedAt || rows[1].UTC != r.ObservedAt || rows[2].Future || !rows[3].Future ||
		!slices.Equal(rows[0].Labels, []string{"Recorded outcome: failed"}) || !slices.Equal(rows[1].Labels, []string{"Control observed active"}) ||
		!slices.Equal(rows[3].Labels, []string{"Review ends", "Evidence expires", "Attempt deadline", "Reported block expiry"}) {
		t.Fatal("lost ties or exposed private collection", rows, err)
	}
	r.ExpiryRelation = "later"
	r.ExpiresAt = deadline.Add(time.Nanosecond).Format(time.RFC3339Nano)
	r.Limits.Effect = false
	_, rows, err = ProjectBlockHistory(r, at, deadline.Add(-time.Nanosecond))
	if err != nil || len(rows) != 6 || rows[5].UTC != r.ExpiresAt || rows[4].UTC != deadline.Format(time.RFC3339) || !slices.Equal(rows[3].Labels, []string{"Review ends"}) {
		t.Fatal("rounded comparison", rows, err)
	}
	r.Current = "absent"
	r.ExpiresAt = ""
	r.ExpiryRelation = "absent"
	r.AttemptDeadline = at.Add(-4 * time.Second)
	r.Limits = v5.BlockEvidenceLimits{Age: true}
	_, rows, err = ProjectBlockHistory(r, at, deadline)
	if err != nil || len(rows) != 5 || !slices.Equal(rows[2].Labels, []string{"Control observed absent"}) || rows[0].Future || rows[0].UTC != r.AttemptDeadline.Format(time.RFC3339) {
		t.Fatal("misplaced elapsed attempt", rows, err)
	}
	for _, change := range []string{"stale", "future", "expired", "outcome"} {
		x, until := r, deadline
		switch change {
		case "outcome":
			x.Outcome = "unsupported"
		case "stale":
			x.Current = "unverified"
		case "future":
			x.ObservedAt = at.Add(time.Nanosecond).Format(time.RFC3339Nano)
		case "expired":
			until = at
		}
		if timing, events, err := ProjectBlockHistory(x, at, until); err != ErrInvalidView || events != nil || timing != (BlockTiming{}) {
			t.Fatal("invalid review disclosed events", change)
		}
	}
}
