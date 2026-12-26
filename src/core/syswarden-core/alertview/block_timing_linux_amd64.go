package alertview

import (
	"time"

	v5 "syswarden-core/contracts/v5"
)

// BlockTiming is private display text at one assessment instant. A duration
// cannot renew access or establish the remaining lifetime of a control.
type BlockTiming struct {
	ObservationAge, EvidenceLeft, ReviewLeft string `json:"-"`
}

// ProjectBlockTiming requires the result of an independently authorized
// v5.ReviewBlock call at the same instant. The caller supplies the earlier
// of the viewer and evidence deadlines and rechecks both at delivery.
func ProjectBlockTiming(review v5.BlockReview, at, until time.Time) (BlockTiming, error) {
	at, until = at.UTC(), until.UTC()
	if review.Current != "effective" && review.Current != "absent" || review.Gap != "" ||
		!at.Before(until) || until.After(review.EvidenceUntil) || until.Sub(at) > v5.TriageSeconds*time.Second {
		return BlockTiming{}, ErrInvalidView
	}
	observed, err := time.Parse(time.RFC3339Nano, review.ObservedAt)
	if err != nil || observed.After(at) || review.EvidenceUntil.Sub(observed) > v5.MaxSnapshotLifetime {
		return BlockTiming{}, ErrInvalidView
	}
	left := func(deadline time.Time) string {
		d := deadline.Sub(at)
		if d < time.Second {
			return "under 1s"
		}
		return d.Truncate(time.Second).String()
	}
	return BlockTiming{
		ObservationAge: at.Sub(observed).Truncate(time.Second).String(),
		EvidenceLeft:   left(review.EvidenceUntil),
		ReviewLeft:     left(until),
	}, nil
}
