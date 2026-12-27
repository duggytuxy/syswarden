package alertview

import (
	"time"

	v5 "syswarden-core/contracts/v5"
)

// BlockTiming is private display text at one assessment instant. ControlLeft
// describes a reported expiry only. It cannot renew evidence or access.
type BlockTiming struct {
	ObservationAge, EvidenceLeft, ReviewLeft, ControlLeft string `json:"-"`
	OutcomeToObservation                                  string `json:"-"`
	ObservationToCollection, CollectionToAssessment       string `json:"-"`
	AttemptDeadline, AttemptAdvice                        string `json:"-"`
}

// ProjectBlockTiming requires the result of an independently authorized
// v5.ReviewBlock call at the same instant. The caller supplies the earlier
// of the viewer and evidence deadlines and rechecks both at delivery.
func ProjectBlockTiming(review v5.BlockReview, at, until time.Time) (BlockTiming, error) {
	at, until = at.UTC(), until.UTC()
	if review.Current != "effective" && review.Current != "absent" || review.Gap != "" ||
		review.Limits == (v5.BlockEvidenceLimits{}) ||
		!at.Before(until) || until.After(review.EvidenceUntil) || until.Sub(at) > v5.TriageSeconds*time.Second {
		return BlockTiming{}, ErrInvalidView
	}
	observed, err := time.Parse(time.RFC3339Nano, review.ObservedAt)
	if err != nil || observed.Unix() < 0 || observed.UTC().Format(time.RFC3339Nano) != review.ObservedAt ||
		review.EvidenceUntil.Sub(observed) > v5.MaxSnapshotLifetime {
		return BlockTiming{}, ErrInvalidView
	}
	// This interval ends at the verifier's measurement. Later collection
	// cannot compensate for a sample that predates the reported outcome.
	recorded, err := time.Parse(time.RFC3339Nano, review.RecordedAt)
	if err != nil || recorded.Unix() < 0 || recorded.UTC().Format(time.RFC3339Nano) != review.RecordedAt ||
		recorded.After(observed) || review.Outcome == "expired" && (review.AttemptDeadline.IsZero() || recorded.Before(review.AttemptDeadline)) {
		return BlockTiming{}, ErrInvalidView
	}
	collected, err := time.Parse(time.RFC3339Nano, review.CollectedAt)
	if err != nil || collected.UTC().Format(time.RFC3339Nano) != review.CollectedAt ||
		collected.Before(observed) || collected.After(at) {
		return BlockTiming{}, ErrInvalidView
	}
	// Compare the observation itself with the approved deadline. A later
	// collection cannot turn an earlier sample into a cleanup check.
	deadline := review.AttemptDeadline
	var attempt, advice string
	if !deadline.IsZero() {
		if deadline.Unix() <= 0 || deadline.Year() > 9999 || deadline.Location() != time.UTC || deadline.Nanosecond() != 0 ||
			review.Limits.Attempt != deadline.Equal(review.EvidenceUntil) {
			return BlockTiming{}, ErrInvalidView
		}
		attempt = deadline.Format(time.RFC3339)
		switch {
		case observed.Before(deadline):
			if review.EvidenceUntil.After(deadline) {
				return BlockTiming{}, ErrInvalidView
			}
			advice = "This observation precedes the attempt deadline. Check again at or after the deadline."
		case review.Current == "effective":
			advice = "The control was active at or after the attempt deadline. Review ownership and any renewal before cleanup."
		default:
			advice = "The control was absent at or after the attempt deadline. Other owners may still block this address."
		}
	} else if review.Limits.Attempt {
		return BlockTiming{}, ErrInvalidView
	}
	interval := func(d time.Duration) string {
		if d == 0 {
			return "0s"
		}
		if d < time.Second {
			return "under 1s"
		}
		// Keep long leases bounded even beyond the range of time.Duration.
		// The separate absolute timestamp retains the exact reported expiry.
		if d > 24*time.Hour {
			return "over 24h"
		}
		return d.Truncate(time.Second).String()
	}
	var control string
	if review.ExpiresAt != "" {
		expiry, err := time.Parse(time.RFC3339Nano, review.ExpiresAt)
		if err != nil || expiry.UTC().Format(time.RFC3339Nano) != review.ExpiresAt || review.Current != "effective" ||
			expiry.Before(review.EvidenceUntil) || review.Limits.Effect != expiry.Equal(review.EvidenceUntil) {
			return BlockTiming{}, ErrInvalidView
		}
		control = interval(expiry.Sub(at))
	} else if review.Limits.Effect {
		return BlockTiming{}, ErrInvalidView
	}
	return BlockTiming{
		ObservationAge:          interval(at.Sub(observed)),
		OutcomeToObservation:    interval(observed.Sub(recorded)),
		ObservationToCollection: interval(collected.Sub(observed)),
		CollectionToAssessment:  interval(at.Sub(collected)),
		EvidenceLeft:            interval(review.EvidenceUntil.Sub(at)),
		ReviewLeft:              interval(until.Sub(at)),
		ControlLeft:             control,
		AttemptDeadline:         attempt,
		AttemptAdvice:           advice,
	}, nil
}
