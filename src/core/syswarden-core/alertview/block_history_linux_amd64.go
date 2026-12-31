package alertview

import (
	"slices"
	"strings"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// BlockMoment groups simultaneous marks. Only display already disclosed
// timestamps. In particular verifier collection is private to the reader.
type BlockMoment struct {
	UTC    string   `json:"-"`
	Labels []string `json:"-"`
	Future bool     `json:"-"`
}

// ProjectBlockHistory orders both reported events and future deadlines.
// A deadline crossing is never evidence of a change to the control.
func ProjectBlockHistory(review v5.BlockReview, at, until time.Time) (BlockTiming, []BlockMoment, error) {
	timing, err := ProjectBlockTiming(review, at, until)
	if err != nil {
		return BlockTiming{}, nil, err
	}
	type mark struct {
		at    time.Time
		label string
	}
	// ProjectBlockTiming validated these timestamps against the same review.
	recorded, _ := time.Parse(time.RFC3339Nano, review.RecordedAt)
	observed, _ := time.Parse(time.RFC3339Nano, review.ObservedAt)
	switch review.Outcome {
	case "pending", "applied", "verified", "expired", "rolled_back", "failed", "partial", "unknown":
	default:
		return BlockTiming{}, nil, ErrInvalidView
	}
	control := "Control observed active"
	if review.Current == "absent" {
		control = "Control observed absent"
	}
	marks := []mark{
		{recorded, "Recorded outcome: " + strings.ReplaceAll(review.Outcome, "_", " ")},
		{observed, control},
		{at, "Assessed"},
		{until, "Review ends"},
		{review.EvidenceUntil, "Evidence expires"},
	}
	if !review.AttemptDeadline.IsZero() {
		marks = append(marks, mark{review.AttemptDeadline, "Attempt deadline"})
	}
	if review.ExpiresAt != "" {
		expiry, _ := time.Parse(time.RFC3339Nano, review.ExpiresAt)
		marks = append(marks, mark{expiry, "Reported block expiry"})
	}
	slices.SortStableFunc(marks, func(a, b mark) int { return a.at.Compare(b.at) })
	var history []BlockMoment
	for _, m := range marks {
		stamp := m.at.UTC().Format(time.RFC3339Nano)
		if len(history) == 0 || history[len(history)-1].UTC != stamp {
			history = append(history, BlockMoment{UTC: stamp, Future: m.at.After(at)})
		}
		last := &history[len(history)-1]
		last.Labels = append(last.Labels, m.label)
	}
	return timing, history, nil
}
