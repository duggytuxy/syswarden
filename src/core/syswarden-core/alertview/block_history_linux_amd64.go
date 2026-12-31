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

type blockMark struct {
	at    time.Time
	label string
}

// ProjectBlockTrace additionally reveals the native receipt and evaluation
// times. Require separate permission for both before calling. The pinned
// records bind the policy decision to the exact event. Its sensor clock is
// independent and cannot substitute for the trusted receipt time.
func ProjectBlockTrace(records v5.BlockRecords, selection v5.BlockSelection, at, until time.Time) (BlockTiming, []BlockMoment, error) {
	review, err := v5.ReviewBlock(records, selection, at)
	if err != nil || review.Current == "unverified" {
		return BlockTiming{}, nil, ErrInvalidView
	}
	// ReviewBlock validated the sequence and the four record pins.
	received, _ := time.Parse(time.RFC3339Nano, records.Event.ReceivedAt)
	evaluated, _ := time.Parse(time.RFC3339Nano, records.Decision.EvaluatedAt)
	return projectBlockHistory(review, at, until, []blockMark{
		{received, "Connection report received"},
		{evaluated, "Policy decision: block"},
	})
}

// ProjectBlockHistory orders both reported events and future deadlines.
// A deadline crossing is never evidence of a change to the control.
func ProjectBlockHistory(review v5.BlockReview, at, until time.Time) (BlockTiming, []BlockMoment, error) {
	return projectBlockHistory(review, at, until, nil)
}

func projectBlockHistory(review v5.BlockReview, at, until time.Time, marks []blockMark) (BlockTiming, []BlockMoment, error) {
	timing, err := ProjectBlockTiming(review, at, until)
	if err != nil {
		return BlockTiming{}, nil, err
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
	marks = append(marks, []blockMark{
		{recorded, "Recorded outcome: " + strings.ReplaceAll(review.Outcome, "_", " ")},
		{observed, control},
		{at, "Assessed"},
		{until, "Review ends"},
		{review.EvidenceUntil, "Evidence expires"},
	}...)
	if !review.AttemptDeadline.IsZero() {
		marks = append(marks, blockMark{review.AttemptDeadline, "Attempt deadline"})
	}
	if review.ExpiresAt != "" {
		expiry, _ := time.Parse(time.RFC3339Nano, review.ExpiresAt)
		marks = append(marks, blockMark{expiry, "Reported block expiry"})
	}
	slices.SortStableFunc(marks, func(a, b blockMark) int { return a.at.Compare(b.at) })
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
