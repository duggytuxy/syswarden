package alertview

import (
	"strings"
	"time"

	v5 "syswarden-core/contracts/v5"
)

// StructureTiming contains elapsed intervals at the fleet assessment. No
// timestamp, node identifier or new authorization leaves this projection.
type StructureTiming struct {
	ChallengeToCapture, CaptureToCollection, CollectionToAssessment string `json:"-"`
	CaptureAge, ObservationAge, ReviewLeft                          string `json:"-"`
	FirstMeasurement, MeasurementGap, ObservationToCollection       string `json:"-"`
	LongerWait, WaitDifference                                      string `json:"-"`
	LongestStage                                                    string `json:"-"`
	// WindowUsed starts at the trusted challenge rounded down to the
	// millisecond. Capture age alone can understate the consumed lifetime.
	WindowUsed       string `json:"-"`
	FirewallAtCutoff bool   `json:"-"`
}

// Compare all three intervals of one assessment before formatting.
// Include positive ties without turning a clock difference into a cause.
func longestFirewallStage(toCapture, toCollection, toAssessment time.Duration) string {
	longest := max(toCapture, toCollection, toAssessment)
	if longest == 0 {
		return "No elapsed time"
	}
	var stages []string
	if toCapture == longest {
		stages = append(stages, "Challenge to capture")
	}
	if toCollection == longest {
		stages = append(stages, "Capture to collection")
	}
	if toAssessment == longest {
		stages = append(stages, "Collection to assessment")
	}
	return strings.Join(stages, ", ")
}

// ProjectStructureTiming requires the authenticated measurement pair for
// one supplied receipt and the earliest exclusive page deadline. The node
// observation and firewall capture can arrive in either order. Neither
// clock may freshen the other or extend the original challenge budget.
func ProjectStructureTiming(challenge, capture, observed, collected, assessed, until time.Time) (StructureTiming, error) {
	challenge, capture, observed = challenge.UTC(), capture.UTC(), observed.UTC()
	collected, assessed, until = collected.UTC(), assessed.UTC(), until.UTC()
	// The receipt contract rounds the challenge down to a millisecond.
	start := time.UnixMilli(challenge.UnixMilli())
	firewallEnd := start.Add(v5.NativeTopologyLifetime)
	if challenge.Year() < 1970 || until.Year() > 9999 || capture.Nanosecond()%int(time.Millisecond) != 0 ||
		capture.Before(challenge) || observed.Before(challenge) || capture.After(collected) ||
		observed.After(collected) || collected.After(assessed) || !assessed.Before(until) ||
		until.After(firewallEnd) {
		return StructureTiming{}, ErrInvalidView
	}
	interval := func(d time.Duration) string {
		if d > 0 && d < time.Millisecond {
			return "under 1ms"
		}
		return d.Truncate(time.Millisecond).String()
	}
	// Compare the recorded instants before rounding. Equal display ages
	// can conceal an earlier node observation or firewall capture.
	first := "Same timestamp"
	if capture.Before(observed) {
		first = "Firewall capture"
	} else if observed.Before(capture) {
		first = "Node observation"
	}
	// Split only the age of the firewall capture. The wait before
	// capture still counts against the independent challenge window.
	before, after := collected.Sub(capture), assessed.Sub(collected)
	longer := "Equal intervals"
	switch {
	case before > after:
		longer = "Capture to collection"
	case after > before:
		longer = "Collection to assessment"
	case before == 0:
		longer = "No elapsed time"
	}
	return StructureTiming{
		ChallengeToCapture:      interval(capture.Sub(challenge)),
		CaptureToCollection:     interval(before),
		CollectionToAssessment:  interval(after),
		LongerWait:              longer,
		LongestStage:            longestFirewallStage(capture.Sub(challenge), before, after),
		WaitDifference:          interval((before - after).Abs()),
		CaptureAge:              interval(assessed.Sub(capture)),
		ObservationAge:          interval(assessed.Sub(observed)),
		ObservationToCollection: interval(collected.Sub(observed)),
		FirstMeasurement:        first,
		MeasurementGap:          interval(capture.Sub(observed).Abs()),
		ReviewLeft:              interval(until.Sub(assessed)),
		WindowUsed:              interval(assessed.Sub(start)),
		FirewallAtCutoff:        firewallEnd.Equal(until),
	}, nil
}
