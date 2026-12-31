package alertview

import (
	"encoding/json"
	"testing"
	"time"
)

func TestLongestFirewallStageUsesAllThreeExactIntervals(t *testing.T) {
	captured := time.Unix(1800000000, 0).UTC()
	const second = time.Second
	for _, test := range []struct {
		toCapture, toCollection, toAssessment time.Duration
		want                                  string
	}{
		{0, 0, 0, "No elapsed time"},
		{20 * second, second, second, "Challenge to capture"},
		{second, second + time.Nanosecond, second, "Capture to collection"},
		{second, second, second + time.Nanosecond, "Collection to assessment"},
		{second - time.Nanosecond, second, second, "Capture to collection, Collection to assessment"},
		{second, 0, second, "Challenge to capture, Collection to assessment"},
		{second, second, second, "Challenge to capture, Capture to collection, Collection to assessment"},
	} {
		start := captured.Add(-test.toCapture)
		collected := captured.Add(test.toCollection)
		at := collected.Add(test.toAssessment)
		got, err := ProjectStructureTiming(start, captured, captured, collected, at, at.Add(second))
		if err != nil || got.LongestStage != test.want || got.CaptureAge != (test.toCollection+test.toAssessment).Truncate(time.Millisecond).String() {
			t.Fatal("rounded, missing or double-counted stage", got, err)
		}
		if raw, err := json.Marshal(got); err != nil || string(raw) != "{}" {
			t.Fatal("timing serialized")
		}
		if got, err := ProjectStructureTiming(start, captured, captured, collected, at, at); err != ErrInvalidView || got != (StructureTiming{}) {
			t.Fatal("expired review supplied timing")
		}
	}
}
