package alertview

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFirewallCaptureWaitsExcludeThePreCaptureInterval(t *testing.T) {
	start := time.Unix(1800000000, 0).UTC()
	capture := start.Add(20 * time.Second)
	until := start.Add(30 * time.Second)
	for _, test := range []struct {
		before, after      time.Duration
		longer, difference string
	}{
		{0, 0, "No elapsed time", "0s"},
		{time.Second, time.Second, "Equal intervals", "0s"},
		{time.Second + time.Nanosecond, time.Second, "Capture to collection", "under 1ms"},
		{time.Second, time.Second + time.Nanosecond, "Collection to assessment", "under 1ms"},
		{3 * time.Second, time.Second, "Capture to collection", "2s"},
		{0, time.Second, "Collection to assessment", "1s"},
	} {
		collected := capture.Add(test.before)
		assessed := collected.Add(test.after)
		got, err := ProjectStructureTiming(start, capture, start, collected, assessed, until)
		if err != nil || got.LongerWait != test.longer || got.WaitDifference != test.difference ||
			got.CaptureAge != (test.before+test.after).Truncate(time.Millisecond).String() ||
			got.WindowUsed != assessed.Sub(start).Truncate(time.Millisecond).String() {
			t.Fatal("wrong interval or age", got, err)
		}
		if data, err := json.Marshal(got); err != nil || string(data) != "{}" {
			t.Fatal("private comparison serialized")
		}
	}
	for _, collected := range []time.Time{capture.Add(-time.Nanosecond), until} {
		if got, err := ProjectStructureTiming(start, capture, start, collected, until.Add(-time.Nanosecond), until); err != ErrInvalidView || got != (StructureTiming{}) {
			t.Fatal("reported waits outside the review")
		}
	}
}
