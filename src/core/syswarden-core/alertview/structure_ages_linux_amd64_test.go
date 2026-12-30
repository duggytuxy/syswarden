package alertview

import (
	"encoding/json"
	"testing"
	"time"
)

func TestFirewallMeasurementOrderPrecedesIntervalRounding(t *testing.T) {
	start := time.Unix(1800000000, 0).UTC()
	capture := start.Add(time.Second)
	collected := start.Add(2 * time.Second)
	at := collected.Add(500 * time.Microsecond)
	until := at.Add(time.Second)
	for _, test := range []struct {
		offset           time.Duration
		first, gap, wait string
	}{
		{-time.Second, "Node observation", "1s", "2s"},
		{-time.Nanosecond, "Node observation", "under 1ms", "1s"},
		{0, "Same timestamp", "0s", "1s"},
		{time.Nanosecond, "Firewall capture", "under 1ms", "999ms"},
		{time.Second, "Firewall capture", "1s", "0s"},
	} {
		t.Run(test.offset.String(), func(t *testing.T) {
			got, err := ProjectStructureTiming(start, capture, capture.Add(test.offset), collected, at, until)
			if err != nil || got.FirstMeasurement != test.first || got.MeasurementGap != test.gap || got.ObservationToCollection != test.wait ||
				got.CaptureAge != "1s" || got.ReviewLeft != "1s" || got.WindowUsed != "2s" {
				t.Fatal("measurement order or interval drift", got, err)
			}
			if test.offset.Abs() < time.Millisecond && got.ObservationAge != got.CaptureAge {
				t.Fatal("fixture no longer has the same displayed ages")
			}
			if data, err := json.Marshal(got); err != nil || string(data) != "{}" {
				t.Fatal("private comparison serialized")
			}
		})
	}
	for _, observed := range []time.Time{start.Add(-time.Nanosecond), collected.Add(time.Nanosecond)} {
		if got, err := ProjectStructureTiming(start, capture, observed, collected, at, until); err != ErrInvalidView || got != (StructureTiming{}) {
			t.Fatal("invalid observation disclosed order")
		}
	}
}
