package alertview

import (
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestStructureTimingSeparatesObservationAndCapture(t *testing.T) {
	start := time.Unix(1800000000, 0).UTC()
	capture, observed := start.Add(1500*time.Millisecond), start.Add(3*time.Second)
	collection, at := start.Add(4*time.Second), start.Add(5*time.Second)
	until := at.Add(250 * time.Microsecond)
	got, err := ProjectStructureTiming(start, capture, observed, collection, at, until)
	want := StructureTiming{ChallengeToCapture: "1.5s", CaptureToCollection: "2.5s", CollectionToAssessment: "1s",
		LongerWait: "Capture to collection", WaitDifference: "1.5s", LongestStage: "Capture to collection",
		FirstMeasurement: "Firewall capture", MeasurementGap: "1.5s", ObservationToCollection: "1s",
		CaptureAge: "3.5s", ObservationAge: "2s", ReviewLeft: "under 1ms", WindowUsed: "5s"}
	if err != nil || got != want {
		t.Fatal("wrong evidence clocks", got, err)
	}
	observed = start.Add(time.Second)
	got, err = ProjectStructureTiming(start, capture, observed, collection, at, until)
	if err != nil || got.ObservationAge != "4s" || got.CaptureAge != want.CaptureAge {
		t.Fatal("earlier observation moved the firewall clock")
	}
	for _, test := range []string{"expired", "future capture", "old capture", "submillisecond capture", "future node", "old node", "future collection", "extended", "fractional challenge", "absent"} {
		t.Run(test, func(t *testing.T) {
			c, captured, measured, collected, end := start, capture, observed, collection, until
			switch test {
			case "expired":
				end = at
			case "future capture":
				captured = collection.Add(time.Millisecond)
			case "old capture":
				captured = start.Add(-time.Millisecond)
			case "submillisecond capture":
				captured = capture.Add(time.Nanosecond)
			case "future node":
				measured = collection.Add(time.Nanosecond)
			case "old node":
				measured = start.Add(-time.Nanosecond)
			case "future collection":
				collected = at.Add(time.Nanosecond)
			case "extended":
				end = start.Add(v5.NativeTopologyLifetime + time.Nanosecond)
			case "fractional challenge":
				c = start.Add(time.Microsecond)
				end = c.Add(v5.NativeTopologyLifetime)
			case "absent":
				c = time.Time{}
			}
			if got, err := ProjectStructureTiming(c, captured, measured, collected, at, end); err != ErrInvalidView || got != (StructureTiming{}) {
				t.Fatal("unbound time escaped", got, err)
			}
		})
	}
}
