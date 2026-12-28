package peerread

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestStructureGapOriginsRequireTheSelectedCollectorReport(t *testing.T) {
	for _, scenario := range []string{"current", "skew", "different selection", "expired", "clock stall", "changed pin", "changed wire", "changed gap"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := NewSyntheticStructureBatch(t, scenario)
				start := b.View.AssessedAt()
				end := start.Add(10 * time.Second)
				deadline := start.Add(20 * time.Second)
				// No firewall receipt can supply a deadline here.
				for i := range b.Samples {
					b.Samples[i] = StructureSample{Identity: b.Samples[i].Identity}
				}
				switch scenario {
				case "expired":
					b.f.now = end
				case "clock stall":
					b.f.now = end.Add(-time.Second)
					b.Reader.current = func() (Authorization, error) {
						time.Sleep(time.Second)
						return b.f.current()
					}
				case "changed pin", "changed wire", "changed gap":
					b.Reader.current = func() (Authorization, error) {
						switch scenario {
						case "changed pin":
							b.Samples[0].Digest[0] = 1
						case "changed wire":
							b.Samples[0].Wire = []byte("unexpected")
						case "changed gap":
							slices.Reverse(b.Samples)
						}
						return b.f.current()
					}
				}
				at, until, sources, err := b.Reader.StructureSources(b.Rows, b.View, b.Revision, b.Samples, deadline)
				if scenario != "current" && scenario != "skew" && scenario != "different selection" {
					if err != ErrAuthority || sources != nil || !at.IsZero() || !until.IsZero() {
						t.Fatal("invalid origin or expired observation returned a result")
					}
					return
				}
				want := []string{"No receipt", "No report", "No receipt"}
				if scenario != "current" {
					// The first registry member sorts last in fleet order.
					want[2] = "Unverified report"
				}
				if err != nil || !at.Equal(start) || !until.Equal(end) || !slices.Equal(sources, want) {
					t.Fatal("report quality or deadline changed", err, until, sources)
				}
				_, cutoff, times, err := b.Reader.StructureTimelines(b.Rows, b.View, b.Revision, b.Samples, deadline, true)
				if err != nil || len(times) != len(want) || !cutoff.Equal(end) {
					t.Fatal("inconsistent access window", err)
				}
				for i, source := range want {
					if times[i] != (StructureTimeline{Source: source}) {
						t.Fatal("gap exposed private clocks or a different origin")
					}
				}
				// Counts alone reveal nothing about the underlying reports.
				_, limit, err := b.Reader.StructureWindow(b.Rows, b.View, b.Revision, b.Samples, deadline)
				if err != nil || !limit.Equal(deadline) {
					t.Fatal("report availability affected a counts-only read", err, limit)
				}
			})
		})
	}
}
