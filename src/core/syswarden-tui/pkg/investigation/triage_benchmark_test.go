package investigation

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

// Measure locally cached navigation only. Keep at most 4,000 durations
// per case even for longer benchmark runs.
func BenchmarkTriageNavigation(b *testing.B) {
	benchmarkTriageNavigation(b, false, false)
}

func BenchmarkTriageCoverageNavigation(b *testing.B) {
	benchmarkTriageNavigation(b, true, false)
}

// Include partially matching groups, receipt windows and stale evidence.
func BenchmarkTriageCoverageFilters(b *testing.B) {
	benchmarkTriageNavigation(b, true, true)
}

func benchmarkTriageNavigation(b *testing.B, coverage, filters bool) {
	for _, shape := range []string{"separate", "grouped"} {
		f := keyboardTriage()
		if coverage {
			setFullCoverage(&f)
		}
		e := f.Events[0]
		f.Events = nil
		for i := 1; i <= triageMaxEvents; i++ {
			e.EventRef = fmt.Sprintf("%064x", i)
			if shape == "separate" {
				e.Bucket = e.EventRef
				e.Layer = "L4"
				if i%2 == 0 {
					e.Layer = "L2"
				}
			}
			if filters {
				e.Receipt = "present"
				if i%2 == 0 {
					e.Receipt = "stale"
				}
				e.ReceivedAt = time.Unix(f.At-int64(i%120), 0).UTC().Format(time.RFC3339)
			}
			f.Events = append(f.Events, e)
		}
		raw, err := json.Marshal(f)
		if err != nil {
			b.Fatal(err)
		}
		now := time.Unix(f.At+1, 0)
		for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}} {
			b.Run(fmt.Sprintf("%s/%dx%d", shape, size[0], size[1]), func(b *testing.B) {
				var v TriageView
				replace := v.Replace
				if coverage {
					replace = v.ReplaceCoverage
				}
				if err := replace(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now); err != nil {
					b.Fatal(err)
				}
				keys := []string{"down", "enter", "down", "up", "esc", "t", "down", "t"}
				if filters {
					keys = []string{"w", "r", "j", "enter", "down", "esc", "s", "s", "r", "w", "t", "x"}
				}
				samples := make([]time.Duration, 4000)
				count := 0
				for b.Loop() {
					start := time.Now()
					v.Key(keys[count%len(keys)], now)
					lines := v.Lines(size[0], size[1], now)
					samples[count%len(samples)] = time.Since(start)
					if len(lines) < 6 || len(lines) > size[1] {
						b.Fatal("invalid layout")
					}
					count++
				}
				samples = samples[:min(count, len(samples))]
				slices.Sort(samples)
				b.ReportMetric(float64(samples[(len(samples)*95-1)/100].Nanoseconds())/1000, "us/p95")
			})
		}
	}
}
