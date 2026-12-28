package engine

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestPairedNoticesPreserveCountersAcrossGradualExpiry(t *testing.T) {
	const seconds = 256
	detector := newNoticeEngineWithWindow(t, seconds+1, seconds)
	synctest.Test(t, func(t *testing.T) {
		// Isolate the counter from the detector's real-time cleanup loop.
		var counters Engine
		sources := []struct{ canonical, equivalent string }{
			{"192.0.2.41", "::ffff:192.0.2.41"},
			{"2001:db8::41", "2001:0db8:0:0:0:0:0:41"},
		}
		record := func(sequence int, want bool) {
			t.Helper()
			for _, source := range sources {
				first, second := IngressSourceDirect, IngressSourceUDS
				line := source.canonical + " notice from 192.0.2.99"
				if sequence%2 == 1 {
					first, second = second, first
					line = `{"client_ip":"` + source.equivalent + `","note":"notice from 192.0.2.99"}`
				}
				m := detector.ScanIngress(first, line+"\r\n")
				if m == nil || m.RuleID != "notice" || m.Payload != line || m.Action != "track" ||
					m.Host.String() != source.canonical || m.Threshold != seconds+1 || m.Window != seconds ||
					detector.ScanIngress(second, line+"\n") != nil || detector.ingressCount != 0 {
					t.Fatal("paired record changed source, policy or observation count", sequence)
				}
				if counters.EvaluateThreshold(m.Host.String(), m.RuleID, m.Threshold, m.Window) != want {
					t.Fatal("wrong counter decision", sequence)
				}
			}
		}
		for i := range seconds {
			record(i, false)
			time.Sleep(time.Second)
		}
		original := make(map[trackingKey][]eventBucket)
		for key, window := range counters.tracker {
			if len(window.events) != seconds {
				t.Fatal("wrong number of occupied seconds")
			}
			original[key] = window.events
		}
		for round := 1; round <= 7; round++ {
			time.Sleep(32 * time.Second)
			counters.collectThresholds()
			for key, prior := range original {
				got := counters.tracker[key]
				want := prior[32*round:]
				if got.pending != len(want) || !slices.Equal(got.events, want) {
					t.Fatal("cleanup lost a live second", round)
				}
				if round == 7 && &got.events[0] == &want[0] {
					t.Fatal("gradual expiry retained the original allocation")
				}
			}
		}
		if len(original) != 2 || len(counters.tracker) != 2 {
			t.Fatal("attribution split or combined the source counters")
		}
		for i := range seconds - 32 {
			record(i, false)
		}
		record(seconds, true)
		if len(counters.tracker) != 0 {
			t.Fatal("completed counters survived the inclusive crossing")
		}
	})
}

func TestGradualExpiryForgetsReleasedPrefixOnGrowth(t *testing.T) {
	for _, next := range []int64{256, 200} {
		w := eventWindow{seconds: 240, events: make([]eventBucket, 0, 256)}
		for second := range int64(256) {
			w.record(second * 2)
		}
		w.trim(512)
		if w.discarded != 136 || w.pending != 120 {
			t.Fatal("wrong prefix at inclusive cutoff")
		}
		// Force growth at the end and in the middle after a clock correction.
		w.record(next*2 + 1)
		if w.discarded != 0 || w.pending != 121 || len(w.events) != 121 {
			t.Fatal("new allocation inherited expired storage")
		}
	}
}
