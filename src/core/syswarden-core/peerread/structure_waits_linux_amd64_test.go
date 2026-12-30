package peerread

import (
	"encoding/json"
	"testing"
	"time"
)

// Capture and collection ages run back from the same assessment.
type waitFixture struct {
	capture, collection time.Duration
	matched, expired    bool
}

func syntheticStructureWaits(scenario string) [3]waitFixture {
	var positions [3]waitFixture
	const ms = time.Millisecond
	switch scenario {
	case "split waits":
		positions[0] = waitFixture{capture: 800 * ms, collection: 100 * ms}
		positions[2] = waitFixture{capture: 800 * ms, collection: 700 * ms}
	case "same waits", "close waits":
		positions[0] = waitFixture{capture: 800 * ms, collection: 400 * ms}
		positions[2] = positions[0]
		if scenario == "close waits" {
			positions[0].collection += time.Microsecond
			positions[2].collection += time.Microsecond + time.Nanosecond
		}
	case "longer match", "expired wait":
		positions[0] = waitFixture{capture: 200 * ms, collection: 100 * ms}
		positions[2] = waitFixture{capture: 900 * ms, collection: 500 * ms, matched: scenario == "longer match", expired: scenario == "expired wait"}
	}
	return positions
}

func TestAffectedFirewallWaitsUseOnlyCurrentCollectorEvidence(t *testing.T) {
	for _, test := range []struct {
		scenario      string
		before, after [3]bool
	}{
		{"split waits", [3]bool{true, false, false}, [3]bool{false, false, true}},
		{"close waits", [3]bool{true, false, false}, [3]bool{false, false, true}},
		{"same waits", [3]bool{true, false, true}, [3]bool{true, false, true}},
		{"longer match", [3]bool{true, false, false}, [3]bool{true, false, false}},
		{"expired wait", [3]bool{true, false, false}, [3]bool{true, false, false}},
		{"same ages", [3]bool{}, [3]bool{}},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			b := NewSyntheticStructureBatch(t, test.scenario)
			now := b.View.AssessedAt()
			window := now.Add(2 * time.Second)
			for _, timing := range []bool{false, true} {
				at, until, rows, err := b.Reader.StructureFollowUps(b.Rows, b.View, b.Revision, b.Samples, window, true, timing)
				if err != nil || !at.Equal(now) || !until.Equal(window) || len(rows) != len(test.before) {
					t.Fatal("wrong assessment or deadline", err)
				}
				for i, row := range rows {
					if row.LongestToCollection != (timing && test.before[i]) || row.LongestAfterCollection != (timing && test.after[i]) {
						t.Fatal("unbound or rounded wait", i, timing)
					}
					if data, err := json.Marshal(row.StructureTimeline); err != nil || string(data) != "{}" {
						t.Fatal("private comparison serialized")
					}
				}
			}
			b.Samples[2].Digest[0] ^= 1
			at, until, rows, err := b.Reader.StructureTimelines(b.Rows, b.View, b.Revision, b.Samples, window, true)
			if err != ErrAuthority || !at.IsZero() || !until.IsZero() || rows != nil {
				t.Fatal("released partial comparison after a pin change")
			}
		})
	}
}
