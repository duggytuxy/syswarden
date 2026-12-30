package peerread

import (
	"encoding/json"
	"testing"
	"time"
)

func TestOldestAffectedMeasurementsUseIndependentSignedClocks(t *testing.T) {
	for _, test := range []struct {
		scenario       string
		node, firewall [3]bool
	}{
		{"different ages", [3]bool{false, false, true}, [3]bool{true, false, false}},
		{"same ages", [3]bool{true, false, true}, [3]bool{true, false, true}},
		{"close ages", [3]bool{false, false, true}, [3]bool{true, false, true}},
		{"older match", [3]bool{true, false, false}, [3]bool{true, false, false}},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			b := NewSyntheticStructureBatch(t, test.scenario)
			now := b.View.AssessedAt()
			window := now.Add(8 * time.Second)
			for _, allowTiming := range []bool{false, true} {
				at, until, rows, err := b.Reader.StructureFollowUps(b.Rows, b.View, b.Revision, b.Samples, window, true, allowTiming)
				if err != nil || !at.Equal(now) || !until.Equal(window) || len(rows) != 3 {
					t.Fatal("wrong assessment or deadline", err)
				}
				for i, row := range rows {
					if row.OldestCapture != (allowTiming && test.firewall[i]) || row.OldestObservation != (allowTiming && test.node[i]) || row.ReportAtCutoff {
						t.Fatal("wrong clock, slot or authorization", i)
					}
					if data, err := json.Marshal(row.StructureTimeline); err != nil || string(data) != "{}" {
						t.Fatal("private comparison serialized")
					}
				}
			}
			b.Samples[2].Digest[0] ^= 1
			at, until, rows, err := b.Reader.StructureTimelines(b.Rows, b.View, b.Revision, b.Samples, window, true)
			if err != ErrAuthority || !at.IsZero() || !until.IsZero() || rows != nil {
				t.Fatal("changed pin yielded a partial comparison")
			}
		})
	}
}
