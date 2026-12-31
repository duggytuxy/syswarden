package peerread

import (
	"encoding/json"
	"testing"
	"time"
)

func TestLongestCaptureWaitUsesOriginalAuthorizedChallenges(t *testing.T) {
	for _, test := range []struct {
		scenario string
		want     [3]bool
	}{
		{"different ages", [3]bool{false, false, true}},
		{"same ages", [3]bool{true, false, true}},
		{"close captures", [3]bool{true, false, false}},
		{"immediate captures", [3]bool{}},
		{"expired wait", [3]bool{true, false, false}},
		{"older match", [3]bool{true, false, false}},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			b := NewSyntheticStructureBatch(t, test.scenario)
			now := b.View.AssessedAt()
			deadline := now.Add(2 * time.Second)
			for _, allow := range []bool{false, true} {
				at, until, rows, err := b.Reader.StructureFollowUps(b.Rows, b.View, b.Revision, b.Samples, deadline, true, allow)
				if err != nil || !at.Equal(now) || !until.Equal(deadline) || len(rows) != 3 {
					t.Fatal("wrong timing window", err)
				}
				for i, row := range rows {
					if row.LongestToCapture != (allow && test.want[i]) || !allow && !row.Challenge.IsZero() {
						t.Fatal("wrong timing scope or tie", i)
					}
					if data, err := json.Marshal(row); err != nil || string(data) != "{}" {
						t.Fatal("private comparison serialized")
					}
				}
				if allow && test.scenario == "close captures" {
					first, last := rows[0], rows[2]
					if first.Capture.Sub(first.Challenge)-last.Capture.Sub(last.Challenge) != time.Nanosecond {
						t.Fatal("lost original challenge precision")
					}
				}
			}
			b.Samples[2].EarliestUnixMS++
			if at, end, out, err := b.Reader.StructureTimelines(b.Rows, b.View, b.Revision, b.Samples, deadline, true); err != ErrAuthority || !at.IsZero() || !end.IsZero() || out != nil {
				t.Fatal("mismatched challenge disclosed a partial result")
			}
		})
	}
}
