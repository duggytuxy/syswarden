package peerread

import (
	"encoding/json"
	"testing"
	"time"
)

func TestReportCutoffRequiresCurrentAffectedEvidence(t *testing.T) {
	for _, test := range []struct {
		change         string
		deadline, left time.Duration
		report         bool
	}{
		{"", 20 * time.Second, 10 * time.Second, true},
		{"exact", 10 * time.Second, 10 * time.Second, true},
		{"earlier viewer", 10*time.Second - time.Nanosecond, 10*time.Second - time.Nanosecond, false},
		{"earlier match", 20 * time.Second, 9 * time.Second, false},
		{"firewall first", 30 * time.Second, 29 * time.Second, false},
		{"same cutoff", 30 * time.Second, 29 * time.Second, true},
	} {
		t.Run(test.change, func(t *testing.T) {
			b := NewSyntheticStructureBatch(t, test.change)
			now := b.View.AssessedAt()
			read := func(timed bool) ([]StructureFollowUp, error) {
				t.Helper()
				at, end, rows, err := b.Reader.StructureFollowUps(b.Rows, b.View, b.Revision, b.Samples, now.Add(test.deadline), true, timed)
				if err == nil && (!at.Equal(now) || !end.Equal(now.Add(test.left)) || len(rows) != 3) {
					t.Fatal("changed the shared review window")
				}
				return rows, err
			}
			for _, timed := range []bool{false, true} {
				rows, err := read(timed)
				if err != nil {
					t.Fatal(err)
				}
				for i, row := range rows {
					if row.ReportAtCutoff != (timed && i == 0 && test.report) {
						t.Fatal("wrong report cutoff for authorized position", i)
					}
					if data, err := json.Marshal(row); err != nil || string(data) != "{}" {
						t.Fatal("private cutoff serialized")
					}
				}
			}
			b.store.head[0] ^= 1
			if rows, err := read(true); err != ErrAuthority || rows != nil {
				t.Fatal("lost replay custody disclosed report cutoff")
			}
		})
	}
}
