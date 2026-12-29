package peerread

import (
	"encoding/json"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestStructureFollowUpsBindCollectorAdviceToTheReadWindow(t *testing.T) {
	for _, scenario := range []string{"current", "timing", "skew", "different selection", "denied", "expired", "stalled", "changed pin", "custody"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := NewSyntheticStructureBatch(t, scenario)
				now := b.View.AssessedAt()
				end := now.Add(10 * time.Second)
				// The first registry member sorts last in fleet order.
				b.Samples[2] = StructureSample{Identity: b.Samples[2].Identity}
				want := "Check access"
				switch scenario {
				case "skew":
					want = "Check clock synchronization"
				case "different selection":
					want = "Recheck the selected inventory"
				case "expired":
					b.f.now = end
				case "stalled":
					time.Sleep(10 * time.Second)
				case "changed pin":
					b.Reader.current = func() (Authorization, error) {
						b.Samples[2].EarliestUnixMS = 1
						return b.f.current()
					}
				case "custody":
					b.store.head[0] ^= 1
				}
				timed := scenario == "timing" || scenario == "denied"
				at, until, rows, err := b.Reader.StructureFollowUps(b.Rows, b.View, b.Revision, b.Samples,
					now.Add(20*time.Second), scenario != "denied", timed)
				if scenario != "current" && scenario != "timing" && scenario != "skew" && scenario != "different selection" {
					if err != ErrAuthority || rows != nil || !at.IsZero() || !until.IsZero() {
						t.Fatal("invalid advice disclosed a position or time")
					}
					return
				}
				if err != nil || !at.Equal(now) || !until.Equal(end) || len(rows) != 3 ||
					rows[0].Source != "Supplied" || rows[0].Check != "" || rows[0].Capture.IsZero() == timed ||
					rows[1].Source != "No report" || !strings.HasPrefix(rows[1].Check, "Check collector availability") ||
					!strings.HasPrefix(rows[2].Check, want) {
					t.Fatal("recorded report and follow-up disagree", err)
				}
				for i, row := range rows {
					if (i != 0 || !timed) && row.StructureTimeline != (StructureTimeline{Source: row.Source}) {
						t.Fatal("unauthorized clock on advisory row")
					}
					if data, err := json.Marshal(row); err != nil || string(data) != "{}" {
						t.Fatal("private advice serialized")
					}
				}
			})
		})
	}
}

func TestChangedSelectionKeepsNoReportWithoutSuggestingAnOutage(t *testing.T) {
	for _, tc := range []struct{ reason, advice string }{
		{"selection_changed", "Recheck the selected inventory and collector report together."},
		{"missing_report", "Check collector availability and last contact."},
	} {
		row := unavailable(v5.NodeIdentity{}, tc.reason)
		source, advice, until := row.structureGap(row.entry, time.Time{})
		if source != "No report" || advice != tc.advice || !until.IsZero() {
			t.Fatalf("unexpected advice for %s", tc.reason)
		}
	}
}
