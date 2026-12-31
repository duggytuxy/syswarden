package fleetconsole

import (
	"slices"
	"strings"
	"testing"
	"time"

	"syswarden-core/alertview"
)

func TestBlockTraceRequiresAnExactEventAndSeparateTimeDisclosure(t *testing.T) {
	for _, scenario := range []string{"linked", "tied", "reversed", "wrong-input", "revoked", "ordinary"} {
		t.Run(scenario, func(t *testing.T) {
			records, access, at := blockPageFixture(t)
			access.Grant.ReadTrace = scenario != "ordinary"
			records.Outcome.State = "failed"
			switch scenario {
			case "tied":
				records.Decision.EvaluatedAt = records.Event.ReceivedAt
				records.Outcome.RecordedAt = records.Event.ReceivedAt
			case "reversed":
				records.Decision.EvaluatedAt = "2026-01-01T00:00:04.000000001Z"
			case "wrong-input":
				records.Event.EventID.Value = "different-event"
			}
			pins, err := records.Pins()
			if err != nil {
				t.Fatal(err)
			}
			access.Grant.Selection.Pins = pins
			_, moments, err := alertview.ProjectBlockTrace(records, access.Grant.Selection, at, access.Grant.ValidUntil)
			if scenario == "reversed" || scenario == "wrong-input" {
				if err != alertview.ErrInvalidView || moments != nil {
					t.Fatal("invalid relationship yielded a partial timeline")
				}
			} else if err != nil || len(moments) < 2 || moments[0].UTC != records.Event.ReceivedAt {
				t.Fatal("missing connection receipt", err)
			} else if scenario == "tied" && !slices.Equal(moments[0].Labels, []string{
				"Connection report received", "Policy decision: block", "Recorded outcome: failed",
			}) {
				t.Fatal("unstable ordering for simultaneous marks")
			}
			calls := 0
			page, err := RenderBlock(records, func() (BlockAccess, time.Time, error) {
				calls++
				if scenario == "revoked" && calls == 2 {
					access.Grant.ReadTrace = false
				}
				return access, at, nil
			})
			if scenario == "revoked" || scenario == "wrong-input" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("changed disclosure or input binding released history")
				}
				return
			}
			html := string(page)
			if err != nil || strings.Contains(html, records.Event.ObservedAt.Value) || strings.Contains(html, records.Event.EventID.Value) {
				t.Fatal("unexpected sensor fields or render failure", err)
			}
			allowed := scenario == "linked" || scenario == "tied"
			for _, term := range []string{"Connection report received", records.Event.ReceivedAt, "Policy decision: block", records.Decision.EvaluatedAt, "exact connection report"} {
				if strings.Contains(html, term) != allowed {
					t.Fatal("wrong time disclosure", term)
				}
			}
			if scenario == "reversed" && !strings.Contains(html, "Current control unverified") {
				t.Fatal("missing chronology gap")
			}
			if allowed {
				for _, moment := range moments {
					for _, label := range moment.Labels {
						if !strings.Contains(html, label) || !strings.Contains(html, moment.UTC) {
							t.Fatal("lost Core explanation", label)
						}
					}
				}
			}
		})
	}
}
