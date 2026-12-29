package fleetconsole

import (
	"strings"
	"testing"
	"time"

	v5 "syswarden-core/contracts/v5"
)

func TestBlockSummaryUsesTheVerifierIndependentlyOfHistory(t *testing.T) {
	for _, tc := range []struct{ scenario, summary string }{
		{"failed", "Active control observed"},
		{"absent", "Selected control absent"},
		{"stale", "Current control unverified"},
		{"revoked", ""},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			r, a, at := blockPageFixture(t)
			switch tc.scenario {
			case "failed":
				r.Outcome.State = "failed"
			case "absent":
				r.Control.State.Value = "absent"
				r.Control.EffectExpiresAt = v5.Field{State: v5.NotApplicable}
			case "stale":
				a.Grant.Selection.MaxAge = 7 * time.Second
			}
			pins, err := r.Pins()
			if err != nil {
				t.Fatal(err)
			}
			a.Grant.Selection.Pins = pins
			calls := 0
			page, err := RenderBlock(r, func() (BlockAccess, time.Time, error) {
				calls++
				if tc.scenario == "revoked" && calls == 2 {
					a.Grant.ReadControl = false
				}
				return a, at, nil
			})
			if tc.scenario == "revoked" {
				if page != nil || err == nil {
					t.Fatal("control summary survived loss of access")
				}
				return
			}
			html := string(page)
			if err != nil || strings.Count(html, `id="control-summary"`) != 1 ||
				!strings.Contains(html, `id="control-summary">`+tc.summary) ||
				!strings.Contains(html, "<dd>"+r.Outcome.State+"</dd>") ||
				strings.Contains(html, r.Control.ObservedAt.Value) == (tc.scenario == "stale") {
				t.Fatal("current evidence changed history or exposed an expired observation", err)
			}
		})
	}
}
