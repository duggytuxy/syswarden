package peerread_test

import (
	"strings"
	"testing"

	"syswarden-core/alertview"
	"syswarden-core/internal/fleetconsole"
)

func TestFleetTasksRequireCurrentFollowUpPermission(t *testing.T) {
	for _, scenario := range []string{"mixed", "difference", "gap", "positions", "counts", "revoked", "replaced", "changed match"} {
		t.Run(scenario, func(t *testing.T) {
			b, inputs, a := layerReviewDelivery(t)
			if scenario == "difference" {
				b, inputs, a = structureDelivery(t)
			}
			if scenario == "gap" {
				inputs[0].Wire = nil
				a.Pins[0] = alertview.TopologyPin{Identity: inputs[0].Identity}
			}
			a.Grant.ReadNodeChecks = scenario != "counts"
			a.Grant.ReadFollowUps = a.Grant.ReadNodeChecks && scenario != "positions"
			a.Grant.ReadEvidenceTiming = false
			calls := 0
			page, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "revoked":
						a.Grant.ReadFollowUps = false
					case "replaced":
						if _, err := b.Reader.Refresh(t.Context()); err != nil {
							t.Fatal(err)
						}
					case "changed match":
						inputs[2].Wire[0] ^= 1
					}
				}
				return a, nil
			})
			if scenario == "revoked" || scenario == "replaced" || scenario == "changed match" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("lost access still released positions")
				}
				return
			}
			html := string(page)
			_, rest, found := strings.Cut(html, `id="task-title"`)
			if err != nil || calls != 2 || found != a.Grant.ReadFollowUps || strings.Contains(html, "Evidence timing for position") ||
				strings.Contains(html, inputs[0].Identity.NodeID) || strings.Contains(html, "control-summary") {
				t.Fatal("wrong task scope", err)
			}
			if !found {
				return
			}
			body, _, ok := strings.Cut(rest, "</section>")
			if !ok || strings.Count(body, `href="#position-1"`) != 1 || strings.Count(body, `href="#position-2"`) != 1 ||
				strings.Contains(body, "position-3") || !strings.Contains(body, "cannot verify a block") {
				t.Fatal("wrong task links")
			}
			for expected, show := range map[string]bool{
				"Compare only<span>1 of 3":        scenario == "difference",
				"Compare and refresh<span>1 of 3": scenario == "mixed",
				"Refresh only<span>1 of 3":        scenario != "gap",
				"Refresh only<span>2 of 3":        scenario == "gap",
			} {
				if strings.Contains(body, expected) != show {
					t.Fatal("wrong task count", expected)
				}
			}
		})
	}
}
