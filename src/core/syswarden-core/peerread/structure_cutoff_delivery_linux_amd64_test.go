package peerread_test

import (
	"strings"
	"testing"
	"time"

	"syswarden-core/alertview"
	"syswarden-core/internal/fleetconsole"
)

func TestFleetDeadlineShowsOnlyAuthorizedLimitingPositions(t *testing.T) {
	for _, scenario := range []string{"report", "earlier match", "firewall first", "same cutoff", "viewer", "joint", "no timing", "gap", "revoked", "changed match"} {
		t.Run(scenario, func(t *testing.T) {
			b, inputs, a := structureDeliveryFor(t, scenario)
			a.Grant.ReadNodeChecks, a.Grant.ReadEvidenceTiming = true, scenario != "no timing"
			a.Grant.ReadFollowUps = scenario == "joint" || scenario == "no timing"
			a.Grant.ExpiresAt = a.Grant.ReadAt.Add(30 * time.Second)
			switch scenario {
			case "viewer":
				a.Session.CheckedAt = a.Grant.ReadAt.Add(-58 * time.Second)
			case "joint":
				a.Grant.ExpiresAt = a.Grant.ReadAt.Add(10 * time.Second)
			case "gap":
				inputs[0].Wire = nil
				a.Pins[0] = alertview.TopologyPin{Identity: inputs[0].Identity}
			}
			calls := 0
			page, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "revoked":
						a.Grant.ReadEvidenceTiming = false
					case "changed match":
						inputs[2].Wire[0] ^= 1
					}
				}
				return a, nil
			})
			if scenario == "revoked" || scenario == "changed match" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("released deadline after authority or selection change")
				}
				return
			}
			html := string(page)
			_, rest, found := strings.Cut(html, `id="cutoff-title"`)
			if err != nil || calls != 2 || found != (scenario != "gap" && scenario != "no timing") ||
				strings.Contains(html, "Time used in the 30s firewall window</dt><dd>1s") != found {
				t.Fatal("unexpected timing disclosure", err)
			}
			if !found {
				return
			}
			body, _, closed := strings.Cut(rest, "</section>")
			if !closed || strings.Contains(body, "Position 2") || strings.Contains(body, "Position 3") ||
				strings.Contains(html, inputs[0].Identity.NodeID) || strings.Contains(html, a.Grant.Selection.SHA256) {
				t.Fatal("unexpected position or identifier")
			}
			report := scenario == "report" || scenario == "same cutoff" || scenario == "joint"
			firewall := scenario == "firewall first" || scenario == "same cutoff"
			for want, show := range map[string]bool{
				"Viewer access":            scenario == "viewer" || scenario == "joint",
				"Collector report due":     report,
				"Firewall observation due": firewall,
				"Another limit":            scenario == "earlier match",
				`href="#timing-1"`:         report || firewall,
				"29s left at assessment":   firewall,
				"2s left at assessment":    scenario == "viewer",
			} {
				if strings.Contains(body, want) != show {
					t.Fatal("incorrect deadline explanation", want, body)
				}
			}
		})
	}
}
