package peerread_test

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"syswarden-core/alertview"
	"syswarden-core/internal/fleetconsole"
)

func TestFleetComparesOnlyAuthorizedCurrentMeasurementAges(t *testing.T) {
	for _, scenario := range []string{"different ages", "same ages", "close ages", "older match", "no timing", "gap", "changed pin", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := scenario
			switch scenario {
			case "no timing", "gap", "changed pin", "revoked":
				fixture = "different ages"
			}
			b, inputs, a := structureDeliveryFor(t, fixture)
			a.Grant.ReadNodeChecks = true
			a.Grant.ReadEvidenceTiming = scenario != "no timing"
			a.Grant.ReadFollowUps = scenario == "close ages" || scenario == "no timing"
			if scenario == "gap" {
				inputs[2].Wire = nil
				a.Pins[2] = alertview.TopologyPin{Identity: inputs[2].Identity}
			}
			calls := 0
			page, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "changed pin":
						a.Pins[2].Digest[0] ^= 1
					case "revoked":
						a.Grant.ReadEvidenceTiming = false
					}
				}
				return a, nil
			})
			if calls != 2 {
				t.Fatal("missing final authority check")
			}
			if scenario == "changed pin" || scenario == "revoked" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("timing disclosed after authority change")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			html := string(page)
			_, styles, ok := strings.Cut(html, "<style>")
			css, _, closed := strings.Cut(styles, "</style>")
			sum := sha256.Sum256([]byte(css))
			if !ok || !closed || !strings.Contains(html, "style-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") || !strings.Contains(html, "default-src 'none'") {
				t.Fatal("offline stylesheet policy mismatch")
			}
			for _, hidden := range []string{inputs[0].Identity.NodeID, inputs[2].Identity.NodeID, a.Grant.Selection.SHA256, "<script", "<form", "https:", "http:", "ZgotmplZ", `id="timing-2"`} {
				if strings.Contains(html, hidden) {
					t.Fatal("unexpected data or active content")
				}
			}
			_, rest, found := strings.Cut(html, `id="measurement-review"`)
			if found != (scenario == "different ages" || scenario == "same ages" || scenario == "close ages") ||
				strings.Contains(html, "Node observation to collection</dt>") != a.Grant.ReadEvidenceTiming {
				t.Fatal("unexpected timing disclosure")
			}
			if !found {
				if strings.Contains(html, `id="timing-3"`) || strings.Contains(html, "<strong>Oldest</strong>") {
					t.Fatal("ranked a missing or matching position")
				}
				return
			}
			body, _, closed := strings.Cut(rest, "</section>")
			if !closed || strings.Count(body, `scope="row"`) != 2 || strings.Contains(body, "Position 2") ||
				!strings.Contains(body, `href="#timing-1"`) || !strings.Contains(body, `href="#timing-3"`) {
				t.Fatal("comparison links escaped their selection")
			}
			for _, label := range []string{"Firewall age", "Node age", "First timestamp", "Time apart"} {
				if strings.Count(body, `<th scope="col">`+label+"</th>") != 1 || strings.Count(body, `<small aria-hidden="true">`+label+"</small>") != 2 {
					t.Fatal("missing desktop or narrow label", label)
				}
			}
			switch scenario {
			case "different ages":
				for _, want := range []string{"Firewall age</small>720ms <strong>Oldest", "Node age</small>880ms <strong>Oldest", "First timestamp</small>Node observation", "First timestamp</small>Firewall capture"} {
					if !strings.Contains(body, want) {
						t.Fatal("wrong age comparison", want)
					}
				}
			case "same ages":
				if strings.Count(body, "<strong>Oldest</strong>") != 4 || strings.Count(body, "Same timestamp") != 2 {
					t.Fatal("exact ties lost")
				}
			case "close ages":
				if strings.Count(body, "<strong>Oldest</strong>") != 3 || !strings.Contains(body, "Time apart</small>under 1ms") {
					t.Fatal("rounded ages created an exact tie")
				}
			}
		})
	}
}
