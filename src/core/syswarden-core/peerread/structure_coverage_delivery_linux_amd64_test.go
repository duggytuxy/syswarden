package peerread_test

import (
	"strings"
	"testing"

	"syswarden-core/alertview"
	"syswarden-core/internal/fleetconsole"
)

func TestFleetLayerCoverageLinksOnlySelectedAffectedPositions(t *testing.T) {
	for _, scenario := range []string{"positions", "timing", "counts", "no receipt", "revoked", "replaced grant", "changed match", "changed gap"} {
		t.Run(scenario, func(t *testing.T) {
			b, inputs, a := layerReviewDelivery(t)
			a.Grant.ReadEvidenceTiming = scenario == "timing"
			a.Grant.ReadNodeChecks = scenario != "counts"
			if scenario == "no receipt" {
				inputs[0].Wire = nil
				a.Pins[0] = alertview.TopologyPin{Identity: inputs[0].Identity}
			}
			calls := 0
			page, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "revoked":
						a.Session.Revoked = true
					case "replaced grant":
						a.Grant.ReadNodeChecks = false
					case "changed match":
						inputs[2].Wire[0] ^= 1
					case "changed gap":
						inputs[1].Wire = inputs[0].Wire
					}
				}
				return a, nil
			})
			if calls != 2 {
				t.Fatal("missing final authorization")
			}
			if scenario != "positions" && scenario != "timing" && scenario != "counts" && scenario != "no receipt" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("selection changed during rendering")
				}
				return
			}
			html := string(page)
			if err != nil || len(page) == 0 || strings.Contains(html, "Evidence timing for position") != a.Grant.ReadEvidenceTiming {
				t.Fatal("missing page or wrong timing access", err)
			}
			for _, secret := range []string{"position-3", a.Grant.Selection.SHA256, inputs[0].Identity.NodeID,
				"captured_unix_ms", "<script", "<form", "http:", "https:", "ZgotmplZ"} {
				if strings.Contains(html, secret) {
					t.Fatal("unapproved content in coverage page")
				}
			}
			if scenario == "counts" {
				for _, item := range []string{"position-", "without a receipt", "inconclusive", "Inspect all checks", "No report"} {
					if strings.Contains(html, item) {
						t.Fatal("counts disclosed position or cause", item)
					}
				}
				return
			}
			if strings.Count(html, `<summary id="position-1">`) != 1 || strings.Count(html, `<summary id="position-2">`) != 1 ||
				strings.Count(html, `No report &middot; <a href="#position-2"`) != 4 {
				t.Fatal("gap not linked to exactly one authorized position")
			}
			if scenario == "no receipt" {
				if strings.Count(html, `No receipt &middot; <a href="#position-1"`) != 4 ||
					strings.Count(html, "2 without a receipt") != 4 || strings.Contains(html, "Inconclusive check") {
					t.Fatal("lost the difference between collector and firewall receipts")
				}
				return
			}
			if strings.Count(html, `href="#position-1"`) != 2 || strings.Count(html, "2 of 3 assessed") != 3 ||
				strings.Count(html, "1 of 3 assessed") != 1 || strings.Count(html, "1 inconclusive") != 1 ||
				!strings.Contains(html, `Inconclusive check &middot; <a href="#position-1"`) ||
				!strings.Contains(html, `Supplied &middot; <a href="#position-1"`) {
				t.Fatal("incorrect coverage or links for overlapping findings")
			}
		})
	}
}
