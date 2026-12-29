package peerread_test

import (
	"strings"
	"testing"
	"time"

	"syswarden-core/alertview"
	"syswarden-core/internal/fleetconsole"
)

func TestFleetFollowUpsRequireTheirOwnCurrentGrant(t *testing.T) {
	for _, scenario := range []string{"approved", "with timing", "timing only", "no positions", "counts", "expired", "lost grant", "changed match", "new batch"} {
		t.Run(scenario, func(t *testing.T) {
			b, inputs, a := layerReviewDelivery(t)
			a.Grant.ReadFollowUps = scenario != "timing only" && scenario != "counts"
			a.Grant.ReadNodeChecks = scenario != "no positions" && scenario != "counts"
			a.Grant.ReadEvidenceTiming = scenario == "with timing" || scenario == "timing only"
			calls := 0
			page, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "expired":
						a.Session.CheckedAt = a.Grant.ReadAt.Add(-time.Minute)
					case "lost grant":
						a.Grant.ReadFollowUps = false
					case "changed match":
						inputs[2].Wire[0] ^= 1
					case "new batch":
						if _, err := b.Reader.Refresh(t.Context()); err != nil {
							t.Fatal(err)
						}
					}
				}
				return a, nil
			})
			if scenario != "approved" && scenario != "with timing" && scenario != "timing only" && scenario != "counts" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("unapproved review released advice")
				}
				return
			}
			body := string(page)
			if err != nil || calls != 2 || strings.Contains(body, "Evidence timing for position") != a.Grant.ReadEvidenceTiming {
				t.Fatal("wrong timing access or missing final authorization", err)
			}
			for _, label := range []string{"Next checks for position 1", "Next checks for position 2",
				"Compare with approved policy</strong> &middot; Forwarding",
				"Obtain fresh evidence</strong> &middot; Declared rules",
				"Obtain fresh evidence</strong> &middot; Input, Ingress, Forwarding, Declared rules",
				"Check collector availability and last contact."} {
				if strings.Contains(body, label) != a.Grant.ReadFollowUps {
					t.Fatal("missing or unauthorized action", label)
				}
			}
			for _, hidden := range []string{"position 3", "position-3", inputs[0].Identity.NodeID,
				a.Grant.Selection.SHA256, "captured_unix_ms", "<form", "<script", "http:", "https:"} {
				if strings.Contains(body, hidden) {
					t.Fatal("disclosed restricted content")
				}
			}
		})
	}
}
