package peerread_test

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/fleetconsole"
	"syswarden-core/peerread"
)

func layerReviewDelivery(t *testing.T) (peerread.SyntheticStructureBatch, []alertview.TopologyInput, fleetconsole.StructureAccess) {
	t.Helper()
	b, inputs, a := timedStructureDelivery(t)
	r, err := v5.DecodeNativeDeclared(inputs[0].Wire)
	if err != nil {
		t.Fatal(err)
	}
	r.Declared = "unknown"
	inputs[0].Wire, err = v5.EncodeNativeDeclared(r)
	if err != nil {
		t.Fatal(err)
	}
	a.Pins[0].Digest = sha256.Sum256(inputs[0].Wire)
	return b, inputs, a
}

func TestFleetLayerReviewRequiresCurrentPositionAccess(t *testing.T) {
	for _, scenario := range []string{"checks", "with timing", "counts", "revoked", "renewed", "expired", "replaced", "changed match"} {
		t.Run(scenario, func(t *testing.T) {
			b, inputs, a := layerReviewDelivery(t)
			a.Grant.ReadEvidenceTiming = scenario == "with timing"
			a.Grant.ReadNodeChecks = scenario != "counts"
			calls := 0
			page, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "revoked":
						a.Grant.ReadNodeChecks = false
					case "renewed":
						a.Session.SessionSHA256[0] ^= 1
						a.Grant.SessionSHA256 = a.Session.SessionSHA256
					case "expired":
						a.Session.CheckedAt = a.Grant.ReadAt.Add(-time.Minute)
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
			if scenario != "checks" && scenario != "with timing" && scenario != "counts" {
				if page != nil || err != alertview.ErrUnavailable {
					t.Fatal("changes during delivery disclosed a layer")
				}
				return
			}
			html := string(page)
			if err != nil || calls != 2 || strings.Contains(html, "Evidence timing for position") != a.Grant.ReadEvidenceTiming {
				t.Fatal("wrong timing permission or missing final authorization", err)
			}
			_, rest, found := strings.Cut(html, `id="layer-review"`)
			if !a.Grant.ReadNodeChecks {
				if found || strings.Contains(html, "Position 1") {
					t.Fatal("counts permission disclosed a position")
				}
				return
			}
			review, _, closed := strings.Cut(rest, "</section>")
			if !found || !closed || strings.Count(review, "<details>") != 4 ||
				strings.Count(review, "Position 2") != 4 || strings.Count(review, "Position 1") != 2 ||
				strings.Count(review, "Compare policy") != 1 || strings.Count(review, "Refresh evidence") != 5 {
				t.Fatal("wrong position counts or merged follow-ups")
			}
			for _, want := range []string{"<summary>Forwarding<span>1 to compare</span><span>1 to refresh",
				"<summary>Declared rules<span>0 to compare</span><span>2 to refresh", "Position 1</strong><span>Compare policy",
				"Position 1</strong><span>Refresh evidence", "Keep shared rules"} {
				if !strings.Contains(review, want) {
					t.Fatalf("missing layer guidance %q", want)
				}
			}
			for _, hidden := range []string{"Position 3", a.Grant.Selection.SHA256, inputs[0].Identity.NodeID,
				"captured_unix_ms", "<form", "<script", "http:", "https:"} {
				if strings.Contains(html, hidden) {
					t.Fatal("layer review exposed restricted content")
				}
			}
		})
	}
}
