package peerread_test

import (
	"crypto/sha256"
	"strings"
	"testing"

	"syswarden-core/alertview"
	v5 "syswarden-core/contracts/v5"
	"syswarden-core/internal/fleetconsole"
	"syswarden-core/peerread"
)

func layerTaskDelivery(t *testing.T, scenario string) (peerread.SyntheticStructureBatch, []alertview.TopologyInput, fleetconsole.StructureAccess) {
	t.Helper()
	b, inputs, a := structureDelivery(t)
	for _, i := range []int{0, 2} {
		r, err := v5.DecodeNativeDeclared(inputs[i].Wire)
		if err != nil {
			t.Fatal(err)
		}
		r.Declared, r.Forward = "unknown", "mismatch"
		if i == 2 {
			switch scenario {
			case "shared-table":
				r.Input, r.Forward, r.Declared = "missing", "missing", "missing"
			case "same":
			default:
				r.Ingress, r.Forward = "mismatch", "matched"
			}
		}
		inputs[i].Wire, err = v5.EncodeNativeDeclared(r)
		if err != nil {
			t.Fatal(err)
		}
		a.Pins[i].Digest = sha256.Sum256(inputs[i].Wire)
	}
	a.Grant.ReadNodeChecks, a.Grant.ReadFollowUps = true, true
	return b, inputs, a
}

func TestFleetTasksGroupOnlyIdenticalLayerFindings(t *testing.T) {
	for _, scenario := range []string{"different", "same", "shared-table", "checks only", "timing only", "revoked", "pin changed"} {
		t.Run(scenario, func(t *testing.T) {
			b, inputs, a := layerTaskDelivery(t, scenario)
			a.Grant.ReadEvidenceTiming = scenario == "timing only"
			a.Grant.ReadFollowUps = !a.Grant.ReadEvidenceTiming && scenario != "checks only"
			calls := 0
			page, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "revoked":
						a.Grant.ReadFollowUps = false
					case "pin changed":
						a.Pins[2].Digest[0] ^= 1
					}
				}
				return a, nil
			})
			if calls != 2 {
				t.Fatal("missing final authorization", err)
			}
			if scenario == "revoked" || scenario == "pin changed" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("released findings after a selection change")
				}
				return
			}
			html := string(page)
			_, rest, found := strings.Cut(html, `id="task-title"`)
			if err != nil || found != a.Grant.ReadFollowUps || strings.Contains(html, "Evidence timing for position") != a.Grant.ReadEvidenceTiming {
				t.Fatal("wrong task or timing disclosure", err)
			}
			for _, hidden := range []string{inputs[0].Identity.NodeID, a.Grant.Selection.SHA256, "captured_unix_ms", "ZgotmplZ", "<form", "<script"} {
				if strings.Contains(html, hidden) {
					t.Fatal("restricted content in task list")
				}
			}
			const mismatch = "<strong>Mismatched</strong> &middot; "
			if !found {
				if strings.Contains(html, mismatch) || strings.Contains(html, "inconclusive layers and repeat") {
					t.Fatal("timing or positions alone disclosed task groups")
				}
				return
			}
			body, _, closed := strings.Cut(rest, "</section>")
			if !closed || strings.Count(body, `href="#position-`) != 3 || strings.Count(body, mismatch+"Forwarding") != 1 ||
				!strings.Contains(body, "<strong>Refresh</strong> &middot; Input, Ingress, Forwarding, Declared rules") {
				t.Fatal("lost a task or disclosed the wrong layers")
			}
			combined := `href="#position-1">Position 1</a> &middot; <a href="#position-3">`
			if strings.Contains(body, combined) != (scenario == "same") ||
				strings.Contains(body, mismatch+"Ingress") != (scenario == "different") ||
				strings.Contains(body, "<strong>Missing</strong> &middot; Input, Forwarding, Declared rules") != (scenario == "shared-table") ||
				strings.Contains(body, "shared input table first") != (scenario == "shared-table") {
				t.Fatal("grouped distinct differences or split identical work")
			}
		})
	}
}
