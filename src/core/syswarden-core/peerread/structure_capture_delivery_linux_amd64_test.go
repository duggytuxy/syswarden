package peerread_test

import (
	"strings"
	"testing"

	"syswarden-core/alertview"
	"syswarden-core/internal/fleetconsole"
)

func TestFleetCaptureWaitsLinkBackToAuthorizedMeasurements(t *testing.T) {
	for _, scenario := range []string{"different ages", "same ages", "close captures", "immediate captures", "expired wait", "denied", "revoked", "pin changed"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := scenario
			switch scenario {
			case "denied", "revoked", "pin changed":
				fixture = "different ages"
			}
			b, inputs, a := structureDeliveryFor(t, fixture)
			a.Grant.ReadNodeChecks = true
			a.Grant.ReadEvidenceTiming = scenario != "denied"
			calls := 0
			page, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "revoked":
						a.Grant.ReadEvidenceTiming = false
					case "pin changed":
						a.Pins[2].Digest[0] ^= 1
					}
				}
				return a, nil
			})
			if calls != 2 {
				t.Fatal("missing final authority check")
			}
			if scenario == "revoked" || scenario == "pin changed" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("released timing after a change")
				}
				return
			}
			html := string(page)
			if err != nil || strings.Contains(html, inputs[0].Identity.NodeID) || strings.Contains(html, a.Grant.Selection.SHA256) || strings.Contains(html, "captured_unix_ms") || strings.Contains(html, "<script") {
				t.Fatal("unexpected page or private fields", err)
			}
			compare := scenario != "expired wait" && scenario != "denied"
			if strings.Contains(html, "Longest stage at this position") != a.Grant.ReadEvidenceTiming || strings.Contains(html, `id="measurement-review"`) != compare {
				t.Fatal("wrong timing scope")
			}
			for _, position := range []string{"1", "2", "3"} {
				for _, label := range []string{`id="measurement-` + position + `"`, `href="#measurement-` + position + `"`, `aria-label="Inspect timing for position ` + position + `"`} {
					if strings.Contains(html, label) != (compare && position != "2") {
						t.Fatal("broken comparison link", label)
					}
				}
			}
			if !compare {
				return
			}
			if strings.Count(html, `<small aria-hidden="true">Challenge to capture</small>`) != 2 || !strings.Contains(html, `<th scope="col">Challenge to capture</th>`) {
				t.Fatal("missing desktop or mobile label")
			}
			n := 1
			switch scenario {
			case "immediate captures":
				n = 0
			case "same ages":
				n = 2
			case "close captures":
				if strings.Count(html, "Challenge to capture</small>999ms") != 2 {
					t.Fatal("unexpected rounded waits")
				}
			case "different ages":
				if !strings.Contains(html, "Challenge to capture</small>1s <strong>Longest</strong>") || !strings.Contains(html, "Longest stage at this position</dt><dd>Capture to collection") {
					t.Fatal("lost the two different comparisons")
				}
			}
			if strings.Count(html, "<strong>Longest</strong>") != n {
				t.Fatal("missing or invented tie")
			}
		})
	}
}
