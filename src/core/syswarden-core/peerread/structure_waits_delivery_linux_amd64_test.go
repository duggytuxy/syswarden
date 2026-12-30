package peerread_test

import (
	"strings"
	"testing"

	"syswarden-core/alertview"
	"syswarden-core/internal/fleetconsole"
)

func TestFleetLinksOnlyAuthorizedFirewallWaits(t *testing.T) {
	for _, scenario := range []string{"split waits", "close waits", "same waits", "longer match", "expired wait", "same ages", "checks only", "revoked", "replaced"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := scenario
			switch scenario {
			case "checks only", "revoked", "replaced":
				fixture = "split waits"
			}
			b, inputs, a := structureDeliveryFor(t, fixture)
			a.Grant.ReadNodeChecks = true
			a.Grant.ReadEvidenceTiming = scenario != "checks only"
			a.Grant.ReadFollowUps = scenario == "checks only" || scenario == "same waits"
			calls := 0
			page, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch scenario {
					case "revoked":
						a.Grant.ReadEvidenceTiming = false
					case "replaced":
						a.Pins[2].Digest[0] ^= 1
					}
				}
				return a, nil
			})
			if calls != 2 {
				t.Fatal("missing final authority check")
			}
			if scenario == "revoked" || scenario == "replaced" {
				if err != alertview.ErrUnavailable || page != nil {
					t.Fatal("released a comparison after a change")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			html := string(page)
			for _, hidden := range []string{inputs[0].Identity.NodeID, a.Grant.Selection.SHA256, "captured_unix_ms", "<script", "<form", "ZgotmplZ"} {
				if strings.Contains(html, hidden) {
					t.Fatal("unexpected disclosure or active content")
				}
			}
			_, rest, found := strings.Cut(html, `id="wait-title"`)
			if found != (scenario == "split waits" || scenario == "close waits" || scenario == "same waits") ||
				strings.Contains(html, "Longer part of capture age") != a.Grant.ReadEvidenceTiming {
				t.Fatal("wrong timing disclosure")
			}
			if scenario == "expired wait" && (!strings.Contains(html, "Expired receipt") || strings.Contains(html, `id="timing-3"`)) {
				t.Fatal("expired receipt carried current timing")
			}
			if !found {
				return
			}
			body, _, closed := strings.Cut(rest, "</section>")
			if !closed || strings.Contains(body, "Position 2") {
				t.Fatal("reported a missing position")
			}
			first := `<a href="#timing-1">Position 1</a>`
			last := `<a href="#timing-3">Position 3</a>`
			before, after := "700ms", "700ms"
			switch scenario {
			case "same waits":
				before, after = "400ms", "400ms"
				first, last = first+" &middot; "+last, first+" &middot; "+last
				if strings.Count(html, "Equal intervals</dd>") != 2 {
					t.Fatal("lost equal waits")
				}
			case "close waits":
				before, after = "399ms", "400ms"
				if strings.Count(html, "Difference between waits</dt><dd>under 1ms") != 2 {
					t.Fatal("display rounding changed the comparison")
				}
			case "split waits":
				if strings.Count(html, "Difference between waits</dt><dd>600ms") != 2 {
					t.Fatal("lost the interval difference")
				}
			}
			for _, want := range []string{
				"Capture to collection &middot; " + before + "</strong> &middot; " + first + "</p>",
				"Collection to assessment &middot; " + after + "</strong> &middot; " + last + "</p>",
			} {
				if !strings.Contains(body, want) {
					t.Fatal("wrong position, interval or link", body)
				}
			}
		})
	}
}
