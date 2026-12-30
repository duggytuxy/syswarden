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

func refreshTaskDelivery(t *testing.T) (peerread.SyntheticStructureBatch, []alertview.TopologyInput, fleetconsole.StructureAccess) {
	t.Helper()
	b, inputs, a := structureDeliveryFor(t, "expired wait")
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
	a.Grant.ReadNodeChecks, a.Grant.ReadFollowUps = true, true
	return b, inputs, a
}

func TestFleetRefreshTasksGroupOnlyAuthorizedChecks(t *testing.T) {
	for _, scenario := range []string{"mixed", "shared", "timing only", "revoked", "pin changed"} {
		t.Run(scenario, func(t *testing.T) {
			b, inputs, a := refreshTaskDelivery(t)
			if scenario == "shared" {
				for _, i := range []int{0, 2} {
					inputs[i].Wire = nil
					a.Pins[i] = alertview.TopologyPin{Identity: inputs[i].Identity}
				}
			}
			if scenario == "timing only" {
				a.Grant.ReadEvidenceTiming, a.Grant.ReadFollowUps = true, false
			}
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
					t.Fatal("released checks after a selection change")
				}
				return
			}
			html := string(page)
			_, rest, found := strings.Cut(html, `id="task-title"`)
			if err != nil || found != a.Grant.ReadFollowUps || strings.Contains(html, "Evidence timing for position") != a.Grant.ReadEvidenceTiming {
				t.Fatal("wrong refresh or timing disclosure", err)
			}
			for _, hidden := range []string{inputs[0].Identity.NodeID, a.Grant.Selection.SHA256, "captured_unix_ms", "ZgotmplZ", "<form", "<script"} {
				if strings.Contains(html, hidden) {
					t.Fatal("restricted content in task list")
				}
			}
			if !found {
				if strings.Contains(html, "Check access to the inconclusive layers") || strings.Contains(html, "discard the expired findings") {
					t.Fatal("timing permission disclosed advice")
				}
				return
			}
			body, _, closed := strings.Cut(rest, "</section>")
			first := `<a href="#position-1">Position 1</a>`
			second := `<a href="#position-2">Position 2</a>`
			last := `<a href="#position-3">Position 3</a>`
			if !closed || strings.Count(body, first) != 1 || strings.Count(body, second) != 1 || strings.Count(body, last) != 1 ||
				!strings.Contains(body, "<strong>No report</strong> &middot; "+second) || !strings.Contains(body, "Check collector availability") {
				t.Fatal("lost or duplicated an affected position")
			}
			if scenario == "shared" {
				if !strings.Contains(body, "<strong>No receipt</strong> &middot; "+first+" &middot; "+last) ||
					strings.Count(body, "Check access to the firewall sample") != 1 || strings.Contains(body, "Expired receipt") {
					t.Fatal("equal checks were split or a missing receipt was labeled expired")
				}
				return
			}
			for _, want := range []string{"Compare and refresh<span>1 of 3", "Refresh only<span>2 of 3",
				"<strong>Inconclusive checks</strong> &middot; " + first, "Check access to the inconclusive layers",
				"<strong>Expired receipt</strong> &middot; " + last, "discard the expired findings"} {
				if !strings.Contains(body, want) {
					t.Fatal("wrong next check", want)
				}
			}
		})
	}
}
