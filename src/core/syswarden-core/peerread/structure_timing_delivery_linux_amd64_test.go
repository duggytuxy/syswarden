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

// Keep the collection clock intact while the firewall observation was
// acquired earlier in the very same challenge.
func timedStructureDelivery(t *testing.T) (peerread.SyntheticStructureBatch, []alertview.TopologyInput, fleetconsole.StructureAccess) {
	t.Helper()
	b, inputs, a := structureDelivery(t)
	r, err := v5.DecodeNativeDeclared(inputs[0].Wire)
	if err != nil {
		t.Fatal(err)
	}
	r.CapturedUnixMS -= 720
	inputs[0].Wire, err = v5.EncodeNativeDeclared(r)
	if err != nil {
		t.Fatal(err)
	}
	a.Pins[0].Digest = sha256.Sum256(inputs[0].Wire)
	a.Grant.ReadNodeChecks, a.Grant.ReadEvidenceTiming = true, true
	return b, inputs, a
}

func TestFleetTimingRequiresSeparateRecordedPermission(t *testing.T) {
	for _, test := range []string{"approved", "checks only", "counts only", "without checks", "ordinary", "revoked", "changed receipt", "new batch", "short session"} {
		t.Run(test, func(t *testing.T) {
			b, inputs, a := timedStructureDelivery(t)
			left := "10s"
			switch test {
			case "checks only":
				a.Grant.ReadEvidenceTiming = false
			case "counts only":
				a.Grant.ReadNodeChecks, a.Grant.ReadEvidenceTiming = false, false
			case "without checks":
				a.Grant.ReadNodeChecks = false
			case "ordinary":
				a.Grant.PeerRevision = 0
				a.Grant.ReadNodeChecks = false
				out, err := fleetconsole.RenderStructure(b.View, inputs, func() (fleetconsole.StructureAccess, time.Time, error) {
					return a, a.Grant.ReadAt, nil
				})
				if out != nil || err != alertview.ErrUnavailable {
					t.Fatal("ordinary disclosure accepted timing")
				}
				return
			case "short session":
				left = "2s"
				a.Session.CheckedAt = a.Grant.ReadAt.Add(-58 * time.Second)
			}
			calls := 0
			out, err := fleetconsole.RenderPeerStructure(t.Context(), b.Reader, b.Rows, b.View, inputs, func() (fleetconsole.StructureAccess, error) {
				calls++
				if calls == 2 {
					switch test {
					case "revoked":
						a.Grant.ReadEvidenceTiming = false
					case "changed receipt":
						inputs[0].Wire[0] ^= 1
					case "new batch":
						if _, err := b.Reader.Refresh(t.Context()); err != nil {
							t.Fatal(err)
						}
					}
				}
				return a, nil
			})
			if test != "approved" && test != "short session" && test != "counts only" && test != "checks only" {
				if out != nil || err != alertview.ErrUnavailable {
					t.Fatal("inconsistent evidence disclosed")
				}
				return
			}
			if err != nil || calls != 2 {
				t.Fatal("render failed", err)
			}
			page := string(out)
			for _, want := range []string{"<summary>Evidence timing for position 1", "Capture age 720ms at assessment",
				"Challenge to capture</dt><dd>280ms", "Capture to collection</dt><dd>720ms", "Collection to assessment</dt><dd>0s",
				"Node observation age</dt><dd>0s", "Review time left at assessment</dt><dd>" + left,
				"No current timing evidence for this position"} {
				if strings.Contains(page, want) != a.Grant.ReadEvidenceTiming {
					t.Fatalf("wrong timing disclosure for %q", want)
				}
			}
			for _, hidden := range []string{"Evidence timing for position 2", "Evidence timing for position 3", "Position 3",
				a.Grant.ReadAt.Add(-720 * time.Millisecond).Format(time.RFC3339Nano),
				"captured_unix_ms", inputs[0].Identity.NodeID, "<script", "http:", "https:"} {
				if strings.Contains(page, hidden) {
					t.Fatal("private or unavailable fields exposed")
				}
			}
		})
	}
}
