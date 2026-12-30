package main

import (
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardReviewExplainsTheSelectedEvidence(t *testing.T) {
	for _, choice := range []struct {
		source, kind int
		guide        string
	}{
		{0, 0, "compare reports from both sources"},
		{1, 0, "Verify drops separately"},
		{2, 0, "separate detections, bans and errors"},
		{2, 1, "separate response"},
		{2, 2, "owner, current control and expiry"},
		{2, 3, "separate from live ban reports"},
		{2, 4, "shadow policy"},
		{2, 5, "policy intent"},
		{2, 6, "Verify packet delivery separately"},
		{2, 7, "approved policy"},
		{2, 8, "Raw input stays hidden"},
	} {
		d := dashboardAlerts{open: true, source: choice.source, kind: choice.kind, pauseNext: true}
		original := d
		key := func(k tcell.Key, char rune) {
			t.Helper()
			if !d.key(tcell.NewEventKey(k, char, tcell.ModNone), true, false) {
				t.Fatal("review key escaped")
			}
		}
		key(tcell.KeyRune, '?')
		key(tcell.KeyEnter, 0)
		for _, width := range []int{60, 80, 120} {
			frame := drawDashboardAlerts(t, d, width, 24)
			for _, expected := range []string{choice.guide, "No collection yet", "cannot verify enforcement", "Esc Back to selection"} {
				if !strings.Contains(frame, expected) {
					t.Fatal("clipped or incorrect evidence guide", frame)
				}
			}
		}
		key(tcell.KeyEscape, 0)
		if d != original {
			t.Fatal("guide changed the selection or started the feed")
		}
	}
}
