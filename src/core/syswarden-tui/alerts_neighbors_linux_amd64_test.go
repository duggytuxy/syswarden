package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardWAFNeighborsStayWithinTheConfirmedFilter(t *testing.T) {
	var d dashboardAlerts
	key := func(k tcell.Key, ch rune) {
		t.Helper()
		if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
			t.Fatal("key escaped picker")
		}
	}
	key(tcell.KeyRune, 'a')
	key(tcell.KeyEnd, 0)
	key(tcell.KeyDown, 0)
	key(tcell.KeyEnd, 0)
	if d.kind != 0 || strings.Contains(drawDashboardAlerts(t, d, 60, 24), "First/last") {
		t.Fatal("kind navigation appeared outside WAF")
	}
	key(tcell.KeyDown, 0)
	key(tcell.KeyRune, 'W')
	key(tcell.KeyEnd, 0)
	if d.kind != len(dashboardWAFKinds)-1 || d.openGroup || d.confirmed {
		t.Fatal("jump to decoding errors kept a repeat watch")
	}
	key(tcell.KeyHome, 0)
	key(tcell.KeyRune, 'V')
	for i, kind := range dashboardWAFKinds {
		if i > 0 {
			key(tcell.KeyRight, 0)
		}
		for _, width := range []int{60, 80, 120} {
			screen := strings.Join(strings.Fields(drawDashboardAlerts(t, d, width, 24)), " ")
			if !strings.Contains(screen, "Home/End First/last") || !strings.Contains(screen, "> "+kind.label) ||
				!strings.Contains(screen, "Firewall on first match ON") || !strings.Contains(screen, "q Exit") {
				t.Fatal("clipped or incorrect picker", screen)
			}
			for j, neighbor := range dashboardWAFKinds {
				if strings.Contains(screen, "Left "+neighbor.label) != (j == i-1) ||
					strings.Contains(screen, "Right "+neighbor.label) != (j == i+1) {
					t.Fatal("incorrect neighbor", screen)
				}
			}
		}
	}
	key(tcell.KeyLeft, 0)
	key(tcell.KeyRune, '?')
	key(tcell.KeyHome, 0)
	key(tcell.KeyEnd, 0)
	key(tcell.KeyEnter, 0)
	review := drawDashboardAlerts(t, d, 60, 24)
	if d.confirmed || !strings.Contains(review, "COMPLIANCE-DRIFT") || !strings.Contains(review, "Enter Return to checks") {
		t.Fatal("review changed the requested match", review)
	}
	key(tcell.KeyEscape, 0)
	key(tcell.KeyEnter, 0)
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	if d.finish(write, false) || !d.finish(write, true) || write.Close() != nil {
		t.Fatal("invalid confirmation")
	}
	got, err := io.ReadAll(read)
	if err != nil || string(got) != "syswarden.alerts.v1 FIRE+WAF+COMPLIANCE-DRIFT\n" {
		t.Fatal("unselected option crossed the handoff")
	}
}
