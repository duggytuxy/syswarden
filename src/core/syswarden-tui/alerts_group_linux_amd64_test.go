package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardOpenGroupRequiresLocalReviewAndConfirmation(t *testing.T) {
	var d dashboardAlerts
	key := func(k tcell.Key, ch rune) {
		t.Helper()
		if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
			t.Fatal("shortcut escaped the local picker")
		}
	}
	press := func(ch rune) { key(tcell.KeyRune, ch) }
	press('a')
	press('R')
	press('W')
	if !d.openGroup || d.pauseRepeat || d.pauseNext {
		t.Fatal("automatic inspection retained the previous pause")
	}
	press('W')
	if d.openGroup {
		t.Fatal("canceled inspection remained active")
	}
	press('W')
	press('P')
	if !d.pauseNext || d.openGroup {
		t.Fatal("competing first match")
	}
	press('f')
	press('f')
	press('W')
	for range len(dashboardWAFKinds) - 1 {
		key(tcell.KeyRight, 0)
	}
	press('W')
	if d.openGroup || !strings.Contains(drawDashboardAlerts(t, d, 60, 24), "W  Unavailable for decoding errors") {
		t.Fatal("decoding error retained a group request")
	}
	key(tcell.KeyLeft, 0)
	press('W')
	choice := d
	for _, width := range []int{60, 80, 120} {
		frame := strings.Join(strings.Fields(drawDashboardAlerts(t, d, width, 24)), " ")
		for _, label := range []string{"W Open group on repeat ON", "R Pause on repeat OFF", "P Pause on first match OFF", "Enter Start", "q Exit"} {
			if !strings.Contains(frame, label) {
				t.Fatal("clipped or conflicting group selection", label, frame)
			}
		}
	}
	press('?')
	press('R')
	key(tcell.KeyEnter, 0)
	if d.confirmed || !d.reviewing {
		t.Fatal("preview started collection")
	}
	for _, width := range []int{60, 80, 120} {
		frame := drawDashboardAlerts(t, d, width, 24)
		for _, label := range []string{"Open the group", "Press F", "same kind, IP and exact context", "COMPLIANCE-DRIFT", "cannot verify enforcement", "Esc Back to selection", "q Exit"} {
			if !strings.Contains(frame, label) {
				t.Fatal("missing confirmation guidance", label, frame)
			}
		}
	}
	key(tcell.KeyEscape, 0)
	if d != choice {
		t.Fatal("preview changed the group request")
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	if !d.finish(write, true) {
		t.Fatal("unconfirmed request failed to cancel")
	}
	key(tcell.KeyEnter, 0)
	bad := d
	bad.pauseRepeat = true
	if d.finish(write, false) || bad.finish(write, true) || !d.finish(write, true) || write.Close() != nil {
		t.Fatal("invalid group handoff")
	}
	got, err := io.ReadAll(read)
	if err != nil || string(got) != "syswarden.alerts.v1 VIEW+WAF+COMPLIANCE-DRIFT\n" {
		t.Fatal("unexpected dashboard message")
	}
}
