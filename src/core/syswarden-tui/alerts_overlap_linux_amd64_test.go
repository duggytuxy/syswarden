package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardOverlapRequiresBothSourcesAndLocalConfirmation(t *testing.T) {
	var d dashboardAlerts
	key := func(k tcell.Key, ch rune) {
		t.Helper()
		if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
			t.Fatal("shortcut escaped the local picker")
		}
	}
	press := func(ch rune) { key(tcell.KeyRune, ch) }
	press('a')
	press('B')
	press('B')
	if d.openOverlap {
		t.Fatal("could not cancel the comparison")
	}
	for _, other := range "PRVW" {
		press('B')
		press(other)
		if d.openOverlap {
			t.Fatal("another pause retained the comparison")
		}
	}
	press('B')
	press('f')
	press('B')
	press('f')
	press('B')
	if d.openOverlap || !strings.Contains(drawDashboardAlerts(t, d, 60, 24), "Select ALL") {
		t.Fatal("a single source enabled the comparison")
	}
	press('f')
	press('V')
	press('B')
	for _, width := range []int{60, 80, 120} {
		frame := strings.Join(strings.Fields(drawDashboardAlerts(t, d, width, 24)), " ")
		for _, label := range []string{"Same IP in both sources ON", "Firewall on first match OFF", "Pause on repeat OFF", "Enter Start", "q Exit"} {
			if !strings.Contains(frame, label) {
				t.Fatal("clipped or conflicting selection", frame)
			}
		}
	}
	choice := d
	press('?')
	key(tcell.KeyEnter, 0)
	press('B')
	press('f')
	review := drawDashboardAlerts(t, d, 60, 24)
	if d.confirmed || !strings.Contains(review, "same IP in both sources") || !strings.Contains(review, "Left/Right Choose a receipt") ||
		!strings.Contains(review, "common incident") || !strings.Contains(review, "Esc Back to selection") {
		t.Fatal("incorrect review", review)
	}
	key(tcell.KeyEscape, 0)
	if d != choice {
		t.Fatal("review changed the requested comparison")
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
	filtered, competing := d, d
	filtered.source, competing.openFirewall = 1, true
	if d.finish(write, false) || filtered.finish(write, true) || competing.finish(write, true) || !d.finish(write, true) || write.Close() != nil {
		t.Fatal("invalid confirmation boundary")
	}
	got, err := io.ReadAll(read)
	if err != nil || string(got) != "syswarden.alerts.v1 BOTH+ALL\n" {
		t.Fatal("unexpected dashboard message")
	}
}
