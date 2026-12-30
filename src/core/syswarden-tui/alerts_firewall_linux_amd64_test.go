package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardFirewallWatchRequiresLocalConfirmation(t *testing.T) {
	var d dashboardAlerts
	key := func(k tcell.Key, ch rune) {
		t.Helper()
		if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
			t.Fatal("key escaped picker")
		}
	}
	press := func(ch rune) { key(tcell.KeyRune, ch) }
	press('a')
	press('V')
	press('V')
	if d.openFirewall {
		t.Fatal("canceled watch remained active")
	}
	for _, alternative := range "PRW" {
		press('V')
		press(alternative)
		if d.openFirewall {
			t.Fatal("another pause retained the firewall request")
		}
	}
	press('V')
	press('f')
	press('f')
	key(tcell.KeyRight, 0)
	key(tcell.KeyRight, 0)
	for _, width := range []int{60, 80, 120} {
		frame := strings.Join(strings.Fields(drawDashboardAlerts(t, d, width, 24)), " ")
		for _, label := range []string{"Firewall on first match ON", "Pause on first match OFF", "Pause on repeat OFF", "Open group on repeat OFF", "Enter Start", "q Exit"} {
			if !strings.Contains(frame, label) {
				t.Fatal("clipped or conflicting selection", frame)
			}
		}
	}
	choice := d
	press('?')
	key(tcell.KeyEnter, 0)
	press('V')
	if d.confirmed || !d.reviewing {
		t.Fatal("review started a feed")
	}
	for _, width := range []int{60, 80, 120} {
		frame := drawDashboardAlerts(t, d, width, 24)
		for _, label := range []string{"WAF ban report", "BANNED", "latest firewall check", "local receipt time", "No extra probe", "Esc Back to selection", "q Exit"} {
			if !strings.Contains(frame, label) {
				t.Fatal("missing review guidance", frame)
			}
		}
	}
	key(tcell.KeyEscape, 0)
	if d != choice {
		t.Fatal("review changed the requested watch")
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	if !d.finish(write, true) {
		t.Fatal("failed to cancel before confirmation")
	}
	key(tcell.KeyEnter, 0)
	conflict := d
	conflict.pauseNext = true
	if conflict.finish(write, true) || d.finish(write, false) || !d.finish(write, true) || write.Close() != nil {
		t.Fatal("wrong confirmation boundary")
	}
	got, err := io.ReadAll(read)
	if err != nil || string(got) != "syswarden.alerts.v1 FIRE+WAF+BANNED\n" {
		t.Fatal("unexpected dashboard message")
	}
}
