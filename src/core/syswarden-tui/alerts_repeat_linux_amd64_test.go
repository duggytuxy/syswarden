package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardRepeatSelectionRequiresExplicitLocalConfirmation(t *testing.T) {
	var d dashboardAlerts
	key := func(k tcell.Key, ch rune) {
		t.Helper()
		if !d.key(tcell.NewEventKey(k, ch, tcell.ModNone), true, !d.open) {
			t.Fatal("picker shortcut escaped")
		}
	}
	key(tcell.KeyRune, 'a')
	key(tcell.KeyRune, 'P')
	key(tcell.KeyRune, 'R')
	if d.pauseNext || !d.pauseRepeat {
		t.Fatal("conflicting pause modes")
	}
	key(tcell.KeyRune, 'R')
	if d.pauseRepeat {
		t.Fatal("repeat cancellation failed")
	}
	key(tcell.KeyRune, 'f')
	key(tcell.KeyRune, 'f')
	for range len(dashboardWAFKinds) - 2 {
		key(tcell.KeyRight, 0)
	}
	key(tcell.KeyRune, 'R')
	for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}} {
		out := strings.Join(strings.Fields(drawDashboardAlerts(t, d, size[0], size[1])), " ")
		for _, want := range []string{"R Pause on repeat ON", "Same IP and context", "Enter Start", "Esc Cancel"} {
			if !strings.Contains(out, want) {
				t.Fatal("missing option", want, out)
			}
		}
	}
	key(tcell.KeyRight, 0)
	key(tcell.KeyRune, 'R')
	if d.pauseRepeat || !strings.Contains(drawDashboardAlerts(t, d, 60, 24), "Unavailable for decoding errors") {
		t.Fatal("armed on unusable evidence")
	}
	key(tcell.KeyLeft, 0)
	key(tcell.KeyRune, 'R')
	key(tcell.KeyRune, '?')
	key(tcell.KeyRune, 'P')
	key(tcell.KeyEnter, 0)
	if d.confirmed || !d.pauseRepeat || d.pauseNext {
		t.Fatal("preview accepted a changed selection")
	}
	for _, width := range []int{60, 80, 120} {
		frame := drawDashboardAlerts(t, d, width, 24)
		for _, want := range []string{"Pause on two new receipts", "same kind, IP and exact context", "G Group", "COMPLIANCE-DRIFT", "Esc Back to selection"} {
			if !strings.Contains(frame, want) {
				t.Fatal("missing repeat explanation", want, frame)
			}
		}
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	if !d.finish(write, true) {
		t.Fatal("preview changed the handoff")
	}
	key(tcell.KeyEscape, 0)
	key(tcell.KeyEnter, 0)
	invalid := d
	invalid.pauseNext = true
	if invalid.finish(write, true) || d.finish(write, false) || !d.finish(write, true) || write.Close() != nil {
		t.Fatal("invalid confirmation")
	}
	got, err := io.ReadAll(read)
	if err != nil || string(got) != "syswarden.alerts.v1 PAIR+WAF+COMPLIANCE-DRIFT\n" {
		t.Fatal("wrong message")
	}
}
