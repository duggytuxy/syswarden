package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
)

func TestDashboardFirstMatchRequiresLocalConfirmation(t *testing.T) {
	var d dashboardAlerts
	press := func(k tcell.Key, ch rune) {
		t.Helper()
		event := tcell.NewEventKey(k, ch, tcell.ModNone)
		if !d.quit(event) && !d.key(event, true, !d.open) {
			t.Fatal("picker shortcut escaped")
		}
	}
	open := func() {
		press(tcell.KeyRune, 'a')
		if d.pauseNext || d.kind != 0 || d.source != 0 || d.confirmed {
			t.Fatal("reopened picker inherited an old choice")
		}
		press(tcell.KeyRune, 'P')
		press(tcell.KeyRune, 'P')
		if d.pauseNext {
			t.Fatal("could not turn off automatic pause")
		}
		press(tcell.KeyRune, 'P')
		press(tcell.KeyDown, 0)
		press(tcell.KeyRune, 'f')
		press(tcell.KeyRight, 0)
		press(tcell.KeyRight, 0)
	}
	finish := func(want string) {
		t.Helper()
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer read.Close()
		defer write.Close()
		if d.confirmed && d.finish(write, false) {
			t.Fatal("sent a selection outside the local dashboard")
		}
		if !d.finish(write, true) || write.Close() != nil {
			t.Fatal("picker failed to exit")
		}
		got, err := io.ReadAll(read)
		if err != nil || string(got) != want {
			t.Fatal("wrong selection or unintended handoff")
		}
	}
	for _, key := range []struct {
		k tcell.Key
		c rune
	}{{tcell.KeyRune, 'q'}, {tcell.KeyRune, 'Q'}, {tcell.KeyCtrlC, 0}, {tcell.KeyEscape, 0}} {
		open()
		press(key.k, key.c)
		if d != (dashboardAlerts{}) {
			t.Fatal("exit retained pending filters")
		}
		finish("")
	}
	open()
	d.key(tcell.NewEventKey(tcell.KeyEnter, 0, tcell.ModNone), false, false)
	if d != (dashboardAlerts{}) {
		t.Fatal("remote navigation kept a local request")
	}
	finish("")
	open()
	for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}} {
		out := drawDashboardAlerts(t, d, size[0], size[1])
		for _, label := range []string{"WAF ban report", "BANNED", "P Pause on first match ON", "Esc Cancel", "Enter Start", "q Exit"} {
			if !strings.Contains(strings.Join(strings.Fields(out), " "), label) {
				t.Fatal("missing choice or shortcut", label, out)
			}
		}
	}
	finish("")
	press(tcell.KeyEnter, 0)
	if !d.confirmed || d.finish(nil, true) {
		t.Fatal("invalid confirmation accepted")
	}
	finish("syswarden.alerts.v1 NEXT+WAF+BANNED\n")
	d = dashboardAlerts{}
	open()
	press(tcell.KeyUp, 0)
	press(tcell.KeyEnter, 0)
	finish("syswarden.alerts.v1 NEXT+KERNEL\n")
}
